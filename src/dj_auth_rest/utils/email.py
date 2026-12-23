"""
dj_auth_rest.utils.email
========================

Email classes for sending OTP and security notification emails
"""

import logging
import uuid

from django.conf import settings as django_settings
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.core.mail import EmailMultiAlternatives
from django.template import Context
from django.template.loader import get_template
from django.template.loader_tags import BlockNode
from django.utils.encoding import force_bytes, force_str
from django.utils.http import (
    urlsafe_base64_decode,
    urlsafe_base64_encode,
)
from premailer import transform

from ..configs import settings

logger = logging.getLogger(__name__)


class EmailVerificationTokenGenerator(PasswordResetTokenGenerator):
    key_salt = "dj_auth_rest.email_verification"


class PasswordResetTokenGeneratorForReset(PasswordResetTokenGenerator):
    key_salt = "dj_auth_rest.password_reset"


class AccountRecoveryTokenGenerator(PasswordResetTokenGenerator):
    key_salt = "dj_auth_rest.account_recovery"


email_verification_token_generator = EmailVerificationTokenGenerator()
password_reset_token_generator = PasswordResetTokenGeneratorForReset()
account_recovery_token_generator = AccountRecoveryTokenGenerator()


def _dummy(parts: int) -> str:
    return "".join(uuid.uuid4().hex for _ in range(parts))


def encode_uid(pk) -> str:
    return force_str(urlsafe_base64_encode(force_bytes(pk)))


def decode_uid(uid: str) -> str:
    return force_str(urlsafe_base64_decode(uid))


def render_block(
    template_name: str, block_name: str, context: dict, autoescape: bool = True
) -> str:
    template = get_template(template_name).template
    ctx = Context(context, autoescape=autoescape)

    with ctx.render_context.push_state(template), ctx.bind_template(template):
        for node in template.nodelist.get_nodes_by_type(BlockNode):
            if node.name == block_name:
                return node.render(ctx).strip()

    raise ValueError(f"Block '{block_name}' not found in '{template_name}'")


class BaseEmail:
    template_name: str

    def __init__(self, user: AbstractBaseUser, **context) -> None:
        self.user = user
        self.context = context

    def get_context_data(self) -> dict:
        return {
            **self.context,
            "user": self.user,
            "site_name": settings.SETTINGS.SITE_NAME,
            "protocol": settings.SETTINGS.FRONTEND_URL.PROTOCOL,
            "domain": settings.SETTINGS.FRONTEND_URL.DOMAIN,
            "paths": {
                "support": settings.SETTINGS.FRONTEND_URL.PATHS.SUPPORT,
                "privacy_policy": settings.SETTINGS.FRONTEND_URL.PATHS.PRIVACY_POLICY,
                "terms_of_service": settings.SETTINGS.FRONTEND_URL.PATHS.TERMS_OF_SERVICE,
                "recover_account": settings.SETTINGS.FRONTEND_URL.PATHS.RECOVER_ACCOUNT,
                "reset_password": settings.SETTINGS.FRONTEND_URL.PATHS.RESET_PASSWORD,
                "logo_url": settings.SETTINGS.FRONTEND_URL.PATHS.LOGO_URL,
            },
        }

    def get_recipient(self) -> str:
        return getattr(self.user, self.user.get_email_field_name())

    def build(self, to: str | None = None) -> EmailMultiAlternatives:
        context = self.get_context_data()
        template_name = self.template_name

        subject = render_block(template_name, "subject", context, autoescape=False)
        text_body = render_block(template_name, "text_body", context, autoescape=False)
        html_body = transform(
            render_block(template_name, "html_body", context),
            allow_network=False,
        )

        message = EmailMultiAlternatives(
            subject=subject,
            body=text_body,
            from_email=django_settings.DEFAULT_FROM_EMAIL,
            to=[to or self.get_recipient()],
        )
        message.attach_alternative(html_body, "text/html")
        return message

    def send(self, to: str | None = None, fail_silently: bool = False) -> int:
        return self.build(to).send(fail_silently=fail_silently)


class OtpEmail(BaseEmail):
    def __init__(self, user: AbstractBaseUser, otp: str, **context) -> None:
        super().__init__(user, otp=otp, **context)

    def get_context_data(self) -> dict:
        return {
            **super().get_context_data(),
            "otp_expiry_minutes": settings.MODEL.EMAIL_OTP.OTP_EXPIRATION_MINUTES,
        }


class UidAndTokenEmail(BaseEmail):
    url_path: str
    token_generator: PasswordResetTokenGenerator

    def get_context_data(self):
        context = super().get_context_data()

        user = context.get("user")
        protocol = context.get("protocol")
        domain = context.get("domain")
        context["uid"] = encode_uid(user.pk)
        context["token"] = self.token_generator.make_token(user)
        path_url = self.url_path.format(
            dummy_param=_dummy(2),
            dummy_token=_dummy(3),
            uid=context["uid"],
            token=context["token"],
        )
        context["url"] = f"{protocol}://{domain}/{path_url}"

        return context


class NoticeEmail(BaseEmail):
    """Notice-only email. A delivery failure is logged and never breaks the request."""

    def send(self, to: str | None = None, fail_silently: bool = True) -> int:
        if not settings.SETTINGS.SEND_CONFIRMATION_AND_NOTIFICATION_EMAILS:
            return 0

        try:
            return super().send(to, fail_silently=fail_silently)
        except Exception:
            logger.exception(
                "Failed to send %s to user %s", type(self).__name__, self.user.pk
            )
            return 0


# =================================================
# Register
# =================================================


class EmailVerificationEmail(UidAndTokenEmail):
    template_name = settings.EMAIL_TEMPLATES.EMAIL_VERIFICATION
    url_path = settings.SETTINGS.FRONTEND_URL.PATHS.EMAIL_VERIFICATION
    token_generator = email_verification_token_generator


class EmailVerificationSuccessEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.EMAIL_VERIFICATION_SUCCESS


# =================================================
# Authentication
# =================================================


class TwoFactorOtpEmail(OtpEmail):
    template_name = settings.EMAIL_TEMPLATES.TWO_FACTOR_OTP


class LoginNotificationEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.LOGIN_NOTIFICATION


# =================================================
# Two-Factor Authentication Management
# =================================================


class TwoFactorEnabledEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.TWO_FACTOR_ENABLED


class TwoFactorDisabledEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.TWO_FACTOR_DISABLED


class TotpEnabledEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.TOTP_ENABLED


class TotpDisabledEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.TOTP_DISABLED


# =================================================
# Passkey Management
# =================================================


class PasskeyRegisteredEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.PASSKEY_REGISTERED

    def __init__(self, user: AbstractBaseUser, passkey_name: str, **context) -> None:
        super().__init__(user, passkey_name=passkey_name, **context)


class PasskeyDeletedEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.PASSKEY_DELETED

    def __init__(self, user: AbstractBaseUser, passkey_name: str, **context) -> None:
        super().__init__(user, passkey_name=passkey_name, **context)


# =================================================
# Password Management
# =================================================


class PasswordResetEmail(UidAndTokenEmail):
    template_name = settings.EMAIL_TEMPLATES.PASSWORD_RESET
    url_path = settings.SETTINGS.FRONTEND_URL.PATHS.PASSWORD_RESET_CONFIRM_URL
    token_generator = password_reset_token_generator


class PasswordResetSuccessEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.PASSWORD_RESET_SUCCESS


class PasswordChangedEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.PASSWORD_CHANGED


# =================================================
# Email Management
# =================================================


class EmailChangeOtpEmail(OtpEmail):
    template_name = settings.EMAIL_TEMPLATES.EMAIL_CHANGE_OTP


class EmailChangeSuccessEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.EMAIL_CHANGE_SUCCESS


# =================================================
# Account Recovery and Deletion
# =================================================


class AccountRecoveryEmail(UidAndTokenEmail):
    template_name = settings.EMAIL_TEMPLATES.ACCOUNT_RECOVERY
    url_path = settings.SETTINGS.FRONTEND_URL.PATHS.ACCOUNT_RECOVERY_CONFIRM_URL
    token_generator = account_recovery_token_generator


class AccountRecoverySuccessEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.ACCOUNT_RECOVERY_SUCCESS


class AccountDeletionSuccessEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.ACCOUNT_DELETION_SUCCESS

    def __init__(
        self, user: AbstractBaseUser, recovery_duration: int, **context
    ) -> None:
        super().__init__(user, recovery_duration=recovery_duration, **context)


# =================================================
# Social Account Management
# =================================================


class SocialAccountLinkedEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.SOCIAL_ACCOUNT_LINKED

    def __init__(self, user: AbstractBaseUser, provider: str, **context) -> None:
        super().__init__(user, provider=provider, **context)


class SocialAccountUnlinkedEmail(NoticeEmail):
    template_name = settings.EMAIL_TEMPLATES.SOCIAL_ACCOUNT_UNLINKED

    def __init__(self, user: AbstractBaseUser, provider: str, **context) -> None:
        super().__init__(user, provider=provider, **context)
