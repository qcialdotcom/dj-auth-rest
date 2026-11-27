"""
dj_auth_rest.utils.email
========================

Email classes for sending OTP and security notification emails
"""

from django.conf import settings as django_settings
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.mail import EmailMultiAlternatives
from django.template import Context
from django.template.loader import get_template
from django.template.loader_tags import BlockNode
from premailer import transform

from ..configs import settings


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
    template_key: str

    def __init__(self, user: AbstractBaseUser, **context) -> None:
        self.user = user
        self.context = context

    def get_context_data(self) -> dict:
        return {
            **self.context,
            "user": self.user,
            "site_name": settings.SETTINGS.SITE_NAME,
        }

    def get_recipient(self) -> str:
        return getattr(self.user, self.user.get_email_field_name())

    def build(self, to: str | None = None) -> EmailMultiAlternatives:
        context = self.get_context_data()
        template_name = f"{getattr(settings.EMAIL_TEMPLATES, self.template_key)}.html"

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


# =================================================
# Register
# =================================================


class AccountActivationOtpEmail(OtpEmail):
    template_key = "ACCOUNT_ACTIVATION_OTP"


class AccountActivationSuccessEmail(BaseEmail):
    template_key = "ACCOUNT_ACTIVATION_SUCCESS"


# =================================================
# Authentication
# =================================================


class TwoFactorOtpEmail(OtpEmail):
    template_key = "TWO_FACTOR_OTP"


class LoginNotificationEmail(BaseEmail):
    template_key = "LOGIN_NOTIFICATION"


# =================================================
# Two-Factor Authentication Management
# =================================================


class TwoFactorEnabledEmail(BaseEmail):
    template_key = "TWO_FACTOR_ENABLED"


class TwoFactorDisabledEmail(BaseEmail):
    template_key = "TWO_FACTOR_DISABLED"


class TotpEnabledEmail(BaseEmail):
    template_key = "TOTP_ENABLED"


class TotpDisabledEmail(BaseEmail):
    template_key = "TOTP_DISABLED"


# =================================================
# Password Management
# =================================================


class PasswordResetOtpEmail(OtpEmail):
    template_key = "PASSWORD_RESET_OTP"


class PasswordResetSuccessEmail(BaseEmail):
    template_key = "PASSWORD_RESET_SUCCESS"


class PasswordChangedEmail(BaseEmail):
    template_key = "PASSWORD_CHANGED"


# =================================================
# Email Management
# =================================================


class EmailChangeOtpEmail(OtpEmail):
    template_key = "EMAIL_CHANGE_OTP"


class EmailChangeSuccessEmail(BaseEmail):
    template_key = "EMAIL_CHANGE_SUCCESS"


# =================================================
# Account Recovery and Deletion
# =================================================


class AccountRecoveryOtpEmail(OtpEmail):
    template_key = "ACCOUNT_RECOVERY_OTP"


class AccountRecoverySuccessEmail(BaseEmail):
    template_key = "ACCOUNT_RECOVERY_SUCCESS"


class AccountDeletionSuccessEmail(BaseEmail):
    template_key = "ACCOUNT_DELETION_SUCCESS"

    def __init__(
        self, user: AbstractBaseUser, recovery_duration: int, **context
    ) -> None:
        super().__init__(user, recovery_duration=recovery_duration, **context)


# =================================================
# Social Account Management
# =================================================


class SocialAccountLinkedEmail(BaseEmail):
    template_key = "SOCIAL_ACCOUNT_LINKED"

    def __init__(self, user: AbstractBaseUser, provider: str, **context) -> None:
        super().__init__(user, provider=provider, **context)


class SocialAccountUnlinkedEmail(BaseEmail):
    template_key = "SOCIAL_ACCOUNT_UNLINKED"

    def __init__(self, user: AbstractBaseUser, provider: str, **context) -> None:
        super().__init__(user, provider=provider, **context)
