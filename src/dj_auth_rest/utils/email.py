"""
dj_auth_rest.utils.email
========================

Email classes for sending OTP and security notification emails
"""

from django.conf import settings as django_settings
from django.contrib.auth.base_user import AbstractBaseUser
from django.core.mail import EmailMultiAlternatives
from django.template import Context
from django.template.loader import get_template, render_to_string
from premailer import transform

from ..configs import settings


def render_text(template_name: str, context: dict) -> str:
    template = get_template(template_name).template
    return template.render(Context(context, autoescape=False)).strip()


class BaseEmail:
    subject: str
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
        template_base = getattr(settings.EMAIL_TEMPLATES, self.template_key)

        text_body = render_text(f"{template_base}.txt", context)
        html_body = transform(
            render_to_string(f"{template_base}.html", context),
            allow_network=False,
        )

        message = EmailMultiAlternatives(
            subject=self.subject,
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
    subject = "Verify your email address"
    template_key = "ACCOUNT_ACTIVATION_OTP"


class AccountActivationSuccessEmail(BaseEmail):
    subject = "Your account has been activated"
    template_key = "ACCOUNT_ACTIVATION_SUCCESS"


# =================================================
# Authentication
# =================================================


class TwoFactorOtpEmail(OtpEmail):
    subject = "Your sign-in verification code"
    template_key = "TWO_FACTOR_OTP"


class LoginNotificationEmail(BaseEmail):
    subject = "New sign-in to your account"
    template_key = "LOGIN_NOTIFICATION"


# =================================================
# Two-Factor Authentication Management
# =================================================


class TwoFactorEnabledEmail(BaseEmail):
    subject = "Two-factor authentication enabled"
    template_key = "TWO_FACTOR_ENABLED"


class TwoFactorDisabledEmail(BaseEmail):
    subject = "Two-factor authentication disabled"
    template_key = "TWO_FACTOR_DISABLED"


class TotpEnabledEmail(BaseEmail):
    subject = "Authenticator app enabled"
    template_key = "TOTP_ENABLED"


class TotpDisabledEmail(BaseEmail):
    subject = "Authenticator app disabled"
    template_key = "TOTP_DISABLED"


# =================================================
# Password Management
# =================================================


class PasswordResetOtpEmail(OtpEmail):
    subject = "Your password reset code"
    template_key = "PASSWORD_RESET_OTP"


class PasswordResetSuccessEmail(BaseEmail):
    subject = "Your password has been reset"
    template_key = "PASSWORD_RESET_SUCCESS"


class PasswordChangedEmail(BaseEmail):
    subject = "Your password was changed"
    template_key = "PASSWORD_CHANGED"


# =================================================
# Email Management
# =================================================


class EmailChangeOtpEmail(OtpEmail):
    subject = "Confirm your email change"
    template_key = "EMAIL_CHANGE_OTP"


class EmailChangeSuccessEmail(BaseEmail):
    subject = "Your email address has been changed"
    template_key = "EMAIL_CHANGE_SUCCESS"


# =================================================
# Account Recovery and Deletion
# =================================================


class AccountRecoveryOtpEmail(OtpEmail):
    subject = "Recover your account"
    template_key = "ACCOUNT_RECOVERY_OTP"


class AccountRecoverySuccessEmail(BaseEmail):
    subject = "Your account has been recovered"
    template_key = "ACCOUNT_RECOVERY_SUCCESS"


class AccountDeletionSuccessEmail(BaseEmail):
    subject = "Your account has been marked for permanent deletion"
    template_key = "ACCOUNT_DELETION_SUCCESS"

    def __init__(
        self, user: AbstractBaseUser, recovery_duration: int, **context
    ) -> None:
        super().__init__(user, recovery_duration=recovery_duration, **context)


# =================================================
# Social Account Management
# =================================================


class SocialAccountLinkedEmail(BaseEmail):
    subject = "A new social account has been linked to your account"
    template_key = "SOCIAL_ACCOUNT_LINKED"

    def __init__(self, user: AbstractBaseUser, provider: str, **context) -> None:
        super().__init__(user, provider=provider, **context)


class SocialAccountUnlinkedEmail(BaseEmail):
    subject = "A social account has been unlinked from your account"
    template_key = "SOCIAL_ACCOUNT_UNLINKED"

    def __init__(self, user: AbstractBaseUser, provider: str, **context) -> None:
        super().__init__(user, provider=provider, **context)
