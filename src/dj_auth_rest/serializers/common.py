"""
dj_auth_rest.serializers.common
===============================

Common serializer helpers for dj_auth_rest.
"""

from django.core.validators import RegexValidator
from rest_framework import serializers
from rest_framework_simplejwt.settings import api_settings as jwt_settings
from rest_framework_simplejwt.token_blacklist.models import (
    BlacklistedToken,
    OutstandingToken,
)

from ..configs import settings
from ..constants import (
    ACCOUNT_BANNED,
    ACCOUNT_DELETED,
    ACCOUNT_INACTIVE,
    ALREADY_AUTHENTICATED,
    EMAIL_NOT_VERIFIED,
    PASSWORDS_DO_NOT_MATCH,
)
from ..models import TwoFactorAuthType

PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128
TWO_FACTOR_OPTIONS = [
    {"value": value, "label": label} for value, label in TwoFactorAuthType.choices
]


def _password_field(min_length=PASSWORD_MIN_LENGTH, **kwargs):
    # Pass min_length=None for fields that only check an existing password
    # (login, old password, account deletion) so we don't reveal the password rules.
    return serializers.CharField(
        write_only=True,
        trim_whitespace=False,
        style={"input_type": "password"},
        min_length=min_length,
        max_length=PASSWORD_MAX_LENGTH,
        error_messages={
            "required": "Please enter your password.",
            "blank": "Please enter your password.",
            "null": "Please enter your password.",
            "min_length": "Password must be at least {min_length} characters long.",
            "max_length": "Password cannot be longer than {max_length} characters.",
        },
        **kwargs,
    )


def _otp_field(**kwargs):
    return serializers.CharField(
        write_only=True,
        validators=[
            RegexValidator(
                r"^\d+$",
                message="The verification code can contain digits only.",
            )
        ],
        error_messages={
            "required": "Please enter the verification code.",
            "blank": "Please enter the verification code.",
            "null": "Please enter the verification code.",
        },
        **kwargs,
    )


def _uid_field(**kwargs):
    return serializers.CharField(
        write_only=True,
        error_messages={
            "required": "Your verification session is missing. Please start again.",
            "blank": "Your verification session is missing. Please start again.",
            "null": "Your verification session is missing. Please start again.",
        },
        **kwargs,
    )


def _token_field(**kwargs):
    return serializers.CharField(
        write_only=True,
        error_messages={
            "required": "Your verification session is missing. Please start again.",
            "blank": "Your verification session is missing. Please start again.",
            "null": "Your verification session is missing. Please start again.",
        },
        **kwargs,
    )


def _email_field(**kwargs):
    return serializers.EmailField(
        write_only=True,
        max_length=254,
        error_messages={
            "required": "Please enter your email address.",
            "blank": "Please enter your email address.",
            "null": "Please enter your email address.",
            "invalid": "Please enter a valid email address, for example name@example.com.",
            "max_length": "Email address is too long.",
        },
        **kwargs,
    )


def _challenge_token_field(**kwargs):
    return serializers.CharField(
        write_only=True,
        error_messages={
            "required": "Your verification session is missing. Please start again.",
            "blank": "Your verification session is missing. Please start again.",
            "null": "Your verification session is missing. Please start again.",
        },
        **kwargs,
    )


def _revoke_all_refresh_tokens(user, exclude_token=None):
    """
    Blacklist every refresh token issued to `user` that isn't already blacklisted.
    If `exclude_token` (a RefreshToken) is given, that token is kept valid.
    """
    tokens = OutstandingToken.objects.filter(user=user, blacklistedtoken__isnull=True)

    if exclude_token is not None:
        tokens = tokens.exclude(jti=exclude_token[jwt_settings.JTI_CLAIM])

    BlacklistedToken.objects.bulk_create(
        [BlacklistedToken(token=token) for token in tokens],
        ignore_conflicts=True,
    )


def _two_factor_method_field():
    return serializers.ChoiceField(
        choices=TwoFactorAuthType.choices,
        write_only=True,
        error_messages={
            "required": "Please choose a verification method.",
            "blank": "Please choose a verification method.",
            "invalid_choice": "Please choose a valid verification method (authenticator app or email).",
        },
    )


def _ensure_current_user_is_unauthenticated(request):
    if request.user.is_authenticated:
        raise serializers.ValidationError(
            {
                "detail": {
                    "user_message": "You are already logged in. You are not allowed to perform this action while logged in. Please log out first.",
                    "developer_message": f"{ALREADY_AUTHENTICATED}: Ask the user to log out first.",
                }
            }
        )


def _ensure_user_can_log_in(user):
    """Raise a clear error if the account is not allowed to log in."""
    if user.is_banned:
        raise serializers.ValidationError(
            {
                "detail": {
                    "user_message": "This account has been banned. Please contact support.",
                    "developer_message": f"{ACCOUNT_BANNED}: Show a message and ask the user to contact support.",
                }
            }
        )
    if user.is_deleted:
        raise serializers.ValidationError(
            {
                "detail": {
                    "user_message": "This account is marked for deletion. Please recover your account before logging in.",
                    "developer_message": f"{ACCOUNT_DELETED}: Send the user to the account recovery screen.",
                }
            }
        )
    if not user.is_email_verified:
        raise serializers.ValidationError(
            {
                "detail": {
                    "user_message": "Please verify your email address before logging in. If you did not get the email, check your spam folder or ask for a new one.",
                    "developer_message": f"{EMAIL_NOT_VERIFIED}: Show the option to send the verification email again.",
                }
            }
        )
    if not user.is_active:
        raise serializers.ValidationError(
            {
                "detail": {
                    "user_message": "This account is not active. Please contact support for help.",
                    "developer_message": f"{ACCOUNT_INACTIVE}: Show a message and ask the user to contact support.",
                }
            }
        )


def _is_password_required() -> bool:
    return settings.SETTINGS.NEED_PASSWORD_TO_PERFORM_SENSITIVE_ACTIONS


class SensitiveActionPasswordMixin:
    """
    Removes `current_password_field` when
    NEED_PASSWORD_TO_PERFORM_SENSITIVE_ACTIONS is False.
    """

    current_password_field = "password"

    def get_fields(self):
        fields = super().get_fields()
        if not _is_password_required():
            fields.pop(self.current_password_field)
        return fields


class PasswordConfirmationMixin:
    """Checks that `password_field` matches `confirm_password_field`."""

    password_field = "password"
    confirm_password_field = "confirm_password"

    def validate(self, attrs):
        if attrs[self.password_field] != attrs[self.confirm_password_field]:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The two passwords are not the same. Please type the same password in both boxes.",
                        "developer_message": f"{PASSWORDS_DO_NOT_MATCH}: Ask the user to enter the same password in both fields.",
                    }
                }
            )
        return super().validate(attrs)


class EmptySerializer(serializers.Serializer):
    pass


class ValueLabelOptionSerializer(serializers.Serializer):
    value = serializers.CharField(read_only=True)
    label = serializers.CharField(read_only=True)
