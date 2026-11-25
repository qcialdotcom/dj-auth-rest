"""
dj_auth_rest.serializers
========================

Serializers for dj_auth_rest.
"""

from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers

from ..configs import settings
from ..models import TwoFactorAuthType
from ..validators import validate_username

OTP_LENGTH = settings.MODEL.EMAIL_OTP.LENGTH
PASSWORD_MIN_LENGTH = 8


def _password_field(**kwargs):
    return serializers.CharField(
        write_only=True,
        trim_whitespace=False,
        style={"input_type": "password"},
        min_length=PASSWORD_MIN_LENGTH,
        **kwargs,
    )


def _otp_field(**kwargs):
    return serializers.CharField(
        write_only=True, min_length=OTP_LENGTH, max_length=OTP_LENGTH, **kwargs
    )


class PasswordConfirmationMixin:
    """Checks that `password_field` matches `confirm_password_field`."""

    password_field = "password"
    confirm_password_field = "confirm_password"

    def validate(self, attrs):
        if attrs[self.password_field] != attrs[self.confirm_password_field]:
            raise serializers.ValidationError(
                {self.confirm_password_field: "Passwords do not match."}
            )
        return super().validate(attrs)


# ===========================================
# Registration
# ===========================================


class RegisterSerializer(PasswordConfirmationMixin, serializers.Serializer):
    username = serializers.CharField(
        write_only=True,
        max_length=150,
        required=settings.MODEL.USER.IS_USERNAME_REQUIRED,
        allow_blank=not settings.MODEL.USER.IS_USERNAME_REQUIRED,
        validators=[validate_username],
    )
    email = serializers.EmailField(write_only=True)
    password = _password_field(validators=[validate_password])
    confirm_password = _password_field()
    challenge_token = serializers.CharField(read_only=True)


class ActivateAccountSerializer(serializers.Serializer):
    challenge_token = serializers.CharField(write_only=True)
    otp = _otp_field()


class ResendActivationOtpSerializer(serializers.Serializer):
    email = serializers.EmailField(write_only=True)
    challenge_token = serializers.CharField(read_only=True)


# ==========================================
# Authentication
# ==========================================


class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField(write_only=True)
    password = _password_field()
    is_two_factor_enabled = serializers.BooleanField(read_only=True)
    challenge_token = serializers.CharField(read_only=True)
    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)


class ChooseTwoFactorMethodSerializer(serializers.Serializer):
    challenge_token = serializers.CharField(write_only=True)
    method = serializers.ChoiceField(choices=TwoFactorAuthType.choices, write_only=True)


class VerifyTwoFactorSerializer(serializers.Serializer):
    challenge_token = serializers.CharField(write_only=True)
    method = serializers.ChoiceField(choices=TwoFactorAuthType.choices, write_only=True)
    otp = _otp_field()
    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)


class LogoutSerializer(serializers.Serializer):
    access_token = serializers.CharField(write_only=True)
    refresh_token = serializers.CharField(write_only=True)


# =========================================
# Password Management
# =========================================


class PasswordResetRequestSerializer(serializers.Serializer):
    email = serializers.EmailField(write_only=True)
    challenge_token = serializers.CharField(read_only=True)


class PasswordResetConfirmSerializer(PasswordConfirmationMixin, serializers.Serializer):
    password_field = "new_password"
    confirm_password_field = "confirm_new_password"

    challenge_token = serializers.CharField(write_only=True)
    otp = _otp_field()
    new_password = _password_field(validators=[validate_password])
    confirm_new_password = _password_field()


class ChangePasswordSerializer(PasswordConfirmationMixin, serializers.Serializer):
    password_field = "new_password"
    confirm_password_field = "confirm_new_password"

    old_password = _password_field()
    new_password = _password_field(validators=[validate_password])
    confirm_new_password = _password_field()


# ========================================
# Email Management
# ========================================


class ChangeEmailRequestSerializer(serializers.Serializer):
    new_email = serializers.EmailField(write_only=True)


class ChangeEmailConfirmSerializer(serializers.Serializer):
    old_email_otp = _otp_field()
    new_email_otp = _otp_field()


# =======================================
# Account Deletion
# =======================================


class AccountDeletionRequestSerializer(serializers.Serializer):
    password = _password_field()


# =======================================
# User Profile
# =======================================


class UserProfileSerializer(serializers.Serializer):
    username = serializers.CharField()
    first_name = serializers.CharField()
    last_name = serializers.CharField()
    email = serializers.EmailField(read_only=True)
    is_active = serializers.BooleanField(read_only=True)
    is_email_verified = serializers.BooleanField(read_only=True)
    is_ban = serializers.BooleanField(read_only=True)
    is_staff = serializers.BooleanField(read_only=True)
    is_deleted = serializers.BooleanField(read_only=True)
