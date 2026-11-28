"""
dj_auth_rest.serializers
========================

Serializers for dj_auth_rest.
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.tokens import default_token_generator
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from rest_framework import serializers
from rest_framework_simplejwt.tokens import RefreshToken

from ..configs import settings
from ..models import TwoFactorAuthType
from ..utils.email import decode_uid
from ..validators import validate_username as validate_username_format

OTP_LENGTH = settings.MODEL.EMAIL_OTP.LENGTH
PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128
TWO_FACTOR_OPTIONS = [
    {"key": key, "value": label} for key, label in TwoFactorAuthType.choices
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
        min_length=OTP_LENGTH,
        max_length=OTP_LENGTH,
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
            "min_length": f"The verification code must be exactly {OTP_LENGTH} digits.",
            "max_length": f"The verification code must be exactly {OTP_LENGTH} digits.",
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


class PasswordConfirmationMixin:
    """Checks that `password_field` matches `confirm_password_field`."""

    password_field = "password"
    confirm_password_field = "confirm_password"

    def validate(self, attrs):
        if attrs[self.password_field] != attrs[self.confirm_password_field]:
            raise serializers.ValidationError(
                {
                    "detail": "The passwords you entered do not match. Please type the same password in both fields."
                }
            )
        return super().validate(attrs)


class EmptySerializer(serializers.Serializer):
    pass


# ===========================================
# Registration
# ===========================================


class RegisterSerializer(PasswordConfirmationMixin, serializers.Serializer):
    username = serializers.CharField(
        write_only=True,
        max_length=150,
        required=settings.MODEL.USER.IS_USERNAME_REQUIRED,
        allow_blank=not settings.MODEL.USER.IS_USERNAME_REQUIRED,
        validators=[validate_username_format],
        error_messages={
            "required": "Please choose a username.",
            "blank": "Please choose a username.",
            "max_length": "Username cannot be longer than {max_length} characters.",
        },
    )
    email = _email_field()
    password = _password_field(validators=[validate_password])
    confirm_password = _password_field()
    message = serializers.CharField(read_only=True)

    def validate_email(self, value):
        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        if user_model._default_manager.filter(
            **{f"{email_field}__iexact": value}
        ).exists():
            raise serializers.ValidationError(
                {"detail": "This email is already registered."}
            )
        return value

    def validate_username(self, value):
        if not value:
            return None
        user_model = get_user_model()
        if user_model._default_manager.filter(username__iexact=value).exists():
            raise serializers.ValidationError(
                {
                    "detail": "This username is already taken. Please choose a different one."
                }
            )
        return value

    def create(self, validated_data):
        self.user = get_user_model()._default_manager.create_user(
            email=validated_data["email"],
            username=validated_data.get("username"),
            password=validated_data["password"],
        )
        return {
            "message": "Registration successful. Please check your email to verify your account."
        }


class VerifyEmailSerializer(serializers.Serializer):
    uid = _uid_field()
    token = _token_field()

    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)

    def validate(self, attrs):
        user_model = get_user_model()
        try:
            user = user_model._default_manager.get(pk=decode_uid(attrs["uid"]))
        except (TypeError, ValueError, OverflowError, user_model.DoesNotExist):
            user = None

        if user is None or not default_token_generator.check_token(
            user, attrs["token"]
        ):
            raise serializers.ValidationError(
                {"detail": "This verification link is invalid or has expired."}
            )
        if user.is_email_verified:
            raise serializers.ValidationError(
                {"detail": "This email is already verified."}
            )

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        user.mark_email_verified()

        # banned or deleted: verified, but no tokens
        if not user.is_active:
            return {}

        refresh = RefreshToken.for_user(user)
        return {
            "access_token": str(refresh.access_token),
            "refresh_token": str(refresh),
        }


class ResendVerificationEmailSerializer(serializers.Serializer):
    email = _email_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        user = user_model._default_manager.filter(
            **{f"{email_field}__iexact": attrs["email"]}
        ).first()

        if user is not None and user.is_email_verified:
            raise serializers.ValidationError(
                {"detail": "This email is already verified."}
            )

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        return {
            "message": "if account exists on this email, verification email has been sent."
        }


# ==========================================
# Authentication
# ==========================================


class LoginSerializer(serializers.Serializer):
    email = _email_field()
    password = _password_field(min_length=None)
    is_two_factor_enabled = serializers.BooleanField(read_only=True)
    two_factor_options = serializers.ListField(
        child=serializers.DictField(child=serializers.CharField()),
        read_only=True,
    )
    challenge_token = serializers.CharField(read_only=True)
    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data["two_factor_options"] = TWO_FACTOR_OPTIONS
        return data


class ChooseTwoFactorMethodSerializer(serializers.Serializer):
    challenge_token = _challenge_token_field()
    method = _two_factor_method_field()
    two_factor_options = serializers.ListField(
        child=serializers.DictField(child=serializers.CharField()),
        read_only=True,
    )

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data["two_factor_options"] = TWO_FACTOR_OPTIONS
        return data


class VerifyTwoFactorSerializer(serializers.Serializer):
    challenge_token = _challenge_token_field()
    method = _two_factor_method_field()
    otp = _otp_field()
    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)


class LogoutSerializer(serializers.Serializer):
    access_token = serializers.CharField(
        write_only=True,
        error_messages={
            "required": "Access token is required to log out.",
            "blank": "Access token is required to log out.",
        },
    )
    refresh_token = serializers.CharField(
        write_only=True,
        error_messages={
            "required": "Refresh token is required to log out.",
            "blank": "Refresh token is required to log out.",
        },
    )


# =========================================
# Two-Factor Authentication Management
# =========================================


class EnableTwoFactorSerializer(serializers.Serializer):
    password = _password_field(min_length=None)


class TotpCreateResponseSerializer(serializers.Serializer):
    uri = serializers.CharField(read_only=True)
    secret = serializers.CharField(read_only=True)


class BackupCodeListSerializer(serializers.Serializer):
    backup_codes = serializers.ListField(
        child=serializers.CharField(),
        read_only=True,
    )


class TotpConfirmRequestSerializer(serializers.Serializer):
    backup_codes = serializers.ListField(
        child=serializers.CharField(),
        read_only=True,
    )
    input_code = serializers.CharField(
        trim_whitespace=True,
        write_only=True,
        max_length=12,
        error_messages={
            "required": "Please enter the code from your authenticator app.",
            "blank": "Please enter the code from your authenticator app.",
            "max_length": "That code is too long. Please enter the code shown in your authenticator app.",
        },
    )


# =========================================
# Password Management
# =========================================


class PasswordResetRequestSerializer(serializers.Serializer):
    email = _email_field()


class PasswordResetConfirmSerializer(PasswordConfirmationMixin, serializers.Serializer):
    password_field = "new_password"
    confirm_password_field = "confirm_new_password"

    uid = _uid_field()
    token = _token_field()
    new_password = _password_field(validators=[validate_password])
    confirm_new_password = _password_field()


class ChangePasswordSerializer(PasswordConfirmationMixin, serializers.Serializer):
    password_field = "new_password"
    confirm_password_field = "confirm_new_password"

    old_password = _password_field(min_length=None)
    new_password = _password_field(validators=[validate_password])
    confirm_new_password = _password_field()


# ========================================
# Email Management
# ========================================


class StartEmailChangeSerializer(serializers.Serializer):
    password = _password_field(min_length=None)


class RequestNewEmailSerializer(serializers.Serializer):
    old_email_otp = _otp_field()
    new_email = _email_field()


class ConfirmNewEmailSerializer(serializers.Serializer):
    new_email_otp = _otp_field()


# =======================================
# Account Recovery and Deletion
# =======================================


class AccountRecoverRequestSerializer(serializers.Serializer):
    email = _email_field()


class AccountRecoverConfirmSerializer(serializers.Serializer):
    uid = _uid_field()
    token = _token_field()


class AccountDeletionRequestSerializer(serializers.Serializer):
    password = _password_field(min_length=None)


# =======================================
# User Profile
# =======================================


class UserProfileSerializer(serializers.Serializer):
    username = serializers.CharField(
        required=False,
        allow_blank=True,
        allow_null=True,
        max_length=150,
        validators=[validate_username_format],
        error_messages={
            "max_length": "Username cannot be longer than {max_length} characters.",
        },
    )
    first_name = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=150,
        error_messages={
            "max_length": "First name cannot be longer than {max_length} characters.",
        },
    )
    last_name = serializers.CharField(
        required=False,
        allow_blank=True,
        max_length=150,
        error_messages={
            "max_length": "Last name cannot be longer than {max_length} characters.",
        },
    )
    email = serializers.EmailField(read_only=True)
    is_active = serializers.BooleanField(read_only=True)
    is_email_verified = serializers.BooleanField(read_only=True)
    is_banned = serializers.BooleanField(read_only=True)
    is_staff = serializers.BooleanField(read_only=True)
    is_deleted = serializers.BooleanField(read_only=True)

    def validate_username(self, value):
        if not value:
            return None

        user_model = get_user_model()
        username_taken = user_model._default_manager.filter(username__iexact=value)
        if self.instance is not None:
            username_taken = username_taken.exclude(pk=self.instance.pk)

        if username_taken.exists():
            raise serializers.ValidationError(
                {
                    "detail": "This username is already taken. Please choose a different one."
                }
            )
        return value

    def update(self, instance, validated_data):
        if not validated_data:
            return instance

        for field, value in validated_data.items():
            setattr(instance, field, value)

        try:
            instance.save(update_fields=list(validated_data))
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        return instance
