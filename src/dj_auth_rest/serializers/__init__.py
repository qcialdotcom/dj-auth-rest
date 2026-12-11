"""
dj_auth_rest.serializers
========================

Serializers for dj_auth_rest.
"""

import uuid
from urllib.parse import parse_qs, urlparse

from botocore.exceptions import ClientError
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.models import update_last_login
from django.contrib.auth.password_validation import validate_password
from django.core.files.storage import default_storage
from django.core.validators import RegexValidator
from django.db import transaction
from rest_framework import serializers
from rest_framework.exceptions import ValidationError
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.settings import api_settings as jwt_settings
from rest_framework_simplejwt.token_blacklist.models import (
    BlacklistedToken,
    OutstandingToken,
)
from rest_framework_simplejwt.tokens import RefreshToken

from ..configs import settings
from ..constants import (
    ACCOUNT_BANNED,
    ACCOUNT_DELETED,
    ACCOUNT_INACTIVE,
    ALREADY_AUTHENTICATED,
    BACKUP_CODE_INVALID,
    DP_KEY_INVALID,
    DP_NOT_FOUND,
    DP_NOT_PRIVATE,
    DP_TOO_LARGE,
    DP_TYPE_INVALID,
    EMAIL_ALREADY_REGISTERED,
    EMAIL_ALREADY_VERIFIED,
    EMAIL_CHANGE_NOT_STARTED,
    EMAIL_NOT_VERIFIED,
    EMAIL_OTP_INVALID,
    LOGIN_CREDENTIALS_INVALID,
    NEW_EMAIL_SAME_AS_CURRENT,
    NEW_PASSWORD_SAME_AS_OLD,
    OTP_LENGTH_INVALID,
    OTP_REQUIRED,
    PASSWORD_INCORRECT,
    PASSWORDS_DO_NOT_MATCH,
    RECOVERY_LINK_INVALID,
    REFRESH_TOKEN_INVALID,
    RESET_LINK_INVALID,
    TOTP_ALREADY_SET_UP,
    TOTP_CODE_INVALID,
    TOTP_CODE_REQUIRED,
    TOTP_NOT_SET_UP,
    TWO_FACTOR_NOT_ENABLED,
    USERNAME_TAKEN,
    VERIFICATION_LINK_INVALID,
)
from ..models import (
    EmailOtp,
    PendingEmailChange,
    Purpose,
    Totp,
    TwoFactorAuth,
    TwoFactorAuthType,
)
from ..signals import totp_failed, totp_recovery_code_failed
from ..utils.email import (
    account_recovery_token_generator,
    decode_uid,
    email_verification_token_generator,
    password_reset_token_generator,
)
from ..utils.token import (
    TokenPurpose,
    get_user_from_challenge_token,
    issue_challenge_token,
)
from ..validators import validate_username as validate_username_format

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


# ===========================================
# Registration
# ===========================================


class RegisterSerializer(PasswordConfirmationMixin, serializers.Serializer):
    username = serializers.CharField(
        write_only=True,
        max_length=150,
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

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        return attrs

    def validate_email(self, value):
        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        if user_model._default_manager.filter(
            **{f"{email_field}__iexact": value}
        ).exists():
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This email is already in use. Please use a different email or log in.",
                        "developer_message": f"{EMAIL_ALREADY_REGISTERED}: Ask the user to use a different email or log in.",
                    }
                }
            )
        return value

    def validate_username(self, value):
        if not value:
            return None
        user_model = get_user_model()
        if user_model._default_manager.filter(username__iexact=value).exists():
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This username is already taken. Please choose a different one.",
                        "developer_message": f"{USERNAME_TAKEN}: Ask the user to enter a different username.",
                    }
                }
            )
        return value

    def create_necessary_user_related_objects(self, user):
        _, _ = TwoFactorAuth.objects.get_or_create(user=user)

    def create(self, validated_data):
        self.user = get_user_model()._default_manager.create_user(
            email=validated_data["email"],
            username=validated_data.get("username"),
            password=validated_data["password"],
        )
        self.create_necessary_user_related_objects(self.user)
        return {
            "message": "Registration successful. Please check your email to verify your account."
        }


class VerifyEmailSerializer(serializers.Serializer):
    uid = _uid_field()
    token = _token_field()
    password = _password_field(min_length=None)

    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        user_model = get_user_model()
        try:
            user = user_model._default_manager.get(pk=decode_uid(attrs["uid"]))
        except (TypeError, ValueError, OverflowError, user_model.DoesNotExist):
            user = None

        if user is None or not email_verification_token_generator.check_token(
            user, attrs["token"]
        ):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This verification link is not valid or has expired. Please ask for a new one.",
                        "developer_message": f"{VERIFICATION_LINK_INVALID}: Show the option to send the verification email again.",
                    }
                }
            )
        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )

        if user.is_email_verified:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This email is already verified. You can log in.",
                        "developer_message": f"{EMAIL_ALREADY_VERIFIED}: Send the user to the login screen.",
                    }
                }
            )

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
                        "user_message": "This account is marked for deletion. Please recover your account before verifying your email.",
                        "developer_message": f"{ACCOUNT_DELETED}: Send the user to the account recovery screen.",
                    }
                }
            )

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        user.mark_email_verified()

        if not user.is_active:
            return {}

        update_last_login(None, user)
        refresh = RefreshToken.for_user(user)
        return {
            "access_token": str(refresh.access_token),
            "refresh_token": str(refresh),
        }


class ResendVerificationEmailSerializer(serializers.Serializer):
    email = _email_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        user = user_model._default_manager.filter(
            **{f"{email_field}__iexact": attrs["email"]}
        ).first()

        if user is not None and user.is_email_verified:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This email is already verified. You can log in.",
                        "developer_message": f"{EMAIL_ALREADY_VERIFIED}: Send the user to the login screen.",
                    }
                }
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
    all_two_factor_options = ValueLabelOptionSerializer(many=True, read_only=True)
    available_two_factor_options = ValueLabelOptionSerializer(many=True, read_only=True)
    challenge_token = serializers.CharField(read_only=True)
    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        # if user.active is False, authenticate() will return None,
        # That's why we need to check the user manually and raise a clear error.
        user = authenticate(
            request=self.context.get("request"),
            email=attrs["email"].lower().strip(),
            password=attrs["password"],
        )
        if user is None:
            user_model = get_user_model()
            email_field = user_model.get_email_field_name()
            candidate = user_model._default_manager.filter(
                **{f"{email_field}__iexact": attrs["email"].lower().strip()}
            ).first()
            if candidate is None or not candidate.check_password(attrs["password"]):
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "The email or password is wrong. Please try again.",
                            "developer_message": f"{LOGIN_CREDENTIALS_INVALID}: Ask the user to check the email and password.",
                        }
                    }
                )
            user = candidate

        _ensure_user_can_log_in(user)

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=self.user)

        if two_factor_auth.is_enabled:
            return {
                "is_two_factor_enabled": True,
                "challenge_token": issue_challenge_token(
                    self.user, TokenPurpose.TWO_FACTOR_AUTH
                ),
            }

        update_last_login(None, self.user)
        refresh = RefreshToken.for_user(self.user)
        return {
            "is_two_factor_enabled": False,
            "access_token": str(refresh.access_token),
            "refresh_token": str(refresh),
        }

    def get_available_two_factor_options(self):
        available_options = []
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=self.user)
        if two_factor_auth.is_enabled:
            # Email is always available once 2FA is enabled
            available_options.append(
                {
                    "value": TwoFactorAuthType.EMAIL,
                    "label": TwoFactorAuthType.EMAIL.label,
                }
            )
            # Authenticator app only if the user has finished TOTP setup
            if two_factor_auth.is_totp_enabled:
                available_options.append(
                    {
                        "value": TwoFactorAuthType.TOTP,
                        "label": TwoFactorAuthType.TOTP.label,
                    }
                )
        return available_options

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data["all_two_factor_options"] = TWO_FACTOR_OPTIONS
        data["available_two_factor_options"] = self.get_available_two_factor_options()
        return data


class ChooseTwoFactorMethodSerializer(serializers.Serializer):
    challenge_token = _challenge_token_field()
    method = _two_factor_method_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        try:
            user = get_user_from_challenge_token(
                attrs["challenge_token"], TokenPurpose.TWO_FACTOR_AUTH
            )
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        _ensure_user_can_log_in(user)

        # Two-factor must be enabled
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)
        if not two_factor_auth.is_enabled:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Two-step login is not turned on for this account.",
                        "developer_message": f"{TWO_FACTOR_NOT_ENABLED}: Do not ask for a verification method.",
                    }
                }
            )

        # Authenticator app (TOTP) must be set up to choose it
        if (
            attrs["method"] == TwoFactorAuthType.TOTP
            and not two_factor_auth.is_totp_enabled
        ):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The authenticator app is not set up for this account. Please choose another method.",
                        "developer_message": f"{TOTP_NOT_SET_UP}: Ask the user to choose the email method.",
                    }
                }
            )

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        self.otp = None

        if validated_data["method"] == TwoFactorAuthType.EMAIL:
            try:
                self.otp = EmailOtp.generate_otp(self.user, Purpose.TWO_FACTOR_AUTH)
            except ValidationError as exc:
                raise serializers.ValidationError(serializers.as_serializer_error(exc))

            return {
                "message": "A verification code has been sent to your email address. Please check your inbox or spam folder.",
            }

        return {
            "message": "Please enter the verification code from your authenticator app.",
        }


class VerifyTwoFactorSerializer(serializers.Serializer):
    challenge_token = _challenge_token_field()
    method = _two_factor_method_field()
    otp = _otp_field(required=False, allow_blank=True, allow_null=True)
    backup_code = serializers.CharField(
        required=False, allow_blank=True, allow_null=True
    )
    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        method = attrs["method"]
        otp = attrs.get("otp")
        backup_code = attrs.get("backup_code")

        try:
            user = get_user_from_challenge_token(
                attrs["challenge_token"], TokenPurpose.TWO_FACTOR_AUTH
            )
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        _ensure_user_can_log_in(user)

        # Two-factor must be enabled
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)
        if not two_factor_auth.is_enabled:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Two-step login is not turned on for this account.",
                        "developer_message": f"{TWO_FACTOR_NOT_ENABLED}: Do not ask for a verification code.",
                    }
                }
            )

        # Email method
        if method == TwoFactorAuthType.EMAIL:
            if not otp:
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "Please enter the code we sent to your email.",
                            "developer_message": f"{OTP_REQUIRED}: Ask the user to enter the email code.",
                        }
                    }
                )

            if len(str(otp)) != settings.MODEL.EMAIL_OTP.LENGTH:
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": f"The code must be exactly {settings.MODEL.EMAIL_OTP.LENGTH} digits.",
                            "developer_message": f"{OTP_LENGTH_INVALID}: The code must be exactly {settings.MODEL.EMAIL_OTP.LENGTH} digits.",
                        }
                    }
                )
            if not EmailOtp.is_otp_valid(otp, user, Purpose.TWO_FACTOR_AUTH):
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "This email code is wrong or too old. Please try again or ask for a new code.",
                            "developer_message": f"{EMAIL_OTP_INVALID}: Ask the user to try again or request a new code.",
                        }
                    }
                )

        # Authenticator app (TOTP) method
        elif method == TwoFactorAuthType.TOTP:
            if not two_factor_auth.is_totp_enabled:
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "The authenticator app is not set up for this account. Please choose another method.",
                            "developer_message": f"{TOTP_NOT_SET_UP}: Ask the user to choose the email method.",
                        }
                    }
                )
            if not (otp or backup_code):
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "Please enter the code from your authenticator app or a backup code.",
                            "developer_message": f"{TOTP_CODE_REQUIRED}: Ask the user for the app code or a backup code.",
                        }
                    }
                )
            if otp:
                if not Totp.verify_totp_code(user, otp):
                    totp_failed.send(sender=self.__class__, user=user)
                    raise serializers.ValidationError(
                        {
                            "detail": {
                                "user_message": "This app code is wrong or too old. Please check your app and try again.",
                                "developer_message": f"{TOTP_CODE_INVALID}: Ask the user to enter a new code.",
                            }
                        }
                    )
            elif not Totp.verify_backup_code(user, backup_code):
                totp_recovery_code_failed.send(sender=self.__class__, user=user)
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "This backup code is wrong or was already used. Please try another one.",
                            "developer_message": f"{BACKUP_CODE_INVALID}: Ask the user to enter a different backup code.",
                        }
                    }
                )

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        update_last_login(None, self.user)
        refresh = RefreshToken.for_user(self.user)
        return {
            "access_token": str(refresh.access_token),
            "refresh_token": str(refresh),
        }


class LogoutSerializer(serializers.Serializer):
    refresh_token = serializers.CharField(
        write_only=True,
        error_messages={
            "required": "Refresh token is required to log out.",
            "blank": "Refresh token is required to log out.",
            "null": "Refresh token is required to log out.",
        },
    )
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user

        try:
            refresh = RefreshToken(attrs["refresh_token"])
        except TokenError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your login is not valid anymore. Please log in again.",
                        "developer_message": f"{REFRESH_TOKEN_INVALID}: Clear the saved login and send the user to the login screen.",
                    }
                }
            )

        # The refresh token must belong to the logged-in user
        if str(refresh[jwt_settings.USER_ID_CLAIM]) != str(user.pk):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your login is not valid anymore. Please log in again.",
                        "developer_message": f"{REFRESH_TOKEN_INVALID}: Clear the saved login and send the user to the login screen.",
                    }
                }
            )

        attrs["user"] = user
        attrs["refresh"] = refresh
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        try:
            validated_data["refresh"].blacklist()
        except TokenError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your login is not valid anymore. Please log in again.",
                        "developer_message": f"{REFRESH_TOKEN_INVALID}: Clear the saved login and send the user to the login screen.",
                    }
                }
            )
        return {
            "message": "You have been logged out successfully. Please log in again to continue."
        }


class LogoutFromAllDevicesSerializer(serializers.Serializer):
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        attrs["user"] = self.context["request"].user
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        with transaction.atomic():
            _revoke_all_refresh_tokens(self.user)
        return {
            "message": "You have been logged out from all devices successfully. Please log in again to continue."
        }


class LogoutFromAllDevicesExceptCurrentSerializer(serializers.Serializer):
    refresh_token = serializers.CharField(
        write_only=True,
        error_messages={
            "required": "Refresh token is required to log out from other devices.",
            "blank": "Refresh token is required to log out from other devices.",
            "null": "Refresh token is required to log out from other devices.",
        },
    )
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user

        try:
            refresh = RefreshToken(attrs["refresh_token"])
        except TokenError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your login is not valid anymore. Please log in again.",
                        "developer_message": f"{REFRESH_TOKEN_INVALID}: Clear the saved login and send the user to the login screen.",
                    }
                }
            )

        # The refresh token must belong to the logged-in user
        if str(refresh[jwt_settings.USER_ID_CLAIM]) != str(user.pk):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your login is not valid anymore. Please log in again.",
                        "developer_message": f"{REFRESH_TOKEN_INVALID}: Clear the saved login and send the user to the login screen.",
                    }
                }
            )

        attrs["user"] = user
        attrs["refresh"] = refresh
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        with transaction.atomic():
            _revoke_all_refresh_tokens(
                self.user, exclude_token=validated_data["refresh"]
            )
        return {
            "message": "You have been logged out from all other devices successfully."
        }


# =========================================
# Two-Factor Authentication Management
# =========================================


class EnableTwoFactorSerializer(serializers.Serializer):
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )
        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)
        two_factor_auth.is_enabled = True
        two_factor_auth.save(update_fields=["is_enabled"])
        return {
            "message": "Two-factor authentication has been enabled. You can now set up your authenticator app or use email verification."
        }


class DisableTwoFactorSerializer(serializers.Serializer):
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )
        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)
        two_factor_auth.is_enabled = False
        two_factor_auth.save(update_fields=["is_enabled"])
        return {
            "message": "Two-factor authentication has been disabled. You will no longer be prompted for verification codes."
        }


class GetTwoFactorAuthMethodsSerializer(serializers.Serializer):
    all_two_factor_options = ValueLabelOptionSerializer(many=True, read_only=True)
    available_two_factor_options = ValueLabelOptionSerializer(many=True, read_only=True)

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data["all_two_factor_options"] = TWO_FACTOR_OPTIONS
        user = self.context["request"].user
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)
        available_options = []
        # Email is always available once 2FA is enabled, TOTP only if set up
        if two_factor_auth.is_enabled:
            available_options.append(
                {
                    "value": TwoFactorAuthType.EMAIL,
                    "label": TwoFactorAuthType.EMAIL.label,
                }
            )
            # Authenticator app only if the user has finished TOTP setup
            if two_factor_auth.is_totp_enabled:
                available_options.append(
                    {
                        "value": TwoFactorAuthType.TOTP,
                        "label": TwoFactorAuthType.TOTP.label,
                    }
                )
        data["available_two_factor_options"] = available_options
        return data


class SetDefaultTwoFactorAuthMethodSerializer(serializers.Serializer):
    method = _two_factor_method_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)
        if not two_factor_auth.is_enabled:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Two-step login is not turned on for this account.",
                        "developer_message": f"{TWO_FACTOR_NOT_ENABLED}: Ask the user to turn on two-step login first.",
                    }
                }
            )
        if (
            attrs["method"] == TwoFactorAuthType.TOTP
            and not two_factor_auth.is_totp_enabled
        ):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The authenticator app is not set up for this account.",
                        "developer_message": f"{TOTP_NOT_SET_UP}: Ask the user to set up the authenticator app first.",
                    }
                }
            )
        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)
        two_factor_auth.default_method = validated_data["method"]
        two_factor_auth.save(update_fields=["default_method"])
        return {
            "message": f"Default two-factor authentication method has been set to {TwoFactorAuthType(validated_data['method']).label}."
        }


class TotpCreateResponseSerializer(serializers.Serializer):
    password = _password_field(min_length=None)
    uri = serializers.CharField(read_only=True)
    secret = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )

        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)

        if not two_factor_auth.is_enabled:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Two-step login is not turned on for this account.",
                        "developer_message": f"{TWO_FACTOR_NOT_ENABLED}: Ask the user to turn on two-step login first.",
                    }
                }
            )

        if two_factor_auth.is_totp_enabled:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "An authenticator app is already set up for this account.",
                        "developer_message": f"{TOTP_ALREADY_SET_UP}: Do not start the setup again.",
                    }
                }
            )
        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        try:
            uri = Totp.create_totp_setup(user)
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))
        return {
            "uri": uri,
            "secret": parse_qs(urlparse(uri).query)["secret"][0],
        }


class TotpConfirmRequestSerializer(serializers.Serializer):
    backup_codes = serializers.ListField(
        child=serializers.CharField(),
        read_only=True,
    )
    otp = _otp_field()

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user

        if not Totp.verify_totp_code(user, attrs["otp"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This code is wrong or too old. Please check your app and try again.",
                        "developer_message": f"{TOTP_CODE_INVALID}: Ask the user to enter a new code.",
                    }
                }
            )
        return attrs

    def create(self, validated_data):
        user = self.context["request"].user
        try:
            backup_codes = Totp.confirm_totp_setup(user, validated_data["otp"])
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))
        return {"backup_codes": backup_codes}


class TotpRequestBackupCodesAgainSerializer(serializers.Serializer):
    password = _password_field(min_length=None)
    backup_codes = serializers.ListField(
        child=serializers.CharField(),
        read_only=True,
    )

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )
        two_factor_auth, _ = TwoFactorAuth.objects.get_or_create(user=user)
        if not two_factor_auth.is_totp_enabled:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The authenticator app is not set up for this account.",
                        "developer_message": f"{TOTP_NOT_SET_UP}: Ask the user to set up the authenticator app first.",
                    }
                }
            )
        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        try:
            backup_codes = Totp.rotate_backup_codes(user)
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))
        return {"backup_codes": backup_codes}


class DisableTotpSerializer(serializers.Serializer):
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )
        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        user = validated_data["user"]
        try:
            Totp.disable_totp(user)
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))
        return {
            "message": "Authenticator app has been disabled. Your backup codes are no longer valid."
        }


# =========================================
# Password Management
# =========================================


class PasswordResetRequestSerializer(serializers.Serializer):
    email = _email_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        user = user_model._default_manager.filter(
            **{f"{email_field}__iexact": attrs["email"]}
        ).first()

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        return {
            "message": "If an account with this email exists, a password reset email has been sent"
        }


class PasswordResetConfirmSerializer(PasswordConfirmationMixin, serializers.Serializer):
    password_field = "new_password"
    confirm_password_field = "confirm_new_password"

    uid = _uid_field()
    token = _token_field()
    new_password = _password_field(validators=[validate_password])
    confirm_new_password = _password_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        user_model = get_user_model()
        try:
            user = user_model._default_manager.get(pk=decode_uid(attrs["uid"]))
        except (TypeError, ValueError, OverflowError, user_model.DoesNotExist):
            user = None

        if user is None or not password_reset_token_generator.check_token(
            user, attrs["token"]
        ):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This password reset link is not valid or has expired. Please ask for a new one.",
                        "developer_message": f"{RESET_LINK_INVALID}: Send the user to the forgot password screen.",
                    }
                }
            )

        validate_password(attrs["new_password"], user)

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        with transaction.atomic():
            self.user.set_password(validated_data["new_password"])
            self.user.save(update_fields=["password"])
            _revoke_all_refresh_tokens(self.user)
        return {
            "message": "Your password has been reset successfully. Please log in with your new password."
        }


class ChangePasswordSerializer(PasswordConfirmationMixin, serializers.Serializer):
    password_field = "new_password"
    confirm_password_field = "confirm_new_password"

    old_password = _password_field(min_length=None)
    new_password = _password_field(validators=[validate_password])
    confirm_new_password = _password_field()
    refresh_token = serializers.CharField(
        write_only=True,
        error_messages={
            "required": "Refresh token is required to change your password.",
            "blank": "Refresh token is required to change your password.",
        },
    )
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if not user.check_password(attrs["old_password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )
        if attrs["old_password"] == attrs["new_password"]:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your new password must be different from your old password.",
                        "developer_message": f"{NEW_PASSWORD_SAME_AS_OLD}: Ask the user to enter a different new password.",
                    }
                }
            )

        validate_password(attrs["new_password"], user)

        try:
            refresh = RefreshToken(attrs["refresh_token"])
        except TokenError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your login is not valid anymore. Please log in again.",
                        "developer_message": f"{REFRESH_TOKEN_INVALID}: Clear the saved login and send the user to the login screen.",
                    }
                }
            )

        # The refresh token must belong to the logged-in user
        if str(refresh[jwt_settings.USER_ID_CLAIM]) != str(user.pk):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your login is not valid anymore. Please log in again.",
                        "developer_message": f"{REFRESH_TOKEN_INVALID}: Clear the saved login and send the user to the login screen.",
                    }
                }
            )

        attrs["user"] = user
        attrs["refresh"] = refresh
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        with transaction.atomic():
            self.user.set_password(validated_data["new_password"])
            self.user.save(update_fields=["password"])

            # Log out every other device, keep this one
            _revoke_all_refresh_tokens(
                self.user, exclude_token=validated_data["refresh"]
            )
        return {"message": "Your password has been changed successfully."}


# ========================================
# Email Management
# ========================================


def _is_email_taken(email, exclude_pk=None) -> bool:
    user_model = get_user_model()
    email_field = user_model.get_email_field_name()
    qs = user_model._default_manager.filter(**{f"{email_field}__iexact": email})
    if exclude_pk is not None:
        qs = qs.exclude(pk=exclude_pk)
    return qs.exists()


class RequestNewEmailSerializer(serializers.Serializer):
    new_email = _email_field()
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate_new_email(self, value):
        value = value.lower().strip()
        user = self.context["request"].user
        if value == user.email.lower():
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your new email must be different from your current email.",
                        "developer_message": f"{NEW_EMAIL_SAME_AS_CURRENT}: Ask the user to enter a different email.",
                    }
                }
            )
        if _is_email_taken(value):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This email is already in use. Please use a different email.",
                        "developer_message": f"{EMAIL_ALREADY_REGISTERED}: Ask the user to use a different email.",
                    }
                }
            )
        return value

    def validate(self, attrs):
        attrs = super().validate(attrs)

        attrs["user"] = self.context["request"].user

        if not attrs["user"].check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        self.new_email = validated_data["new_email"]

        try:
            self.otp = EmailOtp.generate_otp(self.user, Purpose.EMAIL_VERIFICATION)
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        PendingEmailChange.objects.update_or_create(
            user=self.user, defaults={"new_email": self.new_email}
        )

        return {
            "message": "A verification code has been sent to your new email address. Please check your inbox or spam folder."
        }


class ConfirmNewEmailSerializer(serializers.Serializer):
    new_email_otp = _otp_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user

        if len(str(attrs["new_email_otp"])) != settings.MODEL.EMAIL_OTP.LENGTH:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"The code must be exactly {settings.MODEL.EMAIL_OTP.LENGTH} digits.",
                        "developer_message": f"{OTP_LENGTH_INVALID}: The code must be exactly {settings.MODEL.EMAIL_OTP.LENGTH} digits.",
                    }
                }
            )

        pending = PendingEmailChange.objects.filter(user=user).first()
        if pending is None or not pending.new_email:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "No email change is in progress. Please start again.",
                        "developer_message": f"{EMAIL_CHANGE_NOT_STARTED}: Send the user to the change email screen.",
                    }
                }
            )

        # Re-check: someone may have taken this email since the code was sent
        if _is_email_taken(pending.new_email, exclude_pk=user.pk):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Someone else registered this email before you could verify it. Please start again with a different email.",
                        "developer_message": f"{EMAIL_ALREADY_REGISTERED}: Ask the user to start again with a different email.",
                    }
                }
            )

        if not EmailOtp.is_otp_valid(
            attrs["new_email_otp"], user, Purpose.EMAIL_VERIFICATION
        ):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This code is wrong or too old. Please try again or ask for a new code.",
                        "developer_message": f"{EMAIL_OTP_INVALID}: Ask the user to try again or request a new code.",
                    }
                }
            )

        attrs["user"] = user
        attrs["pending"] = pending
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        pending = validated_data["pending"]

        self.user.email = pending.new_email
        try:
            self.user.save(update_fields=["email"])
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        pending.delete()

        return {"message": "Your email address has been changed successfully."}


# =======================================
# Account Recovery and Deletion
# =======================================


class AccountRecoverRequestSerializer(serializers.Serializer):
    email = _email_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        user = user_model._default_manager.filter(
            **{f"{email_field}__iexact": attrs["email"]}
        ).first()

        # Don't reveal whether the email exists or is eligible for recovery
        if user is None or not user.is_eligible_for_recovery():
            user = None

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        return {
            "message": "If a deleted account with this email can be recovered, a recovery email has been sent."
        }


class AccountRecoverConfirmSerializer(serializers.Serializer):
    uid = _uid_field()
    token = _token_field()
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        _ensure_current_user_is_unauthenticated(self.context["request"])

        user_model = get_user_model()
        try:
            user = user_model._default_manager.get(pk=decode_uid(attrs["uid"]))
        except (TypeError, ValueError, OverflowError, user_model.DoesNotExist):
            user = None

        if (
            user is None
            or not account_recovery_token_generator.check_token(user, attrs["token"])
            or not user.is_eligible_for_recovery()
        ):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This recovery link is not valid or has expired. Please ask for a new one.",
                        "developer_message": f"{RECOVERY_LINK_INVALID}: Send the user to the account recovery screen.",
                    }
                }
            )

        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        try:
            self.user.restore()
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))
        return {
            "message": "Your account has been recovered successfully. You can now log in."
        }


class AccountDeletionRequestSerializer(serializers.Serializer):
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )
        attrs["user"] = user
        return attrs

    def create(self, validated_data):
        self.user = validated_data["user"]
        self.user.mark_as_delete()

        _revoke_all_refresh_tokens(self.user)
        return {
            "message": f"Your account has been deleted. You can recover it within {settings.MODEL.USER.ACCOUNT_DELETION_RETENTION_DAYS} days."
        }


# =======================================
# User Profile
# =======================================


def _allowed_dp_types_label():
    types = [
        content_type.split("/")[-1].upper()
        for content_type in settings.MODEL.USER.ALLOWED_DP_TYPES
    ]
    if len(types) == 1:
        return types[0]
    return f"{', '.join(types[:-1])} or {types[-1]}"


def _storage_client():
    return default_storage.connection.meta.client, default_storage.bucket_name


def _dp_url(dp):
    """
    Always return a presigned URL for the DP, even if the storage is set to
    unsigned URLs (querystring_auth=False). The expiry comes from
    DP_QUERYSTRING_EXPIRATION_SECONDS, not from the storage default.
    """
    if not dp:
        return None
    client, bucket = _storage_client()
    return client.generate_presigned_url(
        "get_object",
        Params={"Bucket": bucket, "Key": dp.name},
        ExpiresIn=settings.MODEL.USER.DP_QUERYSTRING_EXPIRATION_SECONDS,
    )


def _force_private(name):
    """
    Make a file in S3 private.

    We call this to be safe. If someone changes the default ACL in STORAGES
    to a public one (for example "public-read"), the file could become public
    by mistake. This function sets it back to private.

    Args:
        name (str): The file key (path) inside the bucket.

    Raises:
        ClientError: If S3 returns an error other than "ACLs not supported".
            Before we raise it, we delete the file, so no file is left
            with the wrong access setting.
    """
    client, bucket = _storage_client()
    try:
        client.put_object_acl(Bucket=bucket, Key=name, ACL="private")
    except ClientError as exc:
        # Some buckets have ACLs turned off ("Bucket owner enforced").
        # In that case S3 refuses ACL calls, but every file is already
        # private. So this error is safe to ignore.
        if exc.response["Error"]["Code"] != "AccessControlListNotSupported":
            # Unknown error: we cannot be sure the file is private.
            # Delete it to be safe, then raise the error again.
            client.delete_object(Bucket=bucket, Key=name)
            raise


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

    dp_url = serializers.SerializerMethodField(read_only=True)
    is_dp_private = serializers.BooleanField()

    def get_dp_url(self, obj) -> str | None:
        return _dp_url(obj.dp)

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
                    "detail": {
                        "user_message": "This username is already taken. Please choose a different one.",
                        "developer_message": f"{USERNAME_TAKEN}: Ask the user to enter a different username.",
                    }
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


class DpServerUploadSerializer(serializers.Serializer):
    dp = serializers.ImageField(
        write_only=True,
        allow_empty_file=False,
        error_messages={
            "required": "Please choose an image to upload.",
            "empty": "The uploaded file is empty.",
            "invalid_image": f"Please upload a valid image ({_allowed_dp_types_label()}).",
        },
    )
    dp_url = serializers.SerializerMethodField(read_only=True)

    def get_dp_url(self, obj) -> str | None:
        return _dp_url(obj.dp)

    def validate_dp(self, value):
        if value.content_type not in settings.MODEL.USER.ALLOWED_DP_TYPES:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Please upload a {_allowed_dp_types_label()} image.",
                        "developer_message": f"{DP_TYPE_INVALID}: Ask the user to choose an image in an allowed format.",
                    }
                }
            )

        max_size = settings.MODEL.USER.MAX_DP_SIZE_BYTES
        if value.size > max_size:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Image cannot be larger than {max_size / (1024 * 1024):g} MB.",
                        "developer_message": f"{DP_TOO_LARGE}: Ask the user to choose a smaller image.",
                    }
                }
            )
        return value

    def update(self, instance, validated_data):
        old_name = instance.dp.name if instance.dp else None

        instance.dp = validated_data["dp"]
        try:
            instance.save(update_fields=["dp"])
        except ValidationError as exc:
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        try:
            _force_private(instance.dp.name)
        except ClientError:
            instance.dp = old_name or None
            instance.save(update_fields=["dp"])
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "We could not save your image. Please try again.",
                        "developer_message": f"{DP_NOT_PRIVATE}: Could not make the image private. Try again.",
                    }
                }
            )

        # Remove the previous image from storage
        if old_name and old_name != instance.dp.name:
            instance.dp.storage.delete(old_name)

        return instance


def _image_type(header):
    if header.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if header.startswith(b"BM"):
        return "image/bmp"
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if header.startswith(b"\x00\x00\x01\x00"):
        return "image/x-icon"
    if header[4:8] == b"ftyp":
        if header[8:12] in (b"avif", b"avis"):
            return "image/avif"
        if header[8:12] in (b"heic", b"heix", b"hevc", b"hevx"):
            return "image/heic"
        if header[8:12] in (b"mif1", b"msf1"):
            return "image/heif"
    return None


class DpPresignedUploadUrlSerializer(serializers.Serializer):
    content_type = serializers.ChoiceField(
        choices=list(settings.MODEL.USER.ALLOWED_DP_TYPES),
        write_only=True,
        error_messages={
            "required": "Please tell us the image type.",
            "invalid_choice": f"Please upload a {_allowed_dp_types_label()} image.",
        },
    )
    upload_url = serializers.CharField(read_only=True)
    fields = serializers.DictField(child=serializers.CharField(), read_only=True)
    key = serializers.CharField(read_only=True)
    expires_in = serializers.IntegerField(read_only=True)

    def create(self, validated_data):
        user = self.context["request"].user
        content_type = validated_data["content_type"]
        extension = settings.MODEL.USER.ALLOWED_DP_TYPES[content_type]
        folder = settings.MODEL.USER.IMAGE_UPLOAD_FOLDER.TEMPORARY
        key = f"{folder}{user.pk}/{uuid.uuid4().hex}.{extension}"

        client, bucket = _storage_client()
        expires_in = settings.MODEL.USER.DP_QUERYSTRING_EXPIRATION_SECONDS
        post = client.generate_presigned_post(
            Bucket=bucket,
            Key=key,
            Fields={"Content-Type": content_type},
            Conditions=[
                {"Content-Type": content_type},
                ["content-length-range", 1, settings.MODEL.USER.MAX_DP_SIZE_BYTES],
            ],
            ExpiresIn=expires_in,
        )
        return {
            "upload_url": post["url"],
            "fields": post["fields"],
            "key": key,
            "expires_in": expires_in,
        }


class DpPresignedUploadConfirmSerializer(serializers.Serializer):
    key = serializers.CharField(
        write_only=True,
        error_messages={
            "required": "The uploaded image key is missing.",
            "blank": "The uploaded image key is missing.",
        },
    )
    dp_url = serializers.SerializerMethodField(read_only=True)

    def get_dp_url(self, obj) -> str | None:
        return _dp_url(obj.dp)

    def validate_key(self, value):
        user = self.context["request"].user
        folder = settings.MODEL.USER.IMAGE_UPLOAD_FOLDER.TEMPORARY
        if ".." in value or not value.startswith(f"{folder}{user.pk}/"):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This image could not be used. Please upload it again.",
                        "developer_message": f"{DP_KEY_INVALID}: Send the key returned by the presigned upload URL endpoint.",
                    }
                }
            )

        client, bucket = _storage_client()
        try:
            # Read only the first 12 bytes of the file. This also tells us the full file size.
            head = client.get_object(Bucket=bucket, Key=value, Range="bytes=0-11")
        except ClientError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "We could not find the uploaded image. Please upload it again.",
                        "developer_message": f"{DP_NOT_FOUND}: Upload the file to the presigned URL before confirming.",
                    }
                }
            )

        _force_private(value)

        max_size = settings.MODEL.USER.MAX_DP_SIZE_BYTES
        if int(head["ContentRange"].split("/")[-1]) > max_size:
            client.delete_object(Bucket=bucket, Key=value)
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Image cannot be larger than {max_size / (1024 * 1024):g} MB.",
                        "developer_message": f"{DP_TOO_LARGE}: Ask the user to choose a smaller image.",
                    }
                }
            )

        # Check what the file really is. Do not trust the type sent by the user.
        content_type = _image_type(head["Body"].read())

        if content_type not in settings.MODEL.USER.ALLOWED_DP_TYPES:
            client.delete_object(Bucket=bucket, Key=value)
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Please upload a {_allowed_dp_types_label()} image.",
                        "developer_message": f"{DP_TYPE_INVALID}: Upload a valid image in an allowed format.",
                    }
                }
            )

        return {"temp_key": value, "etag": head["ETag"], "content_type": content_type}

    def update(self, instance, validated_data):
        upload = validated_data["key"]
        old_name = instance.dp.name if instance.dp else None
        extension = settings.MODEL.USER.ALLOWED_DP_TYPES[upload["content_type"]]
        folder = settings.MODEL.USER.IMAGE_UPLOAD_FOLDER.PROFILE_PICTURE
        new_name = f"{folder}{instance.pk}/{uuid.uuid4().hex}.{extension}"

        # Copy the file to a new place. The user cannot upload to this new place.
        # If the file was changed after we checked it, the copy will fail.
        client, bucket = _storage_client()
        try:
            client.copy_object(
                Bucket=bucket,
                Key=new_name,
                CopySource={"Bucket": bucket, "Key": upload["temp_key"]},
                CopySourceIfMatch=upload["etag"],
                ContentType=upload["content_type"],
                MetadataDirective="REPLACE",
                ACL="private",  # always private
            )
        except ClientError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This image could not be used. Please upload it again.",
                        "developer_message": f"{DP_NOT_FOUND}: Upload the file again.",
                    }
                }
            )

        instance.dp.name = new_name
        try:
            instance.save(update_fields=["dp"])
        except ValidationError as exc:
            client.delete_object(Bucket=bucket, Key=new_name)
            raise serializers.ValidationError(serializers.as_serializer_error(exc))

        client.delete_object(Bucket=bucket, Key=upload["temp_key"])

        # Remove the previous image from storage
        if old_name:
            instance.dp.storage.delete(old_name)

        return instance
