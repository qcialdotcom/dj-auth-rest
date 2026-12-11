"""
dj_auth_rest.serializers.authentication
=======================================

Authentication serializers for dj_auth_rest.
"""

from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.models import update_last_login
from django.db import transaction
from rest_framework import serializers
from rest_framework.exceptions import ValidationError
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.settings import api_settings as jwt_settings
from rest_framework_simplejwt.tokens import RefreshToken

from ..configs import settings
from ..constants import (
    BACKUP_CODE_INVALID,
    EMAIL_OTP_INVALID,
    LOGIN_CREDENTIALS_INVALID,
    OTP_LENGTH_INVALID,
    OTP_REQUIRED,
    REFRESH_TOKEN_INVALID,
    TOTP_CODE_INVALID,
    TOTP_CODE_REQUIRED,
    TOTP_NOT_SET_UP,
    TWO_FACTOR_NOT_ENABLED,
)
from ..models import EmailOtp, Purpose, Totp, TwoFactorAuth, TwoFactorAuthType
from ..signals import totp_failed, totp_recovery_code_failed
from ..utils.token import (
    TokenPurpose,
    get_user_from_challenge_token,
    issue_challenge_token,
)
from .common import (
    TWO_FACTOR_OPTIONS,
    ValueLabelOptionSerializer,
    _challenge_token_field,
    _email_field,
    _ensure_current_user_is_unauthenticated,
    _ensure_user_can_log_in,
    _otp_field,
    _password_field,
    _revoke_all_refresh_tokens,
    _two_factor_method_field,
)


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
