"""
dj_auth_rest.serializers.two_factor_auth_management
===================================================

Two-factor authentication management serializers for dj_auth_rest.
"""

from urllib.parse import parse_qs, urlparse

from rest_framework import serializers
from rest_framework.exceptions import ValidationError

from ..constants import (
    PASSWORD_INCORRECT,
    TOTP_ALREADY_SET_UP,
    TOTP_CODE_INVALID,
    TOTP_NOT_SET_UP,
    TWO_FACTOR_NOT_ENABLED,
)
from ..models import Totp, TwoFactorAuth, TwoFactorAuthType
from .common import (
    TWO_FACTOR_OPTIONS,
    SensitiveActionPasswordMixin,
    ValueLabelOptionSerializer,
    _is_password_required,
    _otp_field,
    _password_field,
    _two_factor_method_field,
)


class EnableTwoFactorSerializer(SensitiveActionPasswordMixin, serializers.Serializer):
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if _is_password_required() and not user.check_password(attrs["password"]):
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


class DisableTwoFactorSerializer(SensitiveActionPasswordMixin, serializers.Serializer):
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if _is_password_required() and not user.check_password(attrs["password"]):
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


class TotpCreateResponseSerializer(
    SensitiveActionPasswordMixin, serializers.Serializer
):
    password = _password_field(min_length=None)
    uri = serializers.CharField(read_only=True)
    secret = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if _is_password_required() and not user.check_password(attrs["password"]):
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


class TotpRequestBackupCodesAgainSerializer(
    SensitiveActionPasswordMixin, serializers.Serializer
):
    password = _password_field(min_length=None)
    backup_codes = serializers.ListField(
        child=serializers.CharField(),
        read_only=True,
    )

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if _is_password_required() and not user.check_password(attrs["password"]):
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


class DisableTotpSerializer(SensitiveActionPasswordMixin, serializers.Serializer):
    password = _password_field(min_length=None)
    message = serializers.CharField(read_only=True)

    def validate(self, attrs):
        attrs = super().validate(attrs)

        user = self.context["request"].user
        if _is_password_required() and not user.check_password(attrs["password"]):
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
