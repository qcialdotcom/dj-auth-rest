"""
dj_auth_rest.serializers.password_management
============================================

Password management serializers for dj_auth_rest.
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.db import transaction
from rest_framework import serializers
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.settings import api_settings as jwt_settings
from rest_framework_simplejwt.tokens import RefreshToken

from ..constants import (
    NEW_PASSWORD_SAME_AS_OLD,
    PASSWORD_INCORRECT,
    REFRESH_TOKEN_INVALID,
    RESET_LINK_INVALID,
)
from ..utils.email import decode_uid, password_reset_token_generator
from .common import (
    PasswordConfirmationMixin,
    SensitiveActionPasswordMixin,
    _email_field,
    _ensure_current_user_is_unauthenticated,
    _is_password_required,
    _password_field,
    _revoke_all_refresh_tokens,
    _token_field,
    _uid_field,
)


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


class ChangePasswordSerializer(
    SensitiveActionPasswordMixin, PasswordConfirmationMixin, serializers.Serializer
):
    current_password_field = "old_password"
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
        if _is_password_required() and not user.check_password(attrs["old_password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the password again.",
                    }
                }
            )
        if user.check_password(attrs["new_password"]):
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
