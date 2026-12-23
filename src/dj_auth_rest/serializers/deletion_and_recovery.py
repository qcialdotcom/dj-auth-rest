"""
dj_auth_rest.serializers.deletion_and_recovery
==============================================

Account recovery and deletion serializers for dj_auth_rest.
"""

from django.contrib.auth import get_user_model
from rest_framework import serializers
from rest_framework.exceptions import ValidationError

from ..configs import settings
from ..constants import PASSWORD_INCORRECT, RECOVERY_LINK_INVALID
from ..utils.email import account_recovery_token_generator, decode_uid
from .common import (
    SensitiveActionPasswordMixin,
    _email_field,
    _ensure_current_user_is_unauthenticated,
    _is_password_required,
    _password_field,
    _revoke_all_refresh_tokens,
    _token_field,
    _uid_field,
)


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


class AccountDeletionRequestSerializer(
    SensitiveActionPasswordMixin, serializers.Serializer
):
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
        self.user = validated_data["user"]
        self.user.mark_as_delete()

        _revoke_all_refresh_tokens(self.user)
        return {
            "message": f"Your account has been deleted. You can recover it within {settings.MODEL.USER.ACCOUNT_DELETION_RETENTION_DAYS} days."
        }
