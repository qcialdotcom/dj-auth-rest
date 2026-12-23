"""
dj_auth_rest.serializers.email_management
=========================================

Email management serializers for dj_auth_rest.
"""

from django.contrib.auth import get_user_model
from rest_framework import serializers
from rest_framework.exceptions import ValidationError

from ..configs import settings
from ..constants import (
    EMAIL_ALREADY_REGISTERED,
    EMAIL_CHANGE_NOT_STARTED,
    EMAIL_OTP_INVALID,
    NEW_EMAIL_SAME_AS_CURRENT,
    OTP_LENGTH_INVALID,
    PASSWORD_INCORRECT,
)
from ..models import EmailOtp, PendingEmailChange, Purpose
from .common import (
    SensitiveActionPasswordMixin,
    _email_field,
    _is_password_required,
    _otp_field,
    _password_field,
)


def _is_email_taken(email, exclude_pk=None) -> bool:
    user_model = get_user_model()
    email_field = user_model.get_email_field_name()
    qs = user_model._default_manager.filter(**{f"{email_field}__iexact": email})
    if exclude_pk is not None:
        qs = qs.exclude(pk=exclude_pk)
    return qs.exists()


class RequestNewEmailSerializer(SensitiveActionPasswordMixin, serializers.Serializer):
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

        if _is_password_required() and not attrs["user"].check_password(
            attrs["password"]
        ):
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
