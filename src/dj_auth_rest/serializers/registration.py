"""
dj_auth_rest.serializers.registration
=====================================

Registration serializers for dj_auth_rest.
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.models import update_last_login
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers
from rest_framework_simplejwt.tokens import RefreshToken

from ..constants import (
    ACCOUNT_BANNED,
    ACCOUNT_DELETED,
    EMAIL_ALREADY_REGISTERED,
    EMAIL_ALREADY_VERIFIED,
    PASSWORD_INCORRECT,
    USERNAME_TAKEN,
    VERIFICATION_LINK_INVALID,
)
from ..models import TwoFactorAuth
from ..utils.email import decode_uid, email_verification_token_generator
from ..validators import validate_username as validate_username_format
from .common import (
    PasswordConfirmationMixin,
    _email_field,
    _ensure_current_user_is_unauthenticated,
    _password_field,
    _token_field,
    _uid_field,
)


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
