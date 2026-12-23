"""
dj_auth_rest.serializers.social.google
======================================

Serializers for handling Google social authentication flows, including login, linking, and unlinking of Google accounts.
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.db import IntegrityError, transaction
from django.utils import timezone
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from rest_framework import serializers
from rest_framework.exceptions import APIException

from ...configs import SOCIAL_AUTH_GOOGLE, settings
from ...constants import (
    IMPROPER_CONFIGURATION,
    SOCIAL_ACCOUNT_ALREADY_LINKED,
    SOCIAL_ACCOUNT_EMAIL_MISSING,
    SOCIAL_ACCOUNT_EMAIL_NOT_VERIFIED,
    TOKEN_INVALID,
)
from ...models import SocialAccountLinked, SocialAccountProvider
from ..common import _ensure_current_user_is_unauthenticated, _ensure_user_can_log_in
from . import (
    BaseSocialAuthSerializer,
    BaseUnlinkAuthSerializer,
    LinkPasswordMixin,
)


class BaseGoogleAuthSerializer(BaseSocialAuthSerializer):
    """
    Base serializer for Google authentication flows.

    Validates Google ID tokens and exposes verified user
    information for downstream operations.
    """

    token = serializers.CharField(write_only=True)

    # Token and credential related claims that must never be stored.
    CREDENTIAL_CLAIMS = frozenset(
        {
            "iss",
            "aud",
            "azp",
            "sub",
            "exp",
            "iat",
            "nbf",
            "jti",
            "at_hash",
            "c_hash",
            "nonce",
        }
    )

    @classmethod
    def _get_extra_data(cls, user_info):
        """Return the Google user info without token/credential claims."""

        return {k: v for k, v in user_info.items() if k not in cls.CREDENTIAL_CLAIMS}

    def validate_token(self, value):
        """Validate a Google ID token."""

        client_id = settings.SOCIAL_AUTH.PROVIDER_SETTINGS[
            SOCIAL_AUTH_GOOGLE
        ].GOOGLE_CLIENT_ID

        if not client_id:
            raise APIException(
                {
                    "detail": {
                        "user_message": "This sign-in method is not available right now. Please try another way.",
                        "developer_message": f"{IMPROPER_CONFIGURATION}: Set GOOGLE_CLIENT_ID on the server.",
                    }
                }
            )

        try:
            user_info = id_token.verify_oauth2_token(
                value,
                google_requests.Request(),
                client_id,
            )

        except ValueError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Google sign-in could not be completed. Please try again.",
                        "developer_message": f"{TOKEN_INVALID}: The Google ID token is invalid or expired. Ask the user to sign in with Google again.",
                    }
                }
            )

        email = user_info.get("email")

        if not email:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "We could not get your email address from Google. Please try again.",
                        "developer_message": f"{SOCIAL_ACCOUNT_EMAIL_MISSING}: Google did not return an email address. Check the requested scopes.",
                    }
                }
            )

        if not user_info.get("email_verified"):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your Google email address is not verified. Please verify it with Google and try again.",
                        "developer_message": f"{SOCIAL_ACCOUNT_EMAIL_NOT_VERIFIED}: Ask the user to verify their email address with Google.",
                    }
                }
            )

        self._user_info = user_info

        return value


class LoginOrRegisterGoogleAuthSerializer(BaseGoogleAuthSerializer):
    """
    Authenticate a user using a Google account.

    Logs in the existing linked user when available, otherwise
    registers a new user account and Google association.
    """

    # True when this login linked the provider to an already existing user.
    auto_linked = False

    def create(self, validated_data):
        """Log in the user if the Google account is linked, otherwise register."""

        _ensure_current_user_is_unauthenticated(self.context["request"])

        user_info = self._user_info

        self._user_info = None  # Clear reference to user info after use

        email = user_info["email"]
        provider_user_id = user_info["sub"]

        with transaction.atomic():
            social_link = (
                SocialAccountLinked.objects.select_related("user")
                .filter(
                    provider=SocialAccountProvider.GOOGLE,
                    provider_user_id=provider_user_id,
                )
                .first()
            )

            if social_link:
                return self._login(social_link, email)

            return self._register(user_info, email, provider_user_id)

    def _login(self, social_link, email):
        """Return the user of an already linked Google account."""

        user = social_link.user

        _ensure_user_can_log_in(user)

        # updatate the last login timestamp and linked email if necessary
        social_link.last_login_at = timezone.now()
        update_fields = ["last_login_at"]

        # Update the linked email if the policy allows and the email has changed
        if (
            settings.SOCIAL_AUTH.LINKED_ACCOUNT_EMAIL_UPDATE_POLICY
            and social_link.email_linked != email
        ):
            social_link.email_linked = email
            update_fields.append("email_linked")

        social_link.save(update_fields=update_fields)

        return user

    def _register(self, user_info, email, provider_user_id):
        """Create a new user and link the Google account."""

        first_name, last_name = self._get_first_and_last_name(
            user_info.get("given_name"),
            user_info.get("family_name"),
            email,
        )

        user_model = get_user_model()

        try:
            user, created = user_model.objects.get_or_create(
                email=email,
                defaults={
                    "username": self._generate_unique_username(),
                    "first_name": first_name,
                    "last_name": last_name,
                    "is_active": True,
                    "is_email_verified": True,
                    "password": make_password(None),
                },
            )

        except IntegrityError:
            user = user_model.objects.get(email=email)
            created = False

        _ensure_user_can_log_in(user)

        try:
            SocialAccountLinked.objects.create(
                user=user,
                provider=SocialAccountProvider.GOOGLE,
                provider_user_id=provider_user_id,
                email_linked=email,
                extra_data=self._get_extra_data(user_info),
                last_login_at=timezone.now(),
            )
        except IntegrityError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This Google account is already linked to another user.",
                        "developer_message": f"{SOCIAL_ACCOUNT_ALREADY_LINKED}: Ask the user to use a different Google account.",
                    }
                }
            )

        self.auto_linked = not created

        return user


class LinkGoogleAuthSerializer(LinkPasswordMixin, BaseGoogleAuthSerializer):
    """Link a Google account to an authenticated user."""

    def create(self, validated_data):
        """Create a Google account association for the authenticated user."""

        user_info = self._user_info

        self._user_info = None  # Clear reference to user info after use

        provider_user_id = user_info["sub"]

        with transaction.atomic():
            social_link = (
                SocialAccountLinked.objects.select_related("user")
                .filter(
                    provider=SocialAccountProvider.GOOGLE,
                    provider_user_id=provider_user_id,
                )
                .first()
            )

            if social_link:
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "This Google account is already linked to another user.",
                            "developer_message": f"{SOCIAL_ACCOUNT_ALREADY_LINKED}: Ask the user to use a different Google account.",
                        }
                    }
                )

            user = self.context["request"].user

            _ensure_user_can_log_in(user)

            try:
                SocialAccountLinked.objects.create(
                    user=user,
                    provider=SocialAccountProvider.GOOGLE,
                    provider_user_id=provider_user_id,
                    email_linked=user_info["email"],
                    extra_data=self._get_extra_data(user_info),
                )

            except IntegrityError:
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "This Google account is already linked to another user.",
                            "developer_message": f"{SOCIAL_ACCOUNT_ALREADY_LINKED}: Ask the user to use a different Google account.",
                        }
                    }
                )

            return user


class UnlinkGoogleAuthSerializer(BaseUnlinkAuthSerializer):
    """Remove the Google account association from the authenticated user."""

    PROVIDER = SocialAccountProvider.GOOGLE
