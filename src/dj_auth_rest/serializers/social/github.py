"""
dj_auth_rest.serializers.social.github
======================================

Serializers for GitHub authentication workflows.
"""

import requests as web_requests
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import APIException

from ...configs import SOCIAL_AUTH_GITHUB, settings
from ...constants import (
    IMPROPER_CONFIGURATION,
    PROVIDER_NOT_AVAILABLE,
    SOCIAL_ACCOUNT_ALREADY_LINKED,
    SOCIAL_ACCOUNT_EMAIL_NOT_VERIFIED,
    SOCIAL_ACCOUNT_ID_MISSING,
    TOKEN_INVALID,
)
from ...models import SocialAccountLinked, SocialAccountProvider
from ...utils.token import TokenPurpose, verify_social_auth_token
from ..common import _ensure_current_user_is_unauthenticated, _ensure_user_can_log_in
from . import (
    BaseAuthStateSerializer,
    BaseSocialAuthSerializer,
    BaseUnlinkAuthSerializer,
    LinkPasswordMixin,
)


class StateGithubAuthSerializer(BaseAuthStateSerializer):
    """Generate a GitHub OAuth state token."""


class BaseGithubAuthSerializer(BaseSocialAuthSerializer):
    """
    Base serializer for GitHub authentication flows.

    Handles OAuth state validation and provides helper methods for
    exchanging authorization codes and retrieving GitHub account data.
    """

    code = serializers.CharField(write_only=True)
    state = serializers.CharField(write_only=True)

    GITHUB_ACCESS_TOKEN_URL = "https://github.com/login/oauth/access_token"
    GITHUB_USER_URL = "https://api.github.com/user"
    GITHUB_EMAILS_URL = "https://api.github.com/user/emails"

    @staticmethod
    def _get_access_token(code: str) -> str:
        """Exchange a GitHub authorization code for an access token."""

        config = settings.SOCIAL_AUTH.PROVIDER_SETTINGS[SOCIAL_AUTH_GITHUB]
        client_id = config.GITHUB_CLIENT_ID
        client_secret = config.GITHUB_CLIENT_SECRET

        if not client_id or not client_secret:
            raise APIException(
                {
                    "detail": {
                        "user_message": "This sign-in method is not available right now. Please try another way.",
                        "developer_message": f"{IMPROPER_CONFIGURATION}: Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET on the server.",
                    }
                }
            )

        try:
            response = web_requests.post(
                BaseGithubAuthSerializer.GITHUB_ACCESS_TOKEN_URL,
                headers={"Accept": "application/json"},
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code": code,
                },
                timeout=15,
            )
            response.raise_for_status()

        except web_requests.Timeout:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "GitHub took too long to respond. Please try again.",
                        "developer_message": f"{PROVIDER_NOT_AVAILABLE}: GitHub did not respond in time. Ask the user to try again.",
                    }
                }
            )

        except (web_requests.HTTPError, web_requests.RequestException):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "We could not contact GitHub. Please try again later.",
                        "developer_message": f"{PROVIDER_NOT_AVAILABLE}: The GitHub token request failed. Ask the user to try again later.",
                    }
                }
            )

        data = response.json()

        access_token = data.get("access_token")

        if data.get("error") or not access_token:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "GitHub sign-in could not be completed. Please try again.",
                        "developer_message": f"{TOKEN_INVALID}: The GitHub authorization code is invalid or expired. Ask the user to sign in with GitHub again.",
                    }
                }
            )

        return access_token

    @staticmethod
    def _get_user_data(access_token: str) -> dict:
        """Retrieve profile information for the authenticated GitHub user."""

        try:
            response = web_requests.get(
                BaseGithubAuthSerializer.GITHUB_USER_URL,
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json",
                },
                timeout=15,
            )
            response.raise_for_status()

        except web_requests.Timeout:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "GitHub took too long to respond. Please try again.",
                        "developer_message": f"{PROVIDER_NOT_AVAILABLE}: GitHub did not respond in time. Ask the user to try again.",
                    }
                }
            )

        except (web_requests.HTTPError, web_requests.RequestException):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "We could not get your GitHub profile information. Please try again later.",
                        "developer_message": f"{PROVIDER_NOT_AVAILABLE}: The GitHub profile request failed. Ask the user to try again later.",
                    }
                }
            )

        return response.json()

    @staticmethod
    def _get_primary_verified_email(access_token: str) -> str:
        """Retrieve the primary verified email address for the GitHub account."""

        try:
            response = web_requests.get(
                BaseGithubAuthSerializer.GITHUB_EMAILS_URL,
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json",
                },
                timeout=15,
            )
            response.raise_for_status()

        except web_requests.Timeout:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "GitHub took too long to respond. Please try again.",
                        "developer_message": f"{PROVIDER_NOT_AVAILABLE}: GitHub did not respond in time. Ask the user to try again.",
                    }
                }
            )

        except (web_requests.HTTPError, web_requests.RequestException):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "We could not get your verified GitHub email address. Please try again later.",
                        "developer_message": f"{PROVIDER_NOT_AVAILABLE}: The GitHub emails request failed. Ask the user to try again later.",
                    }
                }
            )

        emails = response.json()

        primary_email = next(
            (
                email.get("email")
                for email in emails
                if email.get("primary") and email.get("verified")
            ),
            None,
        )

        if not primary_email:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your GitHub account does not have a primary verified email address.",
                        "developer_message": f"{SOCIAL_ACCOUNT_EMAIL_NOT_VERIFIED}: Ask the user to verify their primary email address on GitHub.",
                    }
                }
            )

        return primary_email.lower().strip()

    def _get_provider_user_id(self, github_user: dict) -> str:
        """Return the GitHub account identifier as a string."""

        provider_user_id = github_user.get("id")

        if not provider_user_id:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "GitHub did not return a valid account. Please try again.",
                        "developer_message": f"{SOCIAL_ACCOUNT_ID_MISSING}: GitHub did not return an account identifier.",
                    }
                }
            )

        return str(provider_user_id)

    def validate(self, attrs):
        """
        Validate the OAuth state token and exchange the authorization
        code for a GitHub access token.
        """

        provider = verify_social_auth_token(
            attrs.get("state"),
            TokenPurpose.SOCIAL_AUTH,
        )

        if provider != SocialAccountProvider.GITHUB:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "Your sign-in session is invalid or has expired. Please try again.",
                        "developer_message": f"{TOKEN_INVALID}: The OAuth state token is invalid or expired. Ask the user to start the GitHub sign-in again.",
                    }
                }
            )

        self._access_token = self._get_access_token(attrs.get("code"))

        return attrs


class LoginOrRegisterGithubAuthSerializer(BaseGithubAuthSerializer):
    """
    Authenticate a user using a GitHub account.

    Logs in the existing linked user when available, otherwise
    registers a new user account and GitHub association.
    """

    # True when this login linked the provider to an already existing user.
    auto_linked = False

    def create(self, validated_data):
        """Log in the user if the GitHub account is linked, otherwise register."""

        _ensure_current_user_is_unauthenticated(self.context["request"])

        access_token = self._access_token
        # Clear the access token from the serializer instance to prevent accidental reuse in subsequent operations.
        self._access_token = None

        github_user = self._get_user_data(access_token)

        provider_user_id = self._get_provider_user_id(github_user)

        email = self._get_primary_verified_email(access_token)

        with transaction.atomic():
            social_link = (
                SocialAccountLinked.objects.select_related("user")
                .filter(
                    provider=SocialAccountProvider.GITHUB,
                    provider_user_id=provider_user_id,
                )
                .first()
            )

            if social_link:
                return self._login(social_link, email)

            return self._register(github_user, email, provider_user_id)

    def _login(self, social_link, email):
        """Return the user of an already linked GitHub account."""

        user = social_link.user

        _ensure_user_can_log_in(user)

        # update the last login timestamp and linked email if necessary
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

    def _register(self, github_user, email, provider_user_id):
        """Create a new user and link the GitHub account."""

        full_name = (github_user.get("name") or "").strip()
        name_parts = full_name.split(maxsplit=1)

        first_name, last_name = self._get_first_and_last_name(
            name_parts[0] if len(name_parts) > 0 else None,
            name_parts[1] if len(name_parts) > 1 else None,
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
                provider=SocialAccountProvider.GITHUB,
                provider_user_id=provider_user_id,
                email_linked=email,
                extra_data=github_user,
                last_login_at=timezone.now(),
            )
        except IntegrityError:
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This GitHub account is already linked to another user.",
                        "developer_message": f"{SOCIAL_ACCOUNT_ALREADY_LINKED}: Ask the user to use a different GitHub account.",
                    }
                }
            )

        self.auto_linked = not created

        return user


class LinkGithubAuthSerializer(LinkPasswordMixin, BaseGithubAuthSerializer):
    """Link a GitHub account to an authenticated user."""

    def create(self, validated_data):
        """Create a GitHub account association for the authenticated user."""

        access_token = self._access_token
        self._access_token = None

        github_user = self._get_user_data(access_token)

        provider_user_id = self._get_provider_user_id(github_user)

        email = self._get_primary_verified_email(access_token)

        with transaction.atomic():
            social_link = (
                SocialAccountLinked.objects.select_related("user")
                .filter(
                    provider=SocialAccountProvider.GITHUB,
                    provider_user_id=provider_user_id,
                )
                .first()
            )

            if social_link:
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "This GitHub account is already linked to another user.",
                            "developer_message": f"{SOCIAL_ACCOUNT_ALREADY_LINKED}: Ask the user to use a different GitHub account.",
                        }
                    }
                )

            user = self.context["request"].user

            _ensure_user_can_log_in(user)

            try:
                SocialAccountLinked.objects.create(
                    user=user,
                    provider=SocialAccountProvider.GITHUB,
                    provider_user_id=provider_user_id,
                    email_linked=email,
                    extra_data=github_user,
                )
            except IntegrityError:
                raise serializers.ValidationError(
                    {
                        "detail": {
                            "user_message": "This GitHub account is already linked to another user.",
                            "developer_message": f"{SOCIAL_ACCOUNT_ALREADY_LINKED}: Ask the user to use a different GitHub account.",
                        }
                    }
                )

            return user


class UnlinkGithubAuthSerializer(BaseUnlinkAuthSerializer):
    """Remove the GitHub account association from the authenticated user."""

    PROVIDER = SocialAccountProvider.GITHUB
