"""
dj_auth_rest.serializers.social
===============================

Serializers for social authentication.
"""

import re
from uuid import uuid4

from django.contrib.auth import get_user_model
from rest_framework import serializers

from ...configs import settings
from ...constants import (
    PASSWORD_INCORRECT,
    PASSWORD_NOT_SET,
    SOCIAL_ACCOUNT_NOT_LINKED,
    USERNAME_INVALID_FORMAT,
)
from ...models import SocialAccountLinked
from ..common import (
    SensitiveActionPasswordMixin,
    _ensure_user_can_log_in,
    _is_password_required,
    _password_field,
)

USERNAME_MAX_ATTEMPTS = 50


# ===========================================================
# LINK STATUS SERIALIZERS
# ===========================================================


class SocialLinkStatusSerializer(serializers.Serializer):
    """
    Link status of one social provider (for example Google or GitHub)
    for the authenticated user.
    """

    label = serializers.CharField(read_only=True)
    is_linked = serializers.BooleanField(read_only=True)


class SocialLinkStatusListSerializer(serializers.Serializer):
    """
    Response for the authenticated user: every supported social provider
    and whether it is linked to their account.
    """

    providers = SocialLinkStatusSerializer(many=True, read_only=True)


# ===========================================================
# BASE SERIALIZERS
# ===========================================================


class BaseAuthStateSerializer(serializers.Serializer):
    """
    Base serializer that exposes an OAuth state token used during
    social authentication flows.
    """

    state = serializers.CharField(read_only=True)


class BaseSocialAuthSerializer(serializers.Serializer):
    """
    Base serializer for social authentication providers.

    Provides common fields and helper utilities used when creating
    or authenticating users through external identity providers.
    """

    access = serializers.CharField(read_only=True)
    refresh = serializers.CharField(read_only=True)

    @staticmethod
    def _generate_unique_username() -> str:
        """
        Generate a random unique username from a UUID.

        The part of the UUID text that matches USERNAME_VALIDATOR_REGEX is
        used as the username. If it is already taken (or nothing in the
        UUID matches), a new UUID is tried.
        """

        pattern = re.compile(settings.MODEL.USER.USERNAME_VALIDATOR_REGEX)

        for _ in range(USERNAME_MAX_ATTEMPTS):
            match = pattern.search(uuid4().hex)
            if not match:
                continue

            username = match.group()

            user_model = get_user_model()

            if not user_model.objects.filter(username__iexact=username).exists():
                return username

        raise serializers.ValidationError(
            {
                "detail": {
                    "user_message": "We could not create a username for your account. Please try again or contact support.",
                    "developer_message": f"{USERNAME_INVALID_FORMAT}: Could not generate a username that matches USERNAME_VALIDATOR_REGEX. Check the regex setting.",
                }
            }
        )

    @staticmethod
    def _get_first_and_last_name(first_name: str, last_name: str, email: str):
        """
        Determine suitable first and last name values from the
        provider response.

        Falls back to the email username when name information is
        unavailable.
        """

        if first_name and last_name:
            return first_name, last_name
        elif first_name and not last_name:
            return first_name, first_name
        else:
            username_part = email.split("@")[0]
            return username_part, username_part


class LinkPasswordMixin(SensitiveActionPasswordMixin, serializers.Serializer):
    """
    Require and check the account password before linking a social
    authentication provider.
    """

    password = _password_field(min_length=None)

    def validate(self, attrs):
        """
        Validate that the account has a password and that the supplied
        password matches the authenticated user.
        """

        if not _is_password_required():
            return super().validate(attrs)

        user = self.context["request"].user

        if not user.has_usable_password():
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This account has no password yet, so we cannot confirm it is you. Please set a password first.",
                        "developer_message": f"{PASSWORD_NOT_SET}: Ask the user to set a password before linking.",
                    }
                }
            )

        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the correct password.",
                    }
                }
            )

        return super().validate(attrs)


class BaseUnlinkAuthSerializer(SensitiveActionPasswordMixin, serializers.Serializer):
    """
    Base serializer for unlinking a social authentication provider
    from a user account.

    Subclasses must define the provider identifier through the
    ``PROVIDER`` attribute.
    """

    password = _password_field(min_length=None)

    PROVIDER = None

    def validate(self, attrs):
        """
        Validate that the provider is linked, the account is active,
        and the supplied password matches the authenticated user.
        """

        if self.PROVIDER is None:
            raise NotImplementedError("PROVIDER must be defined in the subclass.")

        user = self.context["request"].user

        _ensure_user_can_log_in(user)

        if _is_password_required() and not user.has_usable_password():
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "This account has no password yet, so we cannot confirm it is you. Please set a password first.",
                        "developer_message": f"{PASSWORD_NOT_SET}: Ask the user to set a password before unlinking.",
                    }
                }
            )

        if not SocialAccountLinked.objects.filter(
            user=user,
            provider=self.PROVIDER,
        ).exists():
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": f"Your {self.PROVIDER} account is not linked, so there is nothing to unlink.",
                        "developer_message": f"{SOCIAL_ACCOUNT_NOT_LINKED}: Do not call unlink for this provider. Check the link status first.",
                    }
                }
            )

        if _is_password_required() and not user.check_password(attrs["password"]):
            raise serializers.ValidationError(
                {
                    "detail": {
                        "user_message": "The password is wrong. Please try again.",
                        "developer_message": f"{PASSWORD_INCORRECT}: Ask the user to enter the correct password.",
                    }
                }
            )

        return attrs

    def unlink(self):
        """
        Remove the configured social provider association from the
        authenticated user's account.
        """

        user = self.context["request"].user

        SocialAccountLinked.objects.filter(
            user=user,
            provider=self.PROVIDER,
        ).delete()

        return user
