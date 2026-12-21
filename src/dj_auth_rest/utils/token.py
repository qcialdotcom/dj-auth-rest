"""
dj_auth_rest.utils.token
========================

Token generation and verification utilities
"""

import base64

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AbstractBaseUser
from django.core import signing
from django.db import models
from rest_framework.exceptions import ValidationError

from ..configs import settings
from ..constants import PROVIDER_NOT_AVAILABLE, TOKEN_EXPIRED, TOKEN_INVALID
from ..models import SocialAccountProvider


class TokenPurpose(models.TextChoices):
    TWO_FACTOR_AUTH = "two-factor-auth"
    SOCIAL_AUTH = "social-auth"
    PASSKEY_REGISTER = "passkey-register"
    PASSKEY_LOGIN = "passkey-login"


def _salt_for(purpose: str) -> str:
    return f"{settings.SETTINGS.TOKEN_SALT}:{purpose}"


def issue_challenge_token(user: AbstractBaseUser, purpose: str) -> str:
    return signing.dumps({"user_id": str(user.pk)}, salt=_salt_for(purpose))


def get_user_id_from_challenge_token(token: str, purpose: str) -> str:
    try:
        data = signing.loads(
            token,
            salt=_salt_for(purpose),
            max_age=settings.SETTINGS.TOKEN_MAX_AGE_MINUTES * 60,
        )
        return data["user_id"]

    except signing.SignatureExpired as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "Your time is over. Please start again.",
                    "developer_message": f"{TOKEN_EXPIRED}: Restart the flow from the first step.",
                }
            }
        ) from exc

    except (signing.BadSignature, KeyError, TypeError) as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "Something went wrong. Please start again.",
                    "developer_message": f"{TOKEN_INVALID}: Restart the flow from the first step.",
                }
            }
        ) from exc


def get_user_from_challenge_token(token: str, purpose: str) -> AbstractBaseUser:
    user_id = get_user_id_from_challenge_token(token, purpose)

    try:
        return get_user_model().objects.get(pk=user_id)
    except get_user_model().DoesNotExist as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "Something went wrong. Please start again.",
                    "developer_message": f"{TOKEN_INVALID}: Restart the flow from the first step.",
                }
            }
        ) from exc


def issue_passkey_challenge_token(
    challenge: bytes, purpose: str, user: AbstractBaseUser | None = None
) -> str:
    data = {"challenge": base64.urlsafe_b64encode(challenge).decode()}
    if user is not None:
        data["user_id"] = str(user.pk)

    return signing.dumps(data, salt=_salt_for(purpose))


def verify_passkey_challenge_token(
    token: str, purpose: str, user: AbstractBaseUser | None = None
) -> bytes:
    try:
        data = signing.loads(
            token,
            salt=_salt_for(purpose),
            max_age=settings.PASSKEY.PASSKEY_CHALLENGE_TIMEOUT,
        )

        if user is not None and data.get("user_id") != str(user.pk):
            raise signing.BadSignature("Token user mismatch.")

        return base64.urlsafe_b64decode(data["challenge"])

    except signing.SignatureExpired as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "Your time is over. Please start again.",
                    "developer_message": f"{TOKEN_EXPIRED}: Restart the flow from the first step.",
                }
            }
        ) from exc

    except (signing.BadSignature, KeyError, TypeError, ValueError) as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "Something went wrong. Please start again.",
                    "developer_message": f"{TOKEN_INVALID}: Restart the flow from the first step.",
                }
            }
        ) from exc


def issue_social_auth_token(purpose: str, provider: SocialAccountProvider | str) -> str:
    try:
        provider = SocialAccountProvider(provider)
    except ValueError as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "This sign-in method is not available. Please try another way.",
                    "developer_message": f"{PROVIDER_NOT_AVAILABLE}: Use a provider your app supports.",
                }
            }
        ) from exc

    return signing.dumps(
        {"purpose": purpose, "provider": provider.value},
        salt=_salt_for(purpose),
    )


def verify_social_auth_token(token: str, purpose: str) -> SocialAccountProvider:
    try:
        data = signing.loads(
            token,
            salt=_salt_for(purpose),
            max_age=settings.SETTINGS.TOKEN_MAX_AGE_MINUTES * 60,
        )

        if data["purpose"] != purpose:
            raise signing.BadSignature("Token purpose mismatch.")

        return SocialAccountProvider(data["provider"])

    except signing.SignatureExpired as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "Your time is over. Please start again.",
                    "developer_message": f"{TOKEN_EXPIRED}: Restart the flow from the first step.",
                }
            }
        ) from exc

    except (signing.BadSignature, KeyError, TypeError, ValueError) as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "Something went wrong. Please start again.",
                    "developer_message": f"{TOKEN_INVALID}: Restart the flow from the first step.",
                }
            }
        ) from exc
