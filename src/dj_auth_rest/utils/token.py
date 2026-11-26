"""
dj_auth_rest.utils.token
========================

Token generation and verification utilities
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AbstractBaseUser
from django.core import signing
from django.core.exceptions import ValidationError
from django.db import models

from ..configs import settings


class TokenPurpose(models.TextChoices):
    ACCOUNT_ACTIVATION = "account-activation"
    TWO_FACTOR_AUTH = "two-factor-auth"
    PASSWORD_RESET = "password-reset"
    ACCOUNT_RECOVERY = "account-recovery"
    SOCIAL_AUTH = "social-auth"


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
            {"message": "Your verification session has expired. Please start again."}
        ) from exc

    except (signing.BadSignature, KeyError, TypeError) as exc:
        raise ValidationError(
            {"message": "Your verification session is invalid. Please start again."}
        ) from exc


def get_user_from_challenge_token(token: str, purpose: str) -> AbstractBaseUser:
    user_id = get_user_id_from_challenge_token(token, purpose)

    try:
        return get_user_model().objects.get(pk=user_id)
    except get_user_model().DoesNotExist as exc:
        raise ValidationError(
            {
                "message": "We couldn't find an account for this verification session. Please start again."
            }
        ) from exc
