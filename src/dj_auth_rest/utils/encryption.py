"""
dj_auth_rest.utils.encryption
=============================

Fernet-based encryption helpers for dj-auth-rest.
"""

from cryptography.fernet import Fernet, InvalidToken
from django.core.exceptions import ImproperlyConfigured
from rest_framework.exceptions import ValidationError

from ..configs import settings
from ..constants import TOKEN_INVALID


def _get_fernet() -> Fernet:
    """Build a Fernet instance from ``DJ_AUTH_REST["SETTINGS"]["ENCRYPTION_KEY"]``.

    Built on every call (not cached) so changed settings, e.g. in tests,
    are always respected. Fernet construction is cheap.
    """

    key = settings.SETTINGS["ENCRYPTION_KEY"]

    if not key:
        raise ImproperlyConfigured(
            "ENCRYPTION_KEY is not set in Django settings. Generate one with: "
            "python manage.py generate_encryption_key"
        )

    try:
        return Fernet(key)
    except (ValueError, TypeError) as exc:
        raise ImproperlyConfigured(
            "ENCRYPTION_KEY is not a valid Fernet key (it must be a URL-safe "
            "base64-encoded 32-byte key). Generate one with: "
            "python manage.py generate_encryption_key"
        ) from exc


def validate_encryption_key() -> None:
    """Raise ``ImproperlyConfigured`` if the configured key is missing or invalid."""
    _get_fernet()


def encrypt(value: str) -> str:
    """Encrypt ``value`` and return a URL-safe Fernet token."""
    return _get_fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    """Decrypt a Fernet token; raise ``ValidationError`` if it is invalid or tampered."""
    try:
        return _get_fernet().decrypt(token.encode()).decode()
    except (InvalidToken, ValueError, TypeError, AttributeError) as exc:
        raise ValidationError(
            {
                "detail": {
                    "user_message": "Something went wrong. Please start again.",
                    "developer_message": f"{TOKEN_INVALID}: Restart the flow from the first step.",
                }
            }
        ) from exc
