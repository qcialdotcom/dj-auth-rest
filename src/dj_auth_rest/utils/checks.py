"""
dj_auth_rest.utils.checks
=========================

Django system checks for dj-auth-rest.
"""

from typing import Any

from django.conf import settings as django_settings
from django.core.checks import CheckMessage, Error, register
from django.core.exceptions import ImproperlyConfigured
from django.core.files.storage import storages

from ..configs import settings
from .encryption import validate_encryption_key

S3_STORAGE_BACKENDS = (
    "storages.backends.s3.S3Storage",
    "storages.backends.s3boto3.S3Boto3Storage",
)
REQUIRED_S3_OPTIONS = ("bucket_name", "access_key", "secret_key", "region_name")


@register("dj_auth_rest")
def check_encryption_key(app_configs: Any, **kwargs: Any) -> list[CheckMessage]:
    try:
        validate_encryption_key()
    except ImproperlyConfigured as exc:
        return [Error(str(exc), id="dj_auth_rest.E001")]

    return []


@register("dj_auth_rest")
def check_presigned_dp_upload_storage(
    app_configs: Any, **kwargs: Any
) -> list[CheckMessage]:
    if not settings.MODEL.USER.USE_PRESIGNED_DP_UPLOAD:
        return []

    storages_config = getattr(django_settings, "STORAGES", {}) or {}
    backend = storages_config.get("default", {}).get("BACKEND")

    if backend not in S3_STORAGE_BACKENDS:
        return [
            Error(
                "USE_PRESIGNED_DP_UPLOAD is True, but the default storage is not an S3 storage.",
                hint=(
                    'Set STORAGES["default"]["BACKEND"] to one of '
                    f"{', '.join(S3_STORAGE_BACKENDS)}, or set "
                    "DJ_AUTH_REST['MODEL']['USER']['USE_PRESIGNED_DP_UPLOAD'] to False."
                ),
                id="dj_auth_rest.E002",
            )
        ]

    # storages["default"] reads both OPTIONS and the AWS_* settings
    storage = storages["default"]
    missing = [name for name in REQUIRED_S3_OPTIONS if not getattr(storage, name, None)]

    if missing:
        return [
            Error(
                f"S3 storage config is missing: {', '.join(missing)}.",
                hint='Add them in STORAGES["default"]["OPTIONS"].',
                id="dj_auth_rest.E003",
            )
        ]

    return []
