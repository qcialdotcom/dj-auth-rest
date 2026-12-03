"""
dj_auth_rest.utils.checks
=========================

Django system checks for dj-auth-rest.
"""

from typing import Any

from django.core.checks import CheckMessage, Error, register
from django.core.exceptions import ImproperlyConfigured

from .encryption import validate_encryption_key


@register("dj_auth_rest")
def check_encryption_key(app_configs: Any, **kwargs: Any) -> list[CheckMessage]:
    try:
        validate_encryption_key()
    except ImproperlyConfigured as exc:
        return [Error(str(exc), id="dj_auth_rest.E001")]

    return []
