"""
dj_auth_rest.validators
=======================

Django validators for the dj_auth_rest app.
"""

import re

from django.core.exceptions import ValidationError

from .configs import settings


def validate_username(username: str) -> None:
    """
    Check that the username matches the regex set in
    DJ_AUTH_REST["MODEL"]["USER"]["USERNAME_VALIDATOR_REGEX"].

    By default: starts with a lowercase letter, then only lowercase
    letters, numbers, underscores and hyphens.
    """

    regex = settings.MODEL.USER["USERNAME_VALIDATOR_REGEX"]

    if not re.fullmatch(regex, username):
        raise ValidationError(
            "Enter a valid username. It does not match the allowed format.",
            code="invalid_username",
        )
