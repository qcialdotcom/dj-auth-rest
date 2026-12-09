"""
dj_auth_rest.validators
=======================

Django validators for the dj_auth_rest app.
"""

import re

from rest_framework.exceptions import ValidationError

from .configs import settings
from .constants import USERNAME_INVALID_FORMAT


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
            {
                "detail": {
                    "user_message": "This username is not in the right format. Please try a different one.",
                    "developer_message": f"{USERNAME_INVALID_FORMAT}: The username does not match the allowed format. Show the username rules to the user.",
                }
            }
        )
