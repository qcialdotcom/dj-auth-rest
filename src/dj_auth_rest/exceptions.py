"""
dj_auth_rest.exceptions
=======================

Exceptions and exception handlers for dj_auth_rest.
"""

from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.exceptions import APIException
from rest_framework.response import Response
from rest_framework.views import exception_handler

from .constants import USER_NOT_FOUND


class RateLimitExceeded(APIException):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS


def user_not_found_exception_handler(exc, context):
    """Custom exception handler that returns a 401 Unauthorized response when a User.DoesNotExist exception is raised."""
    response = exception_handler(exc, context)

    User = get_user_model()

    if isinstance(exc, User.DoesNotExist):
        return Response(
            {
                "detail": {
                    "user_message": "We could not find your account. Please log in again.",
                    "developer_message": f"{USER_NOT_FOUND}: Clear the saved login and send the user to the login screen.",
                }
            },
            status=status.HTTP_401_UNAUTHORIZED,
        )

    return response
