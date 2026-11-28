"""
dj_auth_rest.exceptions
=======================

Exceptions and exception handlers for dj_auth_rest.
"""

from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import exception_handler


def user_not_found_exception_handler(exc, context):
    """Custom exception handler that returns a 401 Unauthorized response when a User.DoesNotExist exception is raised."""
    response = exception_handler(exc, context)

    User = get_user_model()

    if isinstance(exc, User.DoesNotExist):
        return Response(
            {"detail": "User not found"},
            status=status.HTTP_401_UNAUTHORIZED,
        )

    return response
