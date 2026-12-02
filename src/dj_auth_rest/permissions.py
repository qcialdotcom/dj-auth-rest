"""
dj_auth_rest.permissions
========================

Permissions for dj_auth_rest.
"""

from typing import ClassVar

from rest_framework import permissions
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import SAFE_METHODS
from rest_framework.settings import api_settings

from .constants import ALREADY_AUTHENTICATED, PERMISSION_DENIED


def _is_same_user(user, obj) -> bool:
    return obj == user


class UnauthenticatedOnly(permissions.AllowAny):
    """
    Allow access only to anonymous users.
    Logged-in users (including admins) are rejected.
    """

    message: ClassVar = {
        "detail": {
            "user_message": "You are already logged in.",
            "developer_message": f"{ALREADY_AUTHENTICATED}: This action is only for logged-out users. Send the user to the home screen.",
        }
    }

    def has_permission(self, request, view):
        for authenticator_class in api_settings.DEFAULT_AUTHENTICATION_CLASSES:
            try:
                if authenticator_class().authenticate(request) is not None:
                    return False
            except AuthenticationFailed:
                continue
        return True


class CurrentUserOnly(permissions.IsAuthenticated):
    """
    Only the object's owner can read or edit.
    Admins get no special access.
    """

    message: ClassVar = {
        "detail": {
            "user_message": "You do not have permission to do this.",
            "developer_message": f"{PERMISSION_DENIED}: Only the owner can access this resource.",
        }
    }

    def has_object_permission(self, request, view, obj):
        return _is_same_user(request.user, obj)


class CurrentUserOrAuthenticatedReadOnly(permissions.IsAuthenticated):
    """
    Any authenticated user can read.
    Only the object's owner can edit. Admins get no special access.
    """

    message: ClassVar = {
        "detail": {
            "user_message": "You do not have permission to do this.",
            "developer_message": f"{PERMISSION_DENIED}: Only the owner can edit this resource.",
        }
    }

    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return True
        return _is_same_user(request.user, obj)


class CurrentUserOrPublicReadOnly(permissions.BasePermission):
    """
    Anyone can read, including unauthenticated users.
    Only the object's owner can edit. Admins get no special access.
    """

    message: ClassVar = {
        "detail": {
            "user_message": "You do not have permission to do this.",
            "developer_message": f"{PERMISSION_DENIED}: Only the owner can edit this resource.",
        }
    }

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return bool(request.user and request.user.is_authenticated)

    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return True
        return _is_same_user(request.user, obj)
