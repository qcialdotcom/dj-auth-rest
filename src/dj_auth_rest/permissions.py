"""
dj_auth_rest.permissions
========================

Permissions for dj_auth_rest.
"""

from rest_framework import permissions
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import SAFE_METHODS
from rest_framework.settings import api_settings


def _is_same_user(user, obj) -> bool:
    return obj == user


class UnauthenticatedOnly(permissions.AllowAny):
    """
    Allow access only to anonymous users.
    Logged-in users (including admins) are rejected.
    """

    message = "You are already signed in."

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

    def has_object_permission(self, request, view, obj):
        return _is_same_user(request.user, obj)


class CurrentUserOrAuthenticatedReadOnly(permissions.IsAuthenticated):
    """
    Any authenticated user can read.
    Only the object's owner can edit. Admins get no special access.
    """

    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return True
        return _is_same_user(request.user, obj)


class CurrentUserOrPublicReadOnly(permissions.BasePermission):
    """
    Anyone can read, including unauthenticated users.
    Only the object's owner can edit. Admins get no special access.
    """

    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return bool(request.user and request.user.is_authenticated)

    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return True
        return _is_same_user(request.user, obj)
