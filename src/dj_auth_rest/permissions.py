"""
dj_auth_rest.permissions
========================

Permissions for dj_auth_rest.
"""

from typing import ClassVar

from rest_framework import permissions

from .constants import PERMISSION_DENIED


def _is_same_user(user, obj) -> bool:
    return obj == user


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
