"""
dj_auth_rest.views.password_management
======================================

Password management views for dj_auth_rest.
"""

from typing import ClassVar

from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..signals import password_changed
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle
from ..utils.email import (
    PasswordChangedEmail,
    PasswordResetEmail,
    PasswordResetSuccessEmail,
)
from ..utils.ratelimiting import (
    email_ratelimiting,
    password_ratelimiting,
    token_ratelimiting,
)


@extend_schema(tags=["User Password Management"])
class UserPasswordManagementViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        if self.action == "change_password":
            return [IsAuthenticated()]
        return [AllowAny()]

    def get_serializer_class(self):
        if self.action == "password_reset_request":
            return settings.SERIALIZERS.PASSWORD_RESET_REQUEST
        elif self.action == "password_reset_confirm":
            return settings.SERIALIZERS.PASSWORD_RESET_CONFIRM
        elif self.action == "change_password":
            return settings.SERIALIZERS.CHANGE_PASSWORD
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    @email_ratelimiting(user_field="email")
    def password_reset_request(self, request, *args, **kwargs):
        """Request a password reset email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        user = serializer.validated_data["user"]
        if user is not None:
            PasswordResetEmail(user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @token_ratelimiting(user_field="uid")
    def password_reset_confirm(self, request, *args, **kwargs):
        """Reset the password using the emailed link."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        password_changed.send(sender=self.__class__, user=serializer.user)
        PasswordResetSuccessEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def change_password(self, request, *args, **kwargs):
        """Change the password of the logged-in user."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        password_changed.send(sender=self.__class__, user=serializer.user)
        PasswordChangedEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)
