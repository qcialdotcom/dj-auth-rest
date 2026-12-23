"""
dj_auth_rest.views.passkey
==========================

Passkey views for dj_auth_rest.
"""

from typing import ClassVar

from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..constants import PASSKEY_NOT_FOUND
from ..models import WebAuthnCredential
from ..signals import login_successful, passkey_deleted, passkey_registered
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle
from ..utils.email import (
    LoginNotificationEmail,
    PasskeyDeletedEmail,
    PasskeyRegisteredEmail,
)
from ..utils.ratelimiting import password_ratelimiting, token_ratelimiting


@extend_schema(tags=["Passkey"])
class UserPasskeyViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        if self.action in ("passkey_login_begin", "passkey_login_complete"):
            return [AllowAny()]
        return [IsAuthenticated()]

    def get_serializer_class(self):
        if self.action == "passkey_register_begin":
            return settings.SERIALIZERS.PASSKEY_REGISTER_BEGIN
        elif self.action == "passkey_register_complete":
            return settings.SERIALIZERS.PASSKEY_REGISTER_COMPLETE
        elif self.action == "passkey_login_begin":
            return settings.SERIALIZERS.PASSKEY_LOGIN_BEGIN
        elif self.action == "passkey_login_complete":
            return settings.SERIALIZERS.PASSKEY_LOGIN_COMPLETE
        elif self.action in ("passkeys", "passkey", "passkey_update"):
            return settings.SERIALIZERS.PASSKEY
        elif self.action == "passkey_delete":
            return settings.SERIALIZERS.PASSKEY_DELETE
        return settings.SERIALIZERS.EMPTY

    def _get_passkey(self, passkey_id):
        passkey = WebAuthnCredential.objects.filter(
            user=self.request.user, pk=passkey_id
        ).first()
        if passkey is None:
            raise ValidationError(
                {"detail": f"{PASSKEY_NOT_FOUND} - This passkey was not found."}
            )
        return passkey

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def passkey_register_begin(self, request, *args, **kwargs):
        """Start passkey registration."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @token_ratelimiting()
    def passkey_register_complete(self, request, *args, **kwargs):
        """Verify and save a new passkey."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        passkey = serializer.save()

        passkey_registered.send(sender=self.__class__, user=request.user)
        PasskeyRegisteredEmail(request.user, passkey.name).send()

        return Response(serializer.data, status=status.HTTP_201_CREATED)

    @action(detail=False, methods=["post"])
    def passkey_login_begin(self, request, *args, **kwargs):
        """Start passkey login."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @token_ratelimiting()
    def passkey_login_complete(self, request, *args, **kwargs):
        """Log in a user with a passkey."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        login_successful.send(sender=self.__class__, user=serializer.user)
        LoginNotificationEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["get"])
    def passkeys(self, request, *args, **kwargs):
        """List the passkeys of the user."""

        queryset = WebAuthnCredential.objects.filter(user=request.user).order_by(
            "-created_at"
        )
        serializer = self.get_serializer(queryset, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(
        detail=False,
        methods=["get"],
        url_path=r"passkeys/(?P<passkey_id>\d+)",
    )
    def passkey(self, request, passkey_id, *args, **kwargs):
        """Get one passkey."""

        serializer = self.get_serializer(self._get_passkey(passkey_id))
        return Response(serializer.data, status=status.HTTP_200_OK)

    @passkey.mapping.patch
    def passkey_update(self, request, passkey_id, *args, **kwargs):
        """Rename a passkey."""

        serializer = self.get_serializer(
            self._get_passkey(passkey_id), data=request.data, partial=True
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @passkey.mapping.delete
    @password_ratelimiting()
    def passkey_delete(self, request, passkey_id, *args, **kwargs):
        """Delete a passkey."""

        passkey = self._get_passkey(passkey_id)
        name = passkey.name

        serializer = self.get_serializer(passkey, data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        passkey_deleted.send(sender=self.__class__, user=request.user)
        PasskeyDeletedEmail(request.user, name).send()

        return Response(serializer.data, status=status.HTTP_200_OK)
