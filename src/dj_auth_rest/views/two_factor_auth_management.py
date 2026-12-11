"""
dj_auth_rest.views.two_factor_auth_management
=============================================

Two-factor authentication management views for dj_auth_rest.
"""

from typing import ClassVar

from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..signals import (
    totp_disabled,
    totp_enabled,
    totp_recovery_codes_regenerated,
    two_factor_auth_disabled,
    two_factor_auth_enabled,
)
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle
from ..utils.email import (
    TotpDisabledEmail,
    TotpEnabledEmail,
    TwoFactorDisabledEmail,
    TwoFactorEnabledEmail,
)
from ..utils.ratelimiting import otp_ratelimiting, password_ratelimiting


@extend_schema(tags=["Two-Factor Authentication Management"])
class UserTwoFactorAuthManagementViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        return [IsAuthenticated()]

    def get_serializer_class(self):
        if self.action == "enable_2fa":
            return settings.SERIALIZERS.ENABLE_TWO_FACTOR
        elif self.action == "disable_2fa":
            return settings.SERIALIZERS.DISABLE_TWO_FACTOR
        elif self.action == "get_2fa_methods":
            return settings.SERIALIZERS.GET_TWO_FACTOR_AUTH_METHODS
        elif self.action == "set_default_2fa_method":
            return settings.SERIALIZERS.SET_DEFAULT_TWO_FACTOR_AUTH_METHOD
        elif self.action == "totp_create":
            return settings.SERIALIZERS.TOTP_CREATE_RESPONSE
        elif self.action == "totp_confirm":
            return settings.SERIALIZERS.TOTP_CONFIRM_REQUEST
        elif self.action == "totp_request_backup_codes_again":
            return settings.SERIALIZERS.TOTP_REQUEST_BACKUP_CODES_AGAIN
        elif self.action == "totp_disable":
            return settings.SERIALIZERS.DISABLE_TOTP
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def enable_2fa(self, request, *args, **kwargs):
        """Enable two-factor authentication."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        two_factor_auth_enabled.send(sender=self.__class__, user=request.user)
        TwoFactorEnabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def disable_2fa(self, request, *args, **kwargs):
        """Disable two-factor authentication."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        two_factor_auth_disabled.send(sender=self.__class__, user=request.user)
        TwoFactorDisabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["get"])
    def get_2fa_methods(self, request, *args, **kwargs):
        """Get all and currently available two-factor authentication methods."""

        return Response(
            self.get_serializer(request.user).data, status=status.HTTP_200_OK
        )

    @action(detail=False, methods=["post"])
    def set_default_2fa_method(self, request, *args, **kwargs):
        """Set the default two-factor authentication method."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def totp_create(self, request, *args, **kwargs):
        """Start authenticator app (TOTP) setup."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @otp_ratelimiting()
    def totp_confirm(self, request, *args, **kwargs):
        """Confirm authenticator app (TOTP) setup and receive backup codes."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_enabled.send(sender=self.__class__, user=request.user)
        TotpEnabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def totp_request_backup_codes_again(self, request, *args, **kwargs):
        """Generate a new set of backup codes."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_recovery_codes_regenerated.send(sender=self.__class__, user=request.user)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def totp_disable(self, request, *args, **kwargs):
        """Disable authenticator app (TOTP)."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_disabled.send(sender=self.__class__, user=request.user)
        TotpDisabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)
