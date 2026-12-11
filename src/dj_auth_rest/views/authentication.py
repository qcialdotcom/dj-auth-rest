"""
dj_auth_rest.views.authentication
=================================

Authentication views for dj_auth_rest.
"""

from typing import ClassVar

from django.db import transaction
from django.utils.decorators import method_decorator
from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..models import TwoFactorAuthType
from ..signals import (
    email_2fa_sent,
    email_2fa_verified,
    login_successful,
    logout_successful,
    totp_2fa_verified,
    totp_recovery_code_used,
)
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle
from ..utils.email import LoginNotificationEmail, TwoFactorOtpEmail
from ..utils.ratelimiting import (
    choose_two_factor_email_ratelimiting,
    otp_ratelimiting,
    password_ratelimiting,
)


# Why this decorator is here:
# Some projects set ATOMIC_REQUESTS = True in their DATABASES setting.
# Then Django runs the whole request inside one database transaction.
# If the request ends with an error, Django undoes (rolls back) every
# database change made in that request.
#
# When a user enters a wrong OTP code, we save "attempts + 1" and then
# return an error. Without this decorator, Django would undo that save,
# so the attempt count would never go up and MAX_ATTEMPTS would never
# block anyone. The user could then guess codes again and again.
#
# This decorator turns off ATOMIC_REQUESTS for this viewset only,
# so the attempt count stays saved.
# If ATOMIC_REQUESTS is not set, this decorator does nothing.
@method_decorator(transaction.non_atomic_requests, name="dispatch")
@extend_schema(tags=["User Authentication"])
class UserAuthenticationViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        if self.action in (
            "logout",
            "logout_from_all_devices",
            "logout_from_all_devices_except_current",
        ):
            return [IsAuthenticated()]
        return [AllowAny()]

    def get_serializer_class(self):
        if self.action == "login":
            return settings.SERIALIZERS.LOGIN
        elif self.action == "choose_2fa_method":
            return settings.SERIALIZERS.CHOOSE_TWO_FACTOR_METHOD
        elif self.action == "verify_2fa":
            return settings.SERIALIZERS.VERIFY_TWO_FACTOR
        elif self.action == "logout":
            return settings.SERIALIZERS.LOGOUT
        elif self.action == "logout_from_all_devices":
            return settings.SERIALIZERS.LOGOUT_FROM_ALL_DEVICES
        elif self.action == "logout_from_all_devices_except_current":
            return settings.SERIALIZERS.LOGOUT_FROM_ALL_DEVICES_EXCEPT_CURRENT
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    @password_ratelimiting(user_field="email")
    def login(self, request, *args, **kwargs):
        """Log in a user."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        if "access_token" in serializer.data:
            login_successful.send(sender=self.__class__, user=serializer.user)
            LoginNotificationEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @choose_two_factor_email_ratelimiting(user_field="challenge_token")
    def choose_2fa_method(self, request, *args, **kwargs):
        """Choose a two-factor authentication method."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        if serializer.otp is not None:
            email_2fa_sent.send(sender=self.__class__, user=serializer.user)
            TwoFactorOtpEmail(serializer.user, serializer.otp).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @otp_ratelimiting(user_field="challenge_token")
    def verify_2fa(self, request, *args, **kwargs):
        """Verify a two-factor authentication method."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        data = serializer.validated_data
        if data["method"] == TwoFactorAuthType.EMAIL:
            email_2fa_verified.send(sender=self.__class__, user=serializer.user)
        else:
            totp_2fa_verified.send(sender=self.__class__, user=serializer.user)
            # A backup code was used when no app code was given
            if not data.get("otp") and data.get("backup_code"):
                totp_recovery_code_used.send(
                    sender=self.__class__, user=serializer.user
                )

        LoginNotificationEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def logout(self, request, *args, **kwargs):
        """Log out a user."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        logout_successful.send(sender=self.__class__, user=request.user)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def logout_from_all_devices(self, request, *args, **kwargs):
        """Log out the user from all devices."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        logout_successful.send(sender=self.__class__, user=request.user)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def logout_from_all_devices_except_current(self, request, *args, **kwargs):
        """Log out the user from all devices except the current one."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        return Response(serializer.data, status=status.HTTP_200_OK)
