"""
dj_auth_rest.views.registration
===============================

Registration views for dj_auth_rest.
"""

from typing import ClassVar

from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from ..configs import settings
from ..signals import new_user_registered, user_email_verified
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle
from ..utils.email import EmailVerificationEmail, EmailVerificationSuccessEmail
from ..utils.ratelimiting import (
    email_ratelimiting,
    register_ratelimiting,
    token_ratelimiting,
)


@extend_schema(tags=["User Registration"])
class UserRegistrationViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        return [AllowAny()]

    def get_serializer_class(self):
        if self.action == "register":
            return settings.SERIALIZERS.REGISTER
        elif self.action == "verify_email":
            return settings.SERIALIZERS.VERIFY_EMAIL
        elif self.action == "resend_verification_email":
            return settings.SERIALIZERS.RESEND_VERIFICATION_EMAIL
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    @register_ratelimiting()
    def register(self, request, *args, **kwargs):
        """Register a new user."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        new_user_registered.send(sender=self.__class__, user=serializer.user)
        EmailVerificationEmail(serializer.user).send()
        return Response(serializer.data, status=status.HTTP_201_CREATED)

    @action(detail=False, methods=["post"])
    @token_ratelimiting(user_field="uid")
    def verify_email(self, request, *args, **kwargs):
        """Verify a user's email address and log the user in."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        user = serializer.validated_data["user"]
        user_email_verified.send(sender=self.__class__, user=user)
        EmailVerificationSuccessEmail(user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @email_ratelimiting(user_field="email")
    def resend_verification_email(self, request, *args, **kwargs):
        """Resend the email verification email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        user = serializer.validated_data["user"]
        if user is not None:
            EmailVerificationEmail(user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)
