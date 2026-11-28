"""
dj_auth_rest.views
==================

Views for dj_auth_rest.
"""

from typing import ClassVar

from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from ..configs import settings
from ..permissions import CurrentUserOnly, UnauthenticatedOnly
from ..throttles import RegistrationThrottle, UserProfileThrottle
from ..utils.email import EmailVerificationEmail, EmailVerificationSuccessEmail


@extend_schema_view(
    register=extend_schema(auth=[]),
    verify_email=extend_schema(auth=[]),
    resend_verification_email=extend_schema(auth=[]),
)
class UserRegistrationViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar[list] = [RegistrationThrottle]

    def get_permissions(self):
        return [UnauthenticatedOnly()]

    def get_serializer_class(self):
        if self.action == "register":
            return settings.SERIALIZERS.REGISTER
        elif self.action == "verify_email":
            return settings.SERIALIZERS.VERIFY_EMAIL
        elif self.action == "resend_verification_email":
            return settings.SERIALIZERS.RESEND_VERIFICATION_EMAIL
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    def register(self, request, *args, **kwargs):
        """Register a new user."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        EmailVerificationEmail(serializer.user).send()
        return Response(serializer.data, status=status.HTTP_201_CREATED)

    @action(detail=False, methods=["post"])
    def verify_email(self, request, *args, **kwargs):
        """Verify a user's email address and log the user in."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        EmailVerificationSuccessEmail(serializer.validated_data["user"]).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def resend_verification_email(self, request, *args, **kwargs):
        """Resend the email verification email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        user = serializer.validated_data["user"]
        if user is not None:
            EmailVerificationEmail(user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)


class UserProfileViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar[list] = [UserProfileThrottle]

    def get_permissions(self):
        return [CurrentUserOnly()]

    def get_serializer_class(self):
        if self.action == "me":
            return settings.SERIALIZERS.USER_PROFILE
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["get", "put", "patch"])
    def me(self, request, *args, **kwargs):
        """Get or update the current user's profile."""

        user = request.user

        if request.method == "GET":
            return Response(self.get_serializer(user).data)

        serializer = self.get_serializer(
            user,
            data=request.data,
            partial=request.method == "PATCH",
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)
