"""
dj_auth_rest.views.social.google
================================

Views for Google authentication workflows.
"""

from typing import ClassVar

from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken

from ...models import SocialAccountProvider
from ...serializers.social.google import (
    LinkGoogleAuthSerializer,
    LoginOrRegisterGoogleAuthSerializer,
    UnlinkGoogleAuthSerializer,
)
from ...signals import (
    google_linked,
    google_unlinked,
    login_successful,
    new_user_registered,
    social_linked,
    social_unlinked,
)
from . import BaseSocialAuthViewSet


class GoogleAuthViewSet(BaseSocialAuthViewSet):
    """
    Viewset for Google authentication and account management actions.
    """

    public_actions: ClassVar[list] = ["login"]
    protected_actions: ClassVar[list] = ["link", "unlink"]

    def get_serializer_class(self):
        """
        Return the serializer associated with the current action.
        """

        if self.action == "login":
            return LoginOrRegisterGoogleAuthSerializer
        elif self.action == "link":
            return LinkGoogleAuthSerializer
        elif self.action == "unlink":
            return UnlinkGoogleAuthSerializer

        return super().get_serializer_class()

    @action(detail=False, methods=["post"])
    def login(self, request):
        """
        Authenticate a user with Google and return JWT credentials.
        """

        serializer = self.get_serializer(data=request.data)

        serializer.is_valid(raise_exception=True)
        user = serializer.save()

        refresh = RefreshToken.for_user(user)

        if user.last_login is None:
            new_user_registered.send_robust(
                sender=self.__class__,
                request=request,
                user=user,
                provider=SocialAccountProvider.GOOGLE,
            )

        user.last_login = timezone.now()
        user.save(update_fields=["last_login"])

        login_successful.send_robust(
            sender=self.__class__,
            request=request,
            user=user,
            provider=SocialAccountProvider.GOOGLE,
        )

        serializer = self.get_serializer(
            {
                "access": str(refresh.access_token),
                "refresh": str(refresh),
            }
        )

        return Response(
            serializer.data,
            status=status.HTTP_200_OK,
        )

    @action(detail=False, methods=["post"])
    def link(self, request):
        """
        Link a Google account to the authenticated user.
        """

        serializer = self.get_serializer(data=request.data)

        serializer.is_valid(raise_exception=True)
        serializer.save()

        google_linked.send_robust(
            sender=self.__class__,
            request=request,
            user=request.user,
            provider=SocialAccountProvider.GOOGLE,
        )

        social_linked.send_robust(
            sender=self.__class__,
            request=request,
            user=request.user,
            provider=SocialAccountProvider.GOOGLE,
        )

        return Response(
            status=status.HTTP_204_NO_CONTENT,
        )

    @action(detail=False, methods=["post"])
    def unlink(self, request):
        """
        Remove the Google account association from the authenticated user.
        """

        serializer = self.get_serializer(data=request.data)

        serializer.is_valid(raise_exception=True)
        user = serializer.unlink()

        google_unlinked.send_robust(
            sender=self.__class__,
            request=request,
            user=user,
            provider=SocialAccountProvider.GOOGLE,
        )

        social_unlinked.send_robust(
            sender=self.__class__,
            request=request,
            user=user,
            provider=SocialAccountProvider.GOOGLE,
        )

        return Response(
            status=status.HTTP_204_NO_CONTENT,
        )
