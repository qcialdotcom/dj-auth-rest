"""
dj_auth_rest.views.social.github
================================

Views for GitHub authentication workflows.
"""

from typing import ClassVar

from django.utils import timezone
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken

from ...configs import settings
from ...models import SocialAccountProvider
from ...signals import (
    github_linked,
    github_unlinked,
    login_successful,
    new_user_registered,
    social_linked,
    social_unlinked,
)
from ...utils.email import (
    LoginNotificationEmail,
    SocialAccountLinkedEmail,
    SocialAccountUnlinkedEmail,
)
from ...utils.ratelimiting import password_ratelimiting
from ...utils.token import TokenPurpose, issue_social_auth_token
from . import BaseSocialAuthViewSet


@extend_schema(tags=["Social Authentication GitHub"])
class GithubAuthViewSet(BaseSocialAuthViewSet):
    """
    Viewset for GitHub authentication and account management actions.
    """

    public_actions: ClassVar[list] = ["login_or_register", "state"]
    protected_actions: ClassVar[list] = ["link", "unlink"]

    def get_serializer_class(self):
        """
        Return the serializer associated with the current action.
        """

        if self.action == "state":
            return settings.SERIALIZERS.GITHUB_STATE
        elif self.action == "login_or_register":
            return settings.SERIALIZERS.GITHUB_LOGIN_OR_REGISTER
        elif self.action == "link":
            return settings.SERIALIZERS.GITHUB_LINK
        elif self.action == "unlink":
            return settings.SERIALIZERS.GITHUB_UNLINK

        return super().get_serializer_class()

    @action(detail=False, methods=["get"])
    def state(self, request):
        """
        Generate an OAuth state token for GitHub authentication.
        """

        serializer = self.get_serializer(
            {
                "state": issue_social_auth_token(
                    TokenPurpose.SOCIAL_AUTH, SocialAccountProvider.GITHUB
                )
            }
        )

        return Response(
            serializer.data,
            status=status.HTTP_200_OK,
        )

    @action(detail=False, methods=["post"])
    def login_or_register(self, request):
        """
        Authenticate a user with GitHub and return JWT credentials.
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
                provider=SocialAccountProvider.GITHUB,
            )

        user.last_login = timezone.now()
        user.save(update_fields=["last_login"])

        login_successful.send_robust(
            sender=self.__class__,
            request=request,
            user=user,
            provider=SocialAccountProvider.GITHUB,
        )
        LoginNotificationEmail(user).send()

        if serializer.auto_linked:
            SocialAccountLinkedEmail(
                user, provider=SocialAccountProvider.GITHUB.label
            ).send()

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
    @password_ratelimiting()
    def link(self, request):
        """
        Link a GitHub account to the authenticated user.
        """

        serializer = self.get_serializer(data=request.data)

        serializer.is_valid(raise_exception=True)
        serializer.save()

        github_linked.send_robust(
            sender=self.__class__,
            request=request,
            user=request.user,
            provider=SocialAccountProvider.GITHUB,
        )

        social_linked.send_robust(
            sender=self.__class__,
            request=request,
            user=request.user,
            provider=SocialAccountProvider.GITHUB,
        )
        SocialAccountLinkedEmail(
            request.user, provider=SocialAccountProvider.GITHUB.label
        ).send()

        return Response(
            status=status.HTTP_204_NO_CONTENT,
        )

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def unlink(self, request):
        """
        Remove the GitHub account association from the authenticated user.
        """

        serializer = self.get_serializer(data=request.data)

        serializer.is_valid(raise_exception=True)
        user = serializer.unlink()

        github_unlinked.send_robust(
            sender=self.__class__,
            request=request,
            user=user,
            provider=SocialAccountProvider.GITHUB,
        )

        social_unlinked.send_robust(
            sender=self.__class__,
            request=request,
            user=user,
            provider=SocialAccountProvider.GITHUB,
        )
        SocialAccountUnlinkedEmail(
            user, provider=SocialAccountProvider.GITHUB.label
        ).send()

        return Response(
            status=status.HTTP_204_NO_CONTENT,
        )
