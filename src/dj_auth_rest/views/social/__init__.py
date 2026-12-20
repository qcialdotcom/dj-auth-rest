"""
dj_auth_rest.views.social
=========================

Views for social authentication.
"""

from typing import ClassVar

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.generics import GenericAPIView
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import GenericViewSet

from ...configs import settings
from ...models import SocialAccountLinked, SocialAccountProvider
from ...throttle import GeneralAnonThrottle, GeneralUserThrottle


@extend_schema(tags=["Social Authentication"])
class SocialLinkStatusAPIView(GenericAPIView):
    """
    Return the link status of all enabled social authentication
    providers for the authenticated user.
    """

    permission_classes: ClassVar[list] = [IsAuthenticated]
    throttle_classes: ClassVar[list] = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_serializer_class(self):
        """
        Return the serializer configured in settings.
        """

        return settings.SERIALIZERS.SOCIAL_LINK_STATUS_LIST

    def get(self, request, *args, **kwargs):
        """
        Retrieve the social account link status for the current user.
        """

        linked_providers = set(
            SocialAccountLinked.objects.filter(user=request.user).values_list(
                "provider", flat=True
            )
        )

        # A provider is enabled when all its values in PROVIDER_SETTINGS are set.
        enabled_providers = [
            SocialAccountProvider[name]
            for name, provider_settings in settings.SOCIAL_AUTH.PROVIDER_SETTINGS.items()
            if all(value is not None for value in provider_settings.values())
        ]

        providers_status = [
            {
                "label": provider.label,
                "is_linked": provider.value in linked_providers,
            }
            for provider in enabled_providers
        ]

        serializer = self.get_serializer({"providers": providers_status})

        return Response(serializer.data, status=status.HTTP_200_OK)


class BaseSocialAuthViewSet(GenericViewSet):
    """
    Base viewset for social authentication providers.
    """

    public_actions: ClassVar[list] = []
    protected_actions: ClassVar[list] = []

    throttle_classes: ClassVar[list] = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        """
        Return permissions based on the current action.
        """

        if self.action in self.public_actions:
            return [AllowAny()]

        elif self.action in self.protected_actions:
            return [IsAuthenticated()]

        return super().get_permissions()
