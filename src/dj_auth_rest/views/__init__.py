"""
dj_auth_rest.views
==================

Views for dj_auth_rest.
"""

from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from ..configs import settings
from ..permissions import CurrentUserOnly


class UserProfileViewSet(viewsets.GenericViewSet):
    def get_permissions(self):
        if self.action == "me":
            return [CurrentUserOnly()]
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
