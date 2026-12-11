"""
dj_auth_rest.views.me
=====================

User profile views for dj_auth_rest.
"""

from typing import ClassVar

from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle


@extend_schema(tags=["User Profile"])
class UserProfileViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        return [IsAuthenticated()]

    @classmethod
    def get_extra_actions(cls):
        if settings.MODEL.USER.USE_PRESIGNED_DP_UPLOAD:
            disabled = {"dp_server_upload"}
        else:
            disabled = {"dp_presigned_upload_url", "dp_presigned_upload_confirm"}

        return [
            action
            for action in super().get_extra_actions()
            if action.__name__ not in disabled
        ]

    def get_serializer_class(self):
        if self.action == "me":
            return settings.SERIALIZERS.USER_PROFILE
        elif self.action == "dp_server_upload":
            return settings.SERIALIZERS.DP_SERVER_UPLOAD
        elif self.action == "dp_presigned_upload_url":
            return settings.SERIALIZERS.DP_PRESIGNED_UPLOAD_URL
        elif self.action == "dp_presigned_upload_confirm":
            return settings.SERIALIZERS.DP_PRESIGNED_UPLOAD_CONFIRM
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

    @action(
        detail=False,
        methods=["post"],
        url_path="me/dp/upload",
        parser_classes=[MultiPartParser, FormParser],
    )
    def dp_server_upload(self, request, *args, **kwargs):
        """Upload or replace the current user's profile picture through the server."""

        serializer = self.get_serializer(request.user, data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"], url_path="me/dp/presigned-url")
    def dp_presigned_upload_url(self, request, *args, **kwargs):
        """Get a presigned URL to upload a profile picture directly to the bucket."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"], url_path="me/dp/presigned-confirm")
    def dp_presigned_upload_confirm(self, request, *args, **kwargs):
        """Save the uploaded object as the current user's profile picture."""

        serializer = self.get_serializer(request.user, data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)
