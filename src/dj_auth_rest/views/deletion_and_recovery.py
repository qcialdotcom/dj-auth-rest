"""
dj_auth_rest.views.deletion_and_recovery
========================================

Account deletion and recovery views for dj_auth_rest.
"""

from typing import ClassVar

from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..signals import account_marked_for_deletion, account_restored
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle
from ..utils.email import (
    AccountDeletionSuccessEmail,
    AccountRecoveryEmail,
    AccountRecoverySuccessEmail,
)
from ..utils.ratelimiting import (
    email_ratelimiting,
    password_ratelimiting,
    token_ratelimiting,
)


@extend_schema(tags=["User Account Deletion and Recovery Management"])
class UserAccountDeletionAndRecoveryManagementViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        if self.action == "account_delete":
            return [IsAuthenticated()]
        return [AllowAny()]

    def get_serializer_class(self):
        if self.action == "account_recover_request":
            return settings.SERIALIZERS.ACCOUNT_RECOVER_REQUEST
        elif self.action == "account_recover_confirm":
            return settings.SERIALIZERS.ACCOUNT_RECOVER_CONFIRM
        elif self.action == "account_delete":
            return settings.SERIALIZERS.ACCOUNT_DELETION_REQUEST
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    @email_ratelimiting(user_field="email")
    def account_recover_request(self, request, *args, **kwargs):
        """Request an account recovery email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        user = serializer.validated_data["user"]
        if user is not None:
            AccountRecoveryEmail(user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @token_ratelimiting(user_field="uid")
    def account_recover_confirm(self, request, *args, **kwargs):
        """Recover a deleted account using the emailed link."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        account_restored.send(sender=self.__class__, user=serializer.user)
        AccountRecoverySuccessEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def account_delete(self, request, *args, **kwargs):
        """Delete the current user's account (recoverable for a limited time)."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        account_marked_for_deletion.send(sender=self.__class__, user=serializer.user)
        AccountDeletionSuccessEmail(
            serializer.user,
            recovery_duration=settings.MODEL.USER.ACCOUNT_DELETION_RETENTION_DAYS,
        ).send()

        return Response(serializer.data, status=status.HTTP_200_OK)
