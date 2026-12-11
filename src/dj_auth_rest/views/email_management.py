"""
dj_auth_rest.views.email_management
===================================

Email management views for dj_auth_rest.
"""

from typing import ClassVar

from django.db import transaction
from django.utils.decorators import method_decorator
from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..signals import email_changed
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle
from ..utils.email import EmailChangeOtpEmail, EmailChangeSuccessEmail
from ..utils.ratelimiting import (
    email_ratelimiting,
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
@extend_schema(tags=["User Email Management"])
class UserEmailManagementViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        return [IsAuthenticated()]

    def get_serializer_class(self):
        if self.action == "request_new_email":
            return settings.SERIALIZERS.REQUEST_NEW_EMAIL
        elif self.action == "confirm_new_email":
            return settings.SERIALIZERS.CONFIRM_NEW_EMAIL
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    @email_ratelimiting()
    @password_ratelimiting()
    def request_new_email(self, request, *args, **kwargs):
        """Send a verification code to the new email address."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        EmailChangeOtpEmail(serializer.user, serializer.otp).send(
            to=serializer.new_email
        )

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @otp_ratelimiting()
    def confirm_new_email(self, request, *args, **kwargs):
        """Verify the new-email code and switch the account to the new email."""

        # Capture the old address before save() overwrites it
        old_email = request.user.email

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        email_changed.send(sender=self.__class__, user=serializer.user)

        # Notify the old address that the email has been changed
        EmailChangeSuccessEmail(serializer.user).send(to=old_email)
        # Confirm to the new address that the email has been changed
        EmailChangeSuccessEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)
