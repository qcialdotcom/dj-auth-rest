"""
dj_auth_rest.views
==================

Views for dj_auth_rest.
"""

from typing import ClassVar

from django.db import transaction
from django.utils.decorators import method_decorator
from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..models import TwoFactorAuthType
from ..signals import (
    account_marked_for_deletion,
    account_restored,
    email_2fa_sent,
    email_2fa_verified,
    email_changed,
    login_successful,
    logout_successful,
    new_user_registered,
    password_changed,
    totp_2fa_verified,
    totp_disabled,
    totp_enabled,
    totp_recovery_code_used,
    totp_recovery_codes_regenerated,
    two_factor_auth_disabled,
    two_factor_auth_enabled,
    user_email_verified,
)
from ..throttle import GeneralAnonThrottle, GeneralUserThrottle
from ..utils.email import (
    AccountDeletionSuccessEmail,
    AccountRecoveryEmail,
    AccountRecoverySuccessEmail,
    EmailChangeOtpEmail,
    EmailChangeSuccessEmail,
    EmailVerificationEmail,
    EmailVerificationSuccessEmail,
    LoginNotificationEmail,
    PasswordChangedEmail,
    PasswordResetEmail,
    PasswordResetSuccessEmail,
    TotpDisabledEmail,
    TotpEnabledEmail,
    TwoFactorDisabledEmail,
    TwoFactorEnabledEmail,
    TwoFactorOtpEmail,
)
from ..utils.ratelimiting import (
    choose_two_factor_email_ratelimiting,
    email_ratelimiting,
    otp_ratelimiting,
    password_ratelimiting,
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


@extend_schema(tags=["Two-Factor Authentication Management"])
class UserTwoFactorAuthManagementViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        return [IsAuthenticated()]

    def get_serializer_class(self):
        if self.action == "enable_2fa":
            return settings.SERIALIZERS.ENABLE_TWO_FACTOR
        elif self.action == "disable_2fa":
            return settings.SERIALIZERS.DISABLE_TWO_FACTOR
        elif self.action == "get_2fa_methods":
            return settings.SERIALIZERS.GET_TWO_FACTOR_AUTH_METHODS
        elif self.action == "set_default_2fa_method":
            return settings.SERIALIZERS.SET_DEFAULT_TWO_FACTOR_AUTH_METHOD
        elif self.action == "totp_create":
            return settings.SERIALIZERS.TOTP_CREATE_RESPONSE
        elif self.action == "totp_confirm":
            return settings.SERIALIZERS.TOTP_CONFIRM_REQUEST
        elif self.action == "totp_request_backup_codes_again":
            return settings.SERIALIZERS.TOTP_REQUEST_BACKUP_CODES_AGAIN
        elif self.action == "totp_disable":
            return settings.SERIALIZERS.DISABLE_TOTP
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def enable_2fa(self, request, *args, **kwargs):
        """Enable two-factor authentication."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        two_factor_auth_enabled.send(sender=self.__class__, user=request.user)
        TwoFactorEnabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def disable_2fa(self, request, *args, **kwargs):
        """Disable two-factor authentication."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        two_factor_auth_disabled.send(sender=self.__class__, user=request.user)
        TwoFactorDisabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["get"])
    def get_2fa_methods(self, request, *args, **kwargs):
        """Get all and currently available two-factor authentication methods."""

        return Response(
            self.get_serializer(request.user).data, status=status.HTTP_200_OK
        )

    @action(detail=False, methods=["post"])
    def set_default_2fa_method(self, request, *args, **kwargs):
        """Set the default two-factor authentication method."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def totp_create(self, request, *args, **kwargs):
        """Start authenticator app (TOTP) setup."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @otp_ratelimiting()
    def totp_confirm(self, request, *args, **kwargs):
        """Confirm authenticator app (TOTP) setup and receive backup codes."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_enabled.send(sender=self.__class__, user=request.user)
        TotpEnabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def totp_request_backup_codes_again(self, request, *args, **kwargs):
        """Generate a new set of backup codes."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_recovery_codes_regenerated.send(sender=self.__class__, user=request.user)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def totp_disable(self, request, *args, **kwargs):
        """Disable authenticator app (TOTP)."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_disabled.send(sender=self.__class__, user=request.user)
        TotpDisabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)


@extend_schema(tags=["User Password Management"])
class UserPasswordManagementViewSet(viewsets.GenericViewSet):
    throttle_classes: ClassVar = [GeneralAnonThrottle, GeneralUserThrottle]

    def get_permissions(self):
        if self.action == "change_password":
            return [IsAuthenticated()]
        return [AllowAny()]

    def get_serializer_class(self):
        if self.action == "password_reset_request":
            return settings.SERIALIZERS.PASSWORD_RESET_REQUEST
        elif self.action == "password_reset_confirm":
            return settings.SERIALIZERS.PASSWORD_RESET_CONFIRM
        elif self.action == "change_password":
            return settings.SERIALIZERS.CHANGE_PASSWORD
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    @email_ratelimiting(user_field="email")
    def password_reset_request(self, request, *args, **kwargs):
        """Request a password reset email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        user = serializer.validated_data["user"]
        if user is not None:
            PasswordResetEmail(user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @token_ratelimiting(user_field="uid")
    def password_reset_confirm(self, request, *args, **kwargs):
        """Reset the password using the emailed link."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        password_changed.send(sender=self.__class__, user=serializer.user)
        PasswordResetSuccessEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    @password_ratelimiting()
    def change_password(self, request, *args, **kwargs):
        """Change the password of the logged-in user."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        password_changed.send(sender=self.__class__, user=serializer.user)
        PasswordChangedEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)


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
