"""
dj_auth_rest.views
==================

Views for dj_auth_rest.
"""

from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from ..configs import settings
from ..permissions import CurrentUserOnly, UnauthenticatedOnly
from ..signals import (
    account_marked_for_deletion,
    account_restored,
    email_2fa_verified,
    email_changed,
    login_successful,
    logout_successful,
    new_user_registered,
    password_changed,
    totp_disabled,
    totp_enabled,
    totp_recovery_codes_regenerated,
    two_factor_auth_disabled,
    two_factor_auth_enabled,
    user_email_verified,
)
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
from ..utils.throttles import (
    AccountDeletionAndRecoveryManagementThrottle,
    AuthenticationThrottle,
    EmailManagementThrottle,
    EmailSendingThrottle,
    PasswordManagementThrottle,
    RegistrationThrottle,
    TwoFactorAuthManagementThrottle,
    UserProfileThrottle,
)


@extend_schema(tags=["User Registration"])
@extend_schema_view(
    register=extend_schema(auth=[]),
    verify_email=extend_schema(auth=[]),
    resend_verification_email=extend_schema(auth=[]),
)
class UserRegistrationViewSet(viewsets.GenericViewSet):
    def get_throttles(self):
        if self.action in ["register", "verify_email"]:
            return [RegistrationThrottle()]
        elif self.action == "resend_verification_email":
            return [EmailSendingThrottle()]
        return super().get_throttles()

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

        new_user_registered.send(sender=self.__class__, user=serializer.user)
        EmailVerificationEmail(serializer.user).send()
        return Response(serializer.data, status=status.HTTP_201_CREATED)

    @action(detail=False, methods=["post"])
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
    def resend_verification_email(self, request, *args, **kwargs):
        """Resend the email verification email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        user = serializer.validated_data["user"]
        if user is not None:
            EmailVerificationEmail(user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)


@extend_schema(tags=["User Authentication"])
@extend_schema_view(
    login=extend_schema(auth=[]),
    choose_2fa_method=extend_schema(auth=[]),
    verify_2fa=extend_schema(auth=[]),
)
class UserAuthenticationViewSet(viewsets.GenericViewSet):
    def get_throttles(self):
        if self.action in ["login", "verify_2fa", "logout"]:
            return [AuthenticationThrottle()]
        elif self.action == "choose_2fa_method":
            return [EmailSendingThrottle()]
        return super().get_throttles()

    def get_permissions(self):
        if self.action == "logout":
            return [IsAuthenticated()]
        return [UnauthenticatedOnly()]

    def get_serializer_class(self):
        if self.action == "login":
            return settings.SERIALIZERS.LOGIN
        elif self.action == "choose_2fa_method":
            return settings.SERIALIZERS.CHOOSE_TWO_FACTOR_METHOD
        elif self.action == "verify_2fa":
            return settings.SERIALIZERS.VERIFY_TWO_FACTOR
        elif self.action == "logout":
            return settings.SERIALIZERS.LOGOUT
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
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
    def choose_2fa_method(self, request, *args, **kwargs):
        """Choose a two-factor authentication method."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        if serializer.otp is not None:
            TwoFactorOtpEmail(serializer.user, serializer.otp).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def verify_2fa(self, request, *args, **kwargs):
        """Verify a two-factor authentication method."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        email_2fa_verified.send(sender=self.__class__, user=serializer.user)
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


@extend_schema(tags=["Two-Factor Authentication Management"])
class UserTwoFactorAuthManagementViewSet(viewsets.GenericViewSet):
    def get_throttles(self):
        return [TwoFactorAuthManagementThrottle()]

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
    def enable_2fa(self, request, *args, **kwargs):
        """Enable two-factor authentication."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        two_factor_auth_enabled.send(sender=self.__class__, user=request.user)
        TwoFactorEnabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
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
    def totp_create(self, request, *args, **kwargs):
        """Start authenticator app (TOTP) setup."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def totp_confirm(self, request, *args, **kwargs):
        """Confirm authenticator app (TOTP) setup and receive backup codes."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_enabled.send(sender=self.__class__, user=request.user)
        TotpEnabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def totp_request_backup_codes_again(self, request, *args, **kwargs):
        """Generate a new set of backup codes."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_recovery_codes_regenerated.send(sender=self.__class__, user=request.user)
        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def totp_disable(self, request, *args, **kwargs):
        """Disable authenticator app (TOTP)."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        totp_disabled.send(sender=self.__class__, user=request.user)
        TotpDisabledEmail(request.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)


@extend_schema(tags=["User Password Management"])
@extend_schema_view(
    password_reset_request=extend_schema(auth=[]),
    password_reset_confirm=extend_schema(auth=[]),
)
class UserPasswordManagementViewSet(viewsets.GenericViewSet):
    def get_throttles(self):
        if self.action == "password_reset_request":
            return [EmailSendingThrottle()]
        elif self.action in ["password_reset_confirm", "change_password"]:
            return [PasswordManagementThrottle()]
        return super().get_throttles()

    def get_permissions(self):
        if self.action == "change_password":
            return [IsAuthenticated()]
        return [UnauthenticatedOnly()]

    def get_serializer_class(self):
        if self.action == "password_reset_request":
            return settings.SERIALIZERS.PASSWORD_RESET_REQUEST
        elif self.action == "password_reset_confirm":
            return settings.SERIALIZERS.PASSWORD_RESET_CONFIRM
        elif self.action == "change_password":
            return settings.SERIALIZERS.CHANGE_PASSWORD
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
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
    def password_reset_confirm(self, request, *args, **kwargs):
        """Reset the password using the emailed link."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        password_changed.send(sender=self.__class__, user=serializer.user)
        PasswordResetSuccessEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def change_password(self, request, *args, **kwargs):
        """Change the password of the logged-in user."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        password_changed.send(sender=self.__class__, user=serializer.user)
        PasswordChangedEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)


@extend_schema(tags=["User Email Management"])
class UserEmailManagementViewSet(viewsets.GenericViewSet):
    def get_throttles(self):
        if self.action in ["start_email_change", "request_new_email"]:
            return [EmailSendingThrottle()]
        elif self.action == "confirm_new_email":
            return [EmailManagementThrottle()]
        return super().get_throttles()

    def get_permissions(self):
        return [IsAuthenticated()]

    def get_serializer_class(self):
        if self.action == "start_email_change":
            return settings.SERIALIZERS.START_EMAIL_CHANGE
        elif self.action == "request_new_email":
            return settings.SERIALIZERS.REQUEST_NEW_EMAIL
        elif self.action == "confirm_new_email":
            return settings.SERIALIZERS.CONFIRM_NEW_EMAIL
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
    def start_email_change(self, request, *args, **kwargs):
        """Verify the password and send a code to the current email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        EmailChangeOtpEmail(serializer.user, serializer.otp).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def request_new_email(self, request, *args, **kwargs):
        """Verify the current-email code and send a code to the new email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        EmailChangeOtpEmail(serializer.user, serializer.otp).send(
            to=serializer.new_email
        )

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
    def confirm_new_email(self, request, *args, **kwargs):
        """Verify the new-email code and switch the account to the new email."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        email_changed.send(sender=self.__class__, user=serializer.user)
        EmailChangeSuccessEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)


@extend_schema(tags=["User Account Deletion and Recovery Management"])
@extend_schema_view(
    account_recover_request=extend_schema(auth=[]),
    account_recover_confirm=extend_schema(auth=[]),
)
class UserAccountDeletionAndRecoveryManagementViewSet(viewsets.GenericViewSet):
    def get_throttles(self):
        if self.action == "account_recover_request":
            return [EmailSendingThrottle()]
        elif self.action in ["account_recover_confirm", "account_delete"]:
            return [AccountDeletionAndRecoveryManagementThrottle()]
        return super().get_throttles()

    def get_permissions(self):
        if self.action == "account_delete":
            return [IsAuthenticated()]
        return [UnauthenticatedOnly()]

    def get_serializer_class(self):
        if self.action == "account_recover_request":
            return settings.SERIALIZERS.ACCOUNT_RECOVER_REQUEST
        elif self.action == "account_recover_confirm":
            return settings.SERIALIZERS.ACCOUNT_RECOVER_CONFIRM
        elif self.action == "account_delete":
            return settings.SERIALIZERS.ACCOUNT_DELETION_REQUEST
        return settings.SERIALIZERS.EMPTY

    @action(detail=False, methods=["post"])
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
    def account_recover_confirm(self, request, *args, **kwargs):
        """Recover a deleted account using the emailed link."""

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        account_restored.send(sender=self.__class__, user=serializer.user)
        AccountRecoverySuccessEmail(serializer.user).send()

        return Response(serializer.data, status=status.HTTP_200_OK)

    @action(detail=False, methods=["post"])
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
    def get_throttles(self):
        return [UserProfileThrottle()]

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
