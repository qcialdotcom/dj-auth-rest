"""
dj_auth_rest.models
===================

Models for the dj_auth_rest app.
"""

import secrets
from datetime import datetime, timedelta
from typing import Any, ClassVar

import pyotp
from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.models import AbstractBaseUser, AbstractUser
from django.db import IntegrityError, models, transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from .configs import SOCIAL_AUTH_GITHUB, SOCIAL_AUTH_GOOGLE, settings
from .constants import (
    ACCOUNT_NOT_DELETED,
    BACKUP_CODE_LIMIT_REACHED,
    OTP_COOLDOWN_ACTIVE,
    RECOVERY_PERIOD_ACTIVE,
    RECOVERY_PERIOD_ENDED,
    TOTP_ALREADY_ENABLED,
    TOTP_CODE_INVALID,
    TOTP_NOT_SET_UP,
    TOTP_SETUP_ALREADY_COMPLETE,
    TOTP_SETUP_EXISTS,
    TOTP_SETUP_NOT_STARTED,
    USERNAME_TAKEN,
)
from .utils.encryption import decrypt, encrypt
from .validators import validate_username


class DjAuthRestUser(AbstractUser):
    email = models.EmailField(unique=True)
    username = models.CharField(
        max_length=150,
        unique=True,
        null=True,
        blank=True,
        validators=[validate_username],
    )

    dp = models.ImageField(
        upload_to=settings.MODEL.USER.IMAGE_UPLOAD_FOLDER.PROFILE_PICTURE,
        null=True,
        blank=True,
    )
    is_dp_private = models.BooleanField(default=False)

    is_active = models.BooleanField(default=False, db_index=True)
    is_email_verified = models.BooleanField(default=False, db_index=True)
    is_deleted = models.BooleanField(default=False, db_index=True)
    deleted_at = models.DateTimeField(null=True, blank=True, db_index=True)

    is_banned = models.BooleanField(default=False, db_index=True)

    USERNAME_FIELD = "email"

    REQUIRED_FIELDS: ClassVar[list[str]] = ["username"]

    class Meta(AbstractUser.Meta):
        abstract = settings.MODEL.USER.ABSTRACT
        permissions: ClassVar = [
            (
                "admin_action_verify_emails",
                "Can use admin action: mark email as verified",
            ),
            ("admin_action_unban_users", "Can use admin action: unban users"),
            (
                "admin_action_soft_delete_users",
                "Can use admin action: soft delete users",
            ),
            (
                "admin_action_restore_users",
                "Can use admin action: restore deleted users",
            ),
            ("admin_action_ban_users", "Can use admin action: ban users"),
            (
                "admin_action_hard_delete_users",
                "Can use admin action: permanently delete users",
            ),
            (
                "admin_action_force_delete_users",
                "Can use admin action: force delete users",
            ),
        ]

    def clean(self) -> None:
        super().clean()

        if self.email:
            self.email = self.email.lower().strip()

        if not self.username:
            self.username = None
        else:
            username_taken = (
                type(self)
                ._default_manager.filter(username__iexact=self.username)
                .exclude(pk=self.pk)
                .exists()
            )
            if username_taken:
                raise ValidationError(
                    {
                        "detail": {
                            "user_message": "This username is already taken. Please choose a different one.",
                            "developer_message": f"{USERNAME_TAKEN}: Ask the user to enter a different username.",
                        }
                    }
                )

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.is_banned or self.is_deleted:
            self.is_active = False
        elif self.is_superuser:
            self.is_active = True
            self.is_email_verified = True

        self.full_clean()
        super().save(*args, **kwargs)

    def mark_email_verified(self) -> None:
        self.is_email_verified = True
        self.is_active = not self.is_banned and not self.is_deleted
        self.save()

    def ban(self) -> None:
        self.is_banned = True
        self.is_active = False
        self.save()

    def unban(self) -> None:
        self.is_banned = False
        self.is_active = self.is_email_verified and not self.is_deleted
        self.save()

    def is_eligible_for_recovery(self) -> bool:
        if not self.is_deleted or not self.deleted_at:
            return False

        time_since_deletion = timezone.now() - self.deleted_at

        return time_since_deletion <= timedelta(
            days=settings.MODEL.USER.ACCOUNT_DELETION_RETENTION_DAYS
        )

    def restore(self) -> None:
        if not self.is_deleted or not self.deleted_at:
            raise ValidationError(
                {
                    "detail": {
                        "user_message": "This account is not deleted, so there is nothing to bring back.",
                        "developer_message": f"{ACCOUNT_NOT_DELETED}: Do not call restore for this account.",
                    }
                }
            )

        if not self.is_eligible_for_recovery():
            raise ValidationError(
                {
                    "detail": {
                        "user_message": "This account cannot be brought back because recovery time is over. Soon it will be permanently deleted. Then you can create a new account with the same email.",
                        "developer_message": f"{RECOVERY_PERIOD_ENDED}: Show that recovery is no longer possible.",
                    }
                }
            )

        self.is_deleted = False
        self.deleted_at = None
        self.is_active = not self.is_banned and self.is_email_verified
        self.save()

    def mark_as_delete(self) -> None:
        self.is_deleted = True
        self.deleted_at = timezone.now()
        self.is_active = False
        self.save()

    def hard_delete(self) -> None:
        if not self.is_deleted or not self.deleted_at:
            raise ValidationError(
                {
                    "detail": {
                        "user_message": "This account has not been deleted, so it cannot be removed for good.",
                        "developer_message": f"{ACCOUNT_NOT_DELETED}: The account is not soft deleted. Do not call hard delete for it.",
                    }
                }
            )

        if self.is_eligible_for_recovery():
            raise ValidationError(
                {
                    "detail": {
                        "user_message": "This account can still be recovered, so it cannot be deleted for good yet. Please try again after the recovery time is over.",
                        "developer_message": f"{RECOVERY_PERIOD_ACTIVE}: The account is still recoverable. Try again after the recovery period ends.",
                    }
                }
            )

        super().delete()

    def __str__(self) -> str:
        return self.email


class PendingEmailChange(models.Model):
    user = models.OneToOneField(
        django_settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="pending_email_change",
    )
    new_email = models.EmailField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        permissions: ClassVar = [
            (
                "admin_action_force_delete_pending_email_changes",
                "Can use admin action: force delete pending email changes",
            ),
        ]

    def __str__(self) -> str:
        return f"Email change for {self.user.email} -> {self.new_email}"


class Totp(models.Model):
    user = models.OneToOneField(
        django_settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="totp"
    )
    secret_key = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        permissions: ClassVar = [
            (
                "admin_action_disable_authenticator_app",
                "Can use admin action: disable authenticator app",
            ),
            (
                "admin_action_force_delete_totp",
                "Can use admin action: force delete authenticator apps",
            ),
        ]

    @staticmethod
    def generate_totp_secret() -> str:
        return pyotp.random_base32()

    @classmethod
    def create_totp_setup(cls, user: AbstractBaseUser) -> str:
        with transaction.atomic():
            existing = cls.objects.select_for_update().filter(user=user).first()

            if existing:
                if existing.backup_codes.exists():
                    raise ValidationError(
                        {
                            "detail": {
                                "user_message": "An authenticator app is already turned on. Please turn it off before you set up a new one.",
                                "developer_message": f"{TOTP_ALREADY_ENABLED}: Ask the user to disable it first.",
                            }
                        }
                    )

                existing.delete()

            secret = cls.generate_totp_secret()

            try:
                cls.objects.create(user=user, secret_key=encrypt(secret))
            except IntegrityError:
                raise ValidationError(
                    {
                        "detail": {
                            "user_message": "A setup is already in progress. Please try again.",
                            "developer_message": f"{TOTP_SETUP_EXISTS}: Retry or restart the setup.",
                        }
                    }
                )

            return pyotp.TOTP(secret).provisioning_uri(
                name=user.get_username(),
                issuer_name=settings.MODEL.TOTP.TOTP_ISSUER,
            )

    @classmethod
    def _get_user_totp_model_obj(cls, user: AbstractBaseUser) -> "Totp":
        totp = cls.objects.filter(user=user).first()
        if not totp:
            raise ValidationError(
                {
                    "detail": {
                        "user_message": "No authenticator app is set up for this account.",
                        "developer_message": f"{TOTP_NOT_SET_UP}: Show the setup screen.",
                    }
                }
            )

        return totp

    @classmethod
    def verify_totp_code(cls, user: AbstractBaseUser, input_code: str | int) -> bool:
        totp = cls.objects.filter(user=user).first()
        if not totp:
            return False

        try:
            # Return False (same as a wrong code) if the secret cannot be decrypted.
            # A different error here would show an attacker that the stored secret is broken.
            secret = decrypt(totp.secret_key)
        except ValidationError:
            return False

        # intentionally keeping the valid_window=1 to allow for some clock drift between
        # the server and the user's device.
        return pyotp.TOTP(secret).verify(str(input_code), valid_window=1)

    @classmethod
    def confirm_totp_setup(
        cls, user: AbstractBaseUser, input_code: str | int
    ) -> list[str]:
        with transaction.atomic():
            totp = cls.objects.select_for_update().filter(user=user).first()

            if not totp:
                raise ValidationError(
                    {
                        "detail": {
                            "user_message": "You have not started the setup yet. Please start it first.",
                            "developer_message": f"{TOTP_SETUP_NOT_STARTED}: Call the setup step first.",
                        }
                    }
                )

            if BackupCode.objects.filter(totp=totp).exists():
                raise ValidationError(
                    {
                        "detail": {
                            "user_message": "The setup is already finished.",
                            "developer_message": f"{TOTP_SETUP_ALREADY_COMPLETE}: Do not call confirm again.",
                        }
                    }
                )

            if not cls.verify_totp_code(user, input_code):
                raise ValidationError(
                    {
                        "detail": {
                            "user_message": "This code is wrong or too old. Please check your app and try again.",
                            "developer_message": f"{TOTP_CODE_INVALID}: Ask the user to enter a new code.",
                        }
                    }
                )

            return cls.store_backup_codes(user, BackupCode.generate_backup_codes())

    @classmethod
    def disable_totp(cls, user: AbstractBaseUser) -> None:
        with transaction.atomic():
            totp = cls.objects.filter(user=user).first()
            if not totp:
                raise ValidationError(
                    {
                        "detail": {
                            "user_message": "No authenticator app is set up, so there is nothing to turn off.",
                            "developer_message": f"{TOTP_NOT_SET_UP}: Do not call disable for this user.",
                        }
                    }
                )

            BackupCode.objects.filter(totp=totp).delete()
            totp.delete()

            TwoFactorAuth.objects.filter(
                user=user, default_method=TwoFactorAuthType.TOTP
            ).update(default_method=TwoFactorAuthType.EMAIL)

    @classmethod
    def store_backup_codes(cls, user: AbstractBaseUser, codes: list[str]) -> list[str]:
        with transaction.atomic():
            totp = cls._get_user_totp_model_obj(user)

            BackupCode.objects.filter(totp=totp).delete()

            backup_codes = [
                BackupCode(
                    totp=totp,
                    code=make_password(code),
                )
                for code in codes
            ]

            BackupCode.objects.bulk_create(backup_codes)

            return codes

    @classmethod
    def verify_backup_code(cls, user: AbstractBaseUser, input_code: str) -> bool:
        if not isinstance(input_code, str):
            return False

        with transaction.atomic():
            totp = cls.objects.filter(user=user).first()
            if not totp:
                return False

            backup_codes = BackupCode.objects.select_for_update().filter(
                totp=totp,
                is_used=False,
            )

            for code_obj in backup_codes:
                if check_password(input_code, code_obj.code):
                    code_obj.is_used = True
                    code_obj.save(update_fields=["is_used"])
                    return True

        return False

    @classmethod
    def rotate_backup_codes(cls, user: AbstractBaseUser) -> list[str]:
        with transaction.atomic():
            totp = cls.objects.select_for_update().filter(user=user).first()

            if not totp:
                raise ValidationError(
                    {
                        "detail": {
                            "user_message": "No authenticator app is set up, so new backup codes cannot be made.",
                            "developer_message": f"{TOTP_NOT_SET_UP}: Do not call rotate for this user.",
                        }
                    }
                )

            new_codes = BackupCode.generate_backup_codes()

            return cls.store_backup_codes(user, new_codes)

    def __str__(self) -> str:
        return f"TOTP for {self.user.get_username()}"


class BackupCode(models.Model):
    totp = models.ForeignKey(
        Totp, on_delete=models.CASCADE, related_name="backup_codes"
    )
    code = models.CharField(max_length=255)
    is_used = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        permissions: ClassVar = [
            (
                "admin_action_force_delete_backup_codes",
                "Can use admin action: force delete backup codes",
            ),
        ]

    def clean(self) -> None:
        max_codes = settings.MODEL.TOTP.MAX_BACKUP_CODES

        if self.totp_id is not None:
            other_codes = BackupCode.objects.filter(totp_id=self.totp_id).exclude(
                pk=self.pk
            )
            if other_codes.count() >= max_codes:
                raise ValidationError(
                    {
                        "detail": {
                            "user_message": f"You cannot have more than {max_codes} backup codes.",
                            "developer_message": f"{BACKUP_CODE_LIMIT_REACHED}: Do not create more backup codes.",
                        }
                    }
                )

        super().clean()

    def save(self, *args: Any, **kwargs: Any) -> None:
        self.full_clean()
        super().save(*args, **kwargs)

    @staticmethod
    def generate_backup_codes() -> list[str]:
        return [
            secrets.token_urlsafe(12)
            for _ in range(int(settings.MODEL.TOTP.MAX_BACKUP_CODES))
        ]

    def __str__(self) -> str:
        status = "used" if self.is_used else "unused"
        return f"Backup code for {self.totp.user.get_username()} ({status})"


class Purpose(models.TextChoices):
    EMAIL_VERIFICATION = "email_verification", "Email Verification"
    TWO_FACTOR_AUTH = "two_factor_auth", "Two-Factor Authentication"


class EmailOtp(models.Model):
    user = models.ForeignKey(
        django_settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="email_otps",
    )
    code = models.CharField(max_length=255)
    is_used = models.BooleanField(default=False)
    purpose = models.CharField(max_length=50, choices=Purpose.choices)
    created_at = models.DateTimeField(auto_now_add=True)
    attempts = models.PositiveIntegerField(default=0)

    class Meta:
        indexes: ClassVar = [
            models.Index(fields=["user", "purpose", "-created_at"]),
        ]
        permissions: ClassVar = [
            (
                "admin_action_mark_as_used",
                "Can use admin action: mark email OTPs as used",
            ),
            (
                "admin_action_force_delete_email_otps",
                "Can use admin action: force delete email OTPs",
            ),
        ]

    @property
    def expires_at(self) -> datetime:
        return self.created_at + timedelta(
            minutes=settings.MODEL.EMAIL_OTP.OTP_EXPIRATION_MINUTES
        )

    @property
    def is_expired(self) -> bool:
        return timezone.now() > self.expires_at

    @property
    def is_max_attempts_reached(self) -> bool:
        return self.attempts >= settings.MODEL.EMAIL_OTP.MAX_ATTEMPTS

    @property
    def is_expired_or_used(self) -> bool:
        return self.is_expired or self.is_used

    @classmethod
    def generate_otp(cls, user: AbstractBaseUser, purpose: str) -> str:
        with transaction.atomic():
            get_user_model().objects.select_for_update().get(pk=user.pk)

            latest_otp = (
                cls.objects.filter(user=user, purpose=purpose)
                .order_by("-created_at")
                .first()
            )

            if latest_otp:
                cooldown = settings.MODEL.EMAIL_OTP.RESEND_OTP_INTERVAL_SECONDS
                elapsed = (timezone.now() - latest_otp.created_at).total_seconds()

                if elapsed < cooldown:
                    wait_seconds = int(cooldown - elapsed)
                    raise ValidationError(
                        {
                            "detail": {
                                "user_message": f"A otp code was sent a short time ago. Please wait {wait_seconds} seconds and try again.",
                                "developer_message": f"{OTP_COOLDOWN_ACTIVE}: Wait {wait_seconds} seconds before asking for a new code.",
                            }
                        }
                    )

            length = settings.MODEL.EMAIL_OTP.LENGTH
            code = f"{secrets.randbelow(10**length):0{length}d}"

            cls.objects.create(
                user=user,
                purpose=purpose,
                code=make_password(code),
            )

        return code

    @classmethod
    def is_otp_valid(
        cls, code: str | int, user: AbstractBaseUser, purpose: str
    ) -> bool:
        with transaction.atomic():
            otp = (
                cls.objects.select_for_update()
                .filter(user=user, purpose=purpose)
                .order_by("-created_at")
                .first()
            )

            if not otp or otp.is_expired_or_used or otp.is_max_attempts_reached:
                return False

            if not check_password(str(code), otp.code):
                otp.attempts += 1
                otp.save(update_fields=["attempts"])
                return False

            otp.is_used = True
            otp.save(update_fields=["is_used"])

        return True

    def __str__(self) -> str:
        return f"OTP for {self.user.email} - Expires at {self.expires_at}"


class TwoFactorAuthType(models.TextChoices):
    EMAIL = "email", "Email-based One-Time Password"
    TOTP = "totp", "Time-based One-Time Password"


class TwoFactorAuth(models.Model):
    user = models.OneToOneField(
        django_settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="two_factor_auth",
    )
    is_enabled = models.BooleanField(default=False)
    default_method = models.CharField(
        max_length=20,
        choices=TwoFactorAuthType.choices,
        default=TwoFactorAuthType.EMAIL,
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        permissions: ClassVar = [
            (
                "admin_action_enable_two_factor",
                "Can use admin action: enable two-factor auth",
            ),
            (
                "admin_action_disable_two_factor",
                "Can use admin action: disable two-factor auth",
            ),
            (
                "admin_action_force_delete_two_factor",
                "Can use admin action: force delete two-factor settings",
            ),
        ]

    @property
    def is_totp_enabled(self) -> bool:
        return BackupCode.objects.filter(totp__user=self.user).exists()

    def __str__(self) -> str:
        status = "enabled" if self.is_enabled else "disabled"
        return f"Two-Factor Authentication for {self.user.email} ({status})"


class WebAuthnCredential(models.Model):
    user = models.ForeignKey(
        django_settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="webauthn_credentials",
    )
    name = models.CharField(max_length=255)
    credential_id = models.BinaryField(unique=True)
    public_key = models.BinaryField()
    sign_count = models.PositiveIntegerField(default=0)
    transports = models.JSONField(default=list, blank=True)
    discoverable = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        permissions: ClassVar = [
            (
                "admin_action_force_delete_webauthn_credentials",
                "Can use admin action: force delete passkeys",
            ),
        ]

    def __str__(self):
        return f"{self.name} ({self.user})"


class SocialAccountProvider(models.TextChoices):
    GOOGLE = SOCIAL_AUTH_GOOGLE, "Google"
    GITHUB = SOCIAL_AUTH_GITHUB, "GitHub"
    # FACEBOOK = "facebook", "Facebook"
    # APPLE = "apple", "Apple"
    # MICROSOFT = "microsoft", "Microsoft"
    # more providers can be added in future


class SocialAccountLinked(models.Model):
    user = models.ForeignKey(
        django_settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="social_accounts",
    )
    provider = models.CharField(max_length=50, choices=SocialAccountProvider.choices)
    provider_user_id = models.CharField(max_length=255)
    email_linked = models.EmailField(null=True, blank=True, db_index=True)
    is_email_verified_by_provider = models.BooleanField(default=False)
    extra_data = models.JSONField(default=dict, blank=True)
    linked_at = models.DateTimeField(auto_now_add=True)
    last_login_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints: ClassVar = [
            models.UniqueConstraint(
                fields=["provider", "provider_user_id"],
                name="unique_provider_account",
            ),
            models.UniqueConstraint(
                fields=["user", "provider"],
                name="unique_user_provider",
            ),
        ]
        permissions: ClassVar = [
            (
                "admin_action_force_delete_social_accounts",
                "Can use admin action: force delete social accounts",
            ),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.email_linked:
            self.email_linked = self.email_linked.lower().strip()
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.user.email} - {self.provider}"
