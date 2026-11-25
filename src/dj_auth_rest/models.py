"""
dj_auth_rest.models
===================

Models for the dj_auth_rest app.
"""

import secrets
from datetime import timedelta
from typing import ClassVar

import pyotp
from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ValidationError
from django.db import IntegrityError, models, transaction
from django.utils import timezone

from .configs import settings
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

    is_active = models.BooleanField(default=False, db_index=True)
    is_email_verified = models.BooleanField(default=False, db_index=True)
    is_deleted = models.BooleanField(default=False, db_index=True)
    deleted_at = models.DateTimeField(null=True, blank=True, db_index=True)

    is_banned = models.BooleanField(default=False, db_index=True)

    USERNAME_FIELD = settings.MODEL.USER.USERNAME_FIELD

    REQUIRED_FIELDS: ClassVar[list[str]] = [
        field
        for field in (
            ["username", "email"]
            if settings.MODEL.USER.IS_USERNAME_REQUIRED
            else ["email"]
        )
        if field != settings.MODEL.USER.USERNAME_FIELD
    ]

    class Meta(AbstractUser.Meta):
        abstract = settings.MODEL.USER.ABSTRACT

    def clean(self):
        super().clean()

        if self.email:
            self.email = self.email.lower().strip()

        if not self.username:
            self.username = None

    def save(self, *args, **kwargs):
        if self.is_superuser and not (self.is_banned or self.is_deleted):
            self.is_active = True

        self.full_clean()
        super().save(*args, **kwargs)

    def ban(self):
        self.is_banned = True
        self.is_active = False
        self.save()

    def is_eligible_for_recovery(self):
        if not self.is_deleted or not self.deleted_at:
            return False

        time_since_deletion = timezone.now() - self.deleted_at

        return time_since_deletion <= timedelta(
            days=settings.MODEL.USER.ACCOUNT_DELETION_RETENTION_DAYS
        )

    def restore(self):
        if not self.is_deleted or not self.deleted_at:
            raise ValueError(
                "Account is not marked as deleted or missing deletion timestamp."
            )

        if not self.is_eligible_for_recovery():
            raise ValueError(
                "Account cannot be recovered as the retention period has expired."
            )

        self.is_deleted = False
        self.deleted_at = None
        if not self.is_banned or self.is_account_verified:
            self.is_active = True
        self.save()

    def mark_as_deleted(self):
        self.is_deleted = True
        self.deleted_at = timezone.now()
        self.is_active = False
        self.save()

    def hard_delete(self):
        if not self.is_deleted or not self.deleted_at:
            raise ValueError(
                "Account is not marked as deleted or missing deletion timestamp."
            )

        if self.is_eligible_for_recovery():
            raise ValueError(
                "Account cannot be permanently deleted until the retention period has expired."
            )

        super().delete()

    def __str__(self):
        return self.email


class Totp(models.Model):
    user = models.OneToOneField(
        django_settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="totp"
    )
    secret_key = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    @staticmethod
    def generate_totp_secret():
        return pyotp.random_base32()

    @classmethod
    def create_totp_setup(cls, user):
        with transaction.atomic():
            existing = cls.objects.select_for_update().filter(user=user).first()

            if existing:
                if existing.backup_codes.exists():
                    raise ValueError(
                        "TOTP is already enabled. Disable the old one before creating a new one."
                    )

                existing.delete()

            secret = cls.generate_totp_secret()

            try:
                cls.objects.create(user=user, secret_key=encrypt(secret))
            except IntegrityError:
                raise ValueError("TOTP already exists for this user.")

            return pyotp.TOTP(secret).provisioning_uri(
                name=user.get_username(),
                issuer_name=settings.MODEL.TOTP.TOTP_ISSUER,
            )

    @classmethod
    def _get_user_totp_model_obj(cls, user):
        totp = cls.objects.filter(user=user).first()
        if not totp:
            raise ValueError("User does not have an associated with TOTP")

        return totp

    @classmethod
    def verify_totp_code(cls, user, input_code):
        totp = cls._get_user_totp_model_obj(user)

        try:
            secret = decrypt(totp.secret_key)
        except ValueError:
            return False

        return pyotp.TOTP(secret).verify(input_code, valid_window=1)

    @classmethod
    def confirm_totp_setup(cls, user, input_code):
        with transaction.atomic():
            totp = cls.objects.select_for_update().filter(user=user).first()

            if not totp:
                raise ValueError("User does not have an associated TOTP secret.")

            if BackupCode.objects.filter(totp=totp).exists():
                raise ValueError("Backup codes already exist for this user.")

            if not cls.verify_totp_code(user, input_code):
                raise ValueError("Invalid TOTP code.")

            return cls.store_backup_codes(user, BackupCode.generate_backup_codes())

    @classmethod
    def disable_totp(cls, user):
        with transaction.atomic():
            totp = cls.objects.filter(user=user).first()
            if not totp:
                raise ValueError("User does not have an associated TOTP secret.")

            BackupCode.objects.filter(totp=totp).delete()
            totp.delete()

    @classmethod
    def store_backup_codes(cls, user, codes):
        with transaction.atomic():
            totp = cls._get_user_totp_model_obj(user)

            BackupCode.objects.filter(totp=totp).delete()

            backup_codes = [
                BackupCode(
                    totp=totp,
                    code=encrypt(code),
                )
                for code in codes
            ]

            BackupCode.objects.bulk_create(backup_codes)

            return codes

    @classmethod
    def verify_backup_code(cls, user, input_code):
        with transaction.atomic():
            totp = cls._get_user_totp_model_obj(user)

            backup_codes = BackupCode.objects.select_for_update().filter(
                totp=totp,
                is_used=False,
            )

            for code_obj in backup_codes:
                try:
                    decrypted_code = decrypt(code_obj.code)
                except ValueError:
                    continue

                if secrets.compare_digest(decrypted_code, input_code):
                    code_obj.is_used = True
                    code_obj.save(update_fields=["is_used"])
                    return True

        return False

    @classmethod
    def rotate_backup_codes(cls, user):
        with transaction.atomic():
            totp = cls.objects.select_for_update().filter(user=user).first()

            if not totp:
                raise ValueError("User does not have an associated TOTP secret.")

            new_codes = BackupCode.generate_backup_codes()

            return cls.store_backup_codes(user, new_codes)

    def __str__(self):
        return f"TOTP for {self.user.get_username()}"


class BackupCode(models.Model):
    totp = models.ForeignKey(
        Totp, on_delete=models.CASCADE, related_name="backup_codes"
    )
    code = models.CharField(max_length=255)
    is_used = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def clean(self):
        max_codes = settings.MODEL.TOTP.MAX_BACKUP_CODES

        if self.totp_id is not None:
            other_codes = BackupCode.objects.filter(totp_id=self.totp_id).exclude(
                pk=self.pk
            )
            if other_codes.count() >= max_codes:
                raise ValidationError(
                    f"A user cannot have more than {max_codes} backup codes."
                )

        super().clean()

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)

    @staticmethod
    def generate_backup_codes():
        return [
            secrets.token_urlsafe(12)
            for _ in range(int(settings.MODEL.TOTP.MAX_BACKUP_CODES))
        ]

    def __str__(self):
        status = "used" if self.is_used else "unused"
        return f"Backup code for {self.totp.user.get_username()} ({status})"


class SocialAccountProvider(models.TextChoices):
    GOOGLE = "google", "Google"
    GITHUB = "github", "GitHub"
    # more providers can be added in future


class SocialAccountLinked(models.Model):
    user = models.ForeignKey(
        django_settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="social_accounts",
    )
    provider = models.CharField(max_length=20, choices=SocialAccountProvider.choices)
    provider_user_id = models.CharField(max_length=255, db_index=True)
    email_linked = models.EmailField(db_index=True)
    linked_at = models.DateTimeField(auto_now_add=True)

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
            models.UniqueConstraint(
                fields=["provider", "email_linked"],
                name="unique_provider_email",
            ),
        ]

    def clean(self):
        self.email_linked = self.email_linked.lower().strip()
        super().clean()

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.user.email} - {self.provider}"


class Purpose(models.TextChoices):
    ACCOUNT_VERIFICATION = "account_verification", "Account Verification"
    PASSWORD_RESET = "password_reset", "Password Reset"
    DELETE_ACCOUNT = "delete_account", "Delete Account"
    RECOVER_ACCOUNT = "recover_account", "Recover Account"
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

    @property
    def expires_at(self):
        return self.created_at + timedelta(
            minutes=settings.MODEL.EMAIL_OTP.OTP_EXPIRATION_MINUTES
        )

    @property
    def is_expired(self):
        return timezone.now() > self.expires_at

    @property
    def is_max_attempts_reached(self):
        return self.attempts >= settings.MODEL.EMAIL_OTP.MAX_ATTEMPTS

    @property
    def is_expired_or_used(self):
        return self.is_expired or self.is_used

    @classmethod
    def generate_otp(cls, user, purpose):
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
                    raise ValueError(
                        f"Cannot generate a new OTP yet. "
                        f"Please wait {int(cooldown - elapsed)} seconds."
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
    def is_otp_valid(cls, code, user, purpose):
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

    def __str__(self):
        return f"OTP for {self.user.email} - Expires at {self.expires_at}"


class TwoFactorAuthType(models.TextChoices):
    TOTP = "totp", "Time-based One-Time Password"
    EMAIL = "email", "Email-based One-Time Password"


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

    @property
    def is_totp_enabled(self):
        return bool(hasattr(self.user, "totp"))

    def __str__(self):
        status = "enabled" if self.is_enabled else "disabled"
        return f"Two-Factor Authentication for {self.user.email} ({status})"
