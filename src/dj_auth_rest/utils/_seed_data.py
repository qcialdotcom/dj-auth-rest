"""
dj_auth_rest.utils._seed_data
=============================

Private module for seeding dummy data for development and testing.
"""

import secrets
from datetime import timedelta

import pyotp
from django.contrib.auth.hashers import make_password
from django.utils import timezone

from ..models import (
    BackupCode,
    DjAuthRestUser,
    EmailOtp,
    PendingEmailChange,
    Purpose,
    SocialAccountLinked,
    SocialAccountProvider,
    Totp,
    TwoFactorAuth,
    TwoFactorAuthType,
    WebAuthnCredential,
)
from ..utils.encryption import encrypt

DUMMY_DOMAIN = "example.com"
ADMIN_EMAIL = f"exampleadmin@{DUMMY_DOMAIN}"
DEFAULT_PASSWORD = "example-password"
DUMMY_OTP_CODE = "123456"

FIRST_NAMES = ["Alice", "Bob", "Carol", "David", "Eva", "Frank", "Grace", "Hassan"]
LAST_NAMES = ["Smith", "Khan", "Patel", "Brown", "Lee", "Garcia", "Ali", "Kumar"]


def create_admin_user() -> DjAuthRestUser | None:
    if DjAuthRestUser.objects.filter(email=ADMIN_EMAIL).exists():
        return None

    admin_user = DjAuthRestUser(
        email=ADMIN_EMAIL,
        username="exampleadmin",
        first_name="Example",
        last_name="Admin",
        is_staff=True,
        is_superuser=True,
        is_email_verified=True,
    )
    admin_user.set_password(DEFAULT_PASSWORD)
    admin_user.save()
    return admin_user


def seed_dummy_data(count: int) -> int:
    created = 0

    for index in range(count):
        email = f"user{index}@{DUMMY_DOMAIN}"
        if DjAuthRestUser.objects.filter(email=email).exists():
            continue

        user = _create_user(index)
        _create_auth_data(user, index)
        created += 1

    return created


def flush_dummy_data() -> int:
    dummy_users = DjAuthRestUser.objects.filter(
        email__endswith=f"@{DUMMY_DOMAIN}",
        is_superuser=False,
    )
    count = dummy_users.count()
    dummy_users.delete()
    return count


def _create_user(index: int) -> DjAuthRestUser:
    is_email_verified = index % 4 != 1
    is_banned = index % 7 == 6
    is_deleted = index % 9 == 8

    user = DjAuthRestUser(
        email=f"user{index}@{DUMMY_DOMAIN}",
        username=f"user{index}",
        first_name=FIRST_NAMES[index % len(FIRST_NAMES)],
        last_name=LAST_NAMES[index % len(LAST_NAMES)],
        is_email_verified=is_email_verified,
        is_banned=is_banned,
        is_deleted=is_deleted,
        deleted_at=timezone.now() if is_deleted else None,
        is_active=is_email_verified and not is_banned and not is_deleted,
    )
    user.set_password(DEFAULT_PASSWORD)
    user.save()
    return user


def _create_auth_data(user: DjAuthRestUser, index: int) -> None:
    if index % 5 == 0:
        PendingEmailChange.objects.create(
            user=user,
            new_email=f"pending{index}@{DUMMY_DOMAIN}",
        )

    if index % 4 == 0:
        _create_social_account(user, index, SocialAccountProvider.GOOGLE)

    if index % 5 == 0:
        _create_social_account(user, index, SocialAccountProvider.GITHUB)

    if not user.is_email_verified:
        EmailOtp.objects.create(
            user=user,
            purpose=Purpose.EMAIL_VERIFICATION,
            code=make_password(DUMMY_OTP_CODE),
        )

    has_totp = user.is_email_verified and index % 3 == 0
    if has_totp:
        _create_totp(user)

    TwoFactorAuth.objects.create(
        user=user,
        is_enabled=has_totp,
        default_method=TwoFactorAuthType.TOTP if has_totp else TwoFactorAuthType.EMAIL,
    )

    if user.is_email_verified and index % 4 == 2:
        _create_webauthn_credential(user, index)


def _create_social_account(
    user: DjAuthRestUser, index: int, provider: SocialAccountProvider
) -> None:
    """
    Create one linked social account with realistic provider data.

    Google always returns a verified email. For GitHub, some accounts are
    seeded with a private, unverified email (no email_linked) so the admin
    and the auto-link logic can be tested against that case. Some accounts
    have never logged in since linking (last_login_at is None).
    """
    is_google = provider == SocialAccountProvider.GOOGLE
    has_private_email = not is_google and index % 10 == 5

    if is_google:
        extra_data = {
            "name": f"{user.first_name} {user.last_name}",
            "given_name": user.first_name,
            "family_name": user.last_name,
            "picture": f"https://{DUMMY_DOMAIN}/avatars/google-{index}.png",
            "locale": "en",
        }
    else:
        extra_data = {
            "login": f"user{index}-gh",
            "name": f"{user.first_name} {user.last_name}",
            "avatar_url": f"https://{DUMMY_DOMAIN}/avatars/github-{index}.png",
            "html_url": f"https://github.com/user{index}-gh",
        }

    has_logged_in = index % 3 != 2

    SocialAccountLinked.objects.create(
        user=user,
        provider=provider,
        provider_user_id=f"{provider.value}-{index}",
        email_linked=None if has_private_email else user.email,
        is_email_verified_by_provider=not has_private_email,
        extra_data=extra_data,
        last_login_at=(
            timezone.now() - timedelta(days=index % 30, hours=index % 24)
            if has_logged_in
            else None
        ),
    )


def _create_totp(user: DjAuthRestUser) -> None:
    secret = pyotp.random_base32()
    Totp.objects.create(user=user, secret_key=encrypt(secret))
    Totp.store_backup_codes(user, BackupCode.generate_backup_codes())


def _create_webauthn_credential(user: DjAuthRestUser, index: int) -> None:
    """
    Create one dummy passkey.

    The credential id and public key are random bytes, so this passkey is
    only for showing in the admin. It cannot be used to log in. Some passkeys
    have never been used (last_used_at is None).
    """
    has_been_used = index % 3 != 2
    is_platform_key = index % 8 == 2

    WebAuthnCredential.objects.create(
        user=user,
        name=f"{user.first_name}'s {'phone' if is_platform_key else 'security key'}",
        credential_id=secrets.token_bytes(32),
        public_key=secrets.token_bytes(77),
        sign_count=index % 20 if has_been_used else 0,
        transports=["internal"] if is_platform_key else ["usb", "nfc"],
        discoverable=is_platform_key,
        last_used_at=(
            timezone.now() - timedelta(days=index % 30, hours=index % 24)
            if has_been_used
            else None
        ),
    )
