"""
dj_auth_rest.configs
====================

Configuration settings for the dj_auth_rest app.
"""

import copy
from typing import Any

from django.conf import settings as django_settings
from django.test.signals import setting_changed
from django.utils.functional import LazyObject
from django.utils.module_loading import import_string

DJ_AUTH_REST_SETTINGS_NAMESPACE = "DJ_AUTH_REST"

SOCIAL_AUTH_GOOGLE = "GOOGLE"
SOCIAL_AUTH_GITHUB = "GITHUB"


class ObjDict(dict):
    """Dict with attribute access. Nested dicts are converted on access."""

    def __getattr__(self, item: str) -> Any:
        try:
            val = self[item]
        except KeyError:
            raise AttributeError(item) from None

        if isinstance(val, dict) and not isinstance(val, ObjDict):
            val = self[item] = ObjDict(val)

        return val


class ImportDict(ObjDict):
    """ObjDict that imports dotted-path strings on access."""

    def __getattr__(self, item: str) -> Any:
        val = super().__getattr__(item)

        if isinstance(val, str):
            val = self[item] = import_string(val)

        return val


default_settings: dict[str, ObjDict] = {
    "SETTINGS": ObjDict(
        {
            "ENCRYPTION_KEY": None,
            "TOKEN_MAX_AGE_MINUTES": 10,
            "TOKEN_SALT": "dj-auth-rest",
            "SITE_NAME": "DJ Auth Rest",
            "SEND_CONFIRMATION_AND_NOTIFICATION_EMAILS": True,
            "NEED_PASSWORD_TO_PERFORM_SENSITIVE_ACTIONS": True,
            "FRONTEND_URL": ObjDict(
                {
                    "PROTOCOL": "http",
                    "DOMAIN": "localhost:3000",
                    "PATHS": ObjDict(
                        {
                            "SUPPORT": None,
                            "PRIVACY_POLICY": None,
                            "TERMS_OF_SERVICE": None,
                            "RECOVER_ACCOUNT": None,
                            "RESET_PASSWORD": None,
                            "LOGO_URL": None,
                            "EMAIL_VERIFICATION": "verify-email?{dummy_param}={dummy_token}&uid={uid}&token={token}",
                            "PASSWORD_RESET_CONFIRM_URL": "reset-password-confirm?{dummy_param}={dummy_token}&uid={uid}&token={token}",
                            "ACCOUNT_RECOVERY_CONFIRM_URL": "recover-account-confirm?{dummy_param}={dummy_token}&uid={uid}&token={token}",
                        }
                    ),
                }
            ),
        }
    ),
    "MODEL": ObjDict(
        {
            "USER": ObjDict(
                {
                    "ABSTRACT": False,
                    "ACCOUNT_DELETION_RETENTION_DAYS": 60,
                    "USERNAME_VALIDATOR_REGEX": r"[a-z][a-z0-9_-]*",
                    "IMAGE_UPLOAD_FOLDER": ObjDict(
                        {
                            "TEMPORARY": "temp_uploads/",
                            "PROFILE_PICTURE": "display_pictures/",
                        }
                    ),
                    "MAX_DP_SIZE_BYTES": 1 * 1024 * 1024,  # 1 MB
                    "USE_PRESIGNED_DP_UPLOAD": False,  # True means direct upload to S3, False means upload to Django server first then to S3
                    "DP_QUERYSTRING_EXPIRATION_SECONDS": 600,  # 10 minutes
                    "ALLOWED_DP_TYPES": ObjDict(
                        {
                            "image/jpeg": "jpg",
                            "image/png": "png",
                            "image/webp": "webp",
                        }
                    ),
                }
            ),
            "TOTP": ObjDict(
                {
                    "MAX_BACKUP_CODES": 10,
                    "TOTP_ISSUER": "dj-auth-rest",
                }
            ),
            "EMAIL_OTP": ObjDict(
                {
                    "OTP_EXPIRATION_MINUTES": 10,
                    "RESEND_OTP_INTERVAL_SECONDS": 60,
                    "LENGTH": 6,
                    "MAX_ATTEMPTS": 5,
                }
            ),
        }
    ),
    "EMAIL_TEMPLATES": ObjDict(
        {
            # Account registration
            "EMAIL_VERIFICATION": "dj_auth_rest/email/email_verification.html",
            "EMAIL_VERIFICATION_SUCCESS": "dj_auth_rest/email/email_verification_success.html",
            # Authentication
            "TWO_FACTOR_OTP": "dj_auth_rest/email/two_factor_otp.html",
            "LOGIN_NOTIFICATION": "dj_auth_rest/email/login_notification.html",
            # Two-factor authentication management
            "TWO_FACTOR_ENABLED": "dj_auth_rest/email/two_factor_enabled.html",
            "TWO_FACTOR_DISABLED": "dj_auth_rest/email/two_factor_disabled.html",
            "TOTP_ENABLED": "dj_auth_rest/email/totp_enabled.html",
            "TOTP_DISABLED": "dj_auth_rest/email/totp_disabled.html",
            # Passkey management
            "PASSKEY_REGISTERED": "dj_auth_rest/email/passkey_registered.html",
            "PASSKEY_DELETED": "dj_auth_rest/email/passkey_deleted.html",
            # Password management
            "PASSWORD_RESET": "dj_auth_rest/email/password_reset.html",
            "PASSWORD_RESET_SUCCESS": "dj_auth_rest/email/password_reset_success.html",
            "PASSWORD_CHANGED": "dj_auth_rest/email/password_changed.html",
            # Email management
            "EMAIL_CHANGE_OTP": "dj_auth_rest/email/email_change_otp.html",
            "EMAIL_CHANGE_SUCCESS": "dj_auth_rest/email/email_change_success.html",
            # Account deletion and recovery
            "ACCOUNT_RECOVERY": "dj_auth_rest/email/account_recovery.html",
            "ACCOUNT_RECOVERY_SUCCESS": "dj_auth_rest/email/account_recovery_success.html",
            "ACCOUNT_DELETION_SUCCESS": "dj_auth_rest/email/account_deletion_success.html",
            # Social account management
            "SOCIAL_ACCOUNT_LINKED": "dj_auth_rest/email/social_account_linked.html",
            "SOCIAL_ACCOUNT_UNLINKED": "dj_auth_rest/email/social_account_unlinked.html",
        }
    ),
    "SERIALIZERS": ImportDict(
        {
            # Common
            "EMPTY": "dj_auth_rest.serializers.common.EmptySerializer",
            # Account registration
            "REGISTER": "dj_auth_rest.serializers.registration.RegisterSerializer",
            "VERIFY_EMAIL": "dj_auth_rest.serializers.registration.VerifyEmailSerializer",
            "RESEND_VERIFICATION_EMAIL": "dj_auth_rest.serializers.registration.ResendVerificationEmailSerializer",
            # Authentication
            "LOGIN": "dj_auth_rest.serializers.authentication.LoginSerializer",
            "CHOOSE_TWO_FACTOR_METHOD": "dj_auth_rest.serializers.authentication.ChooseTwoFactorMethodSerializer",
            "VERIFY_TWO_FACTOR": "dj_auth_rest.serializers.authentication.VerifyTwoFactorSerializer",
            "LOGOUT": "dj_auth_rest.serializers.authentication.LogoutSerializer",
            "LOGOUT_FROM_ALL_DEVICES": "dj_auth_rest.serializers.authentication.LogoutFromAllDevicesSerializer",
            "LOGOUT_FROM_ALL_DEVICES_EXCEPT_CURRENT": "dj_auth_rest.serializers.authentication.LogoutFromAllDevicesExceptCurrentSerializer",
            # Two-factor authentication management
            "ENABLE_TWO_FACTOR": "dj_auth_rest.serializers.two_factor_auth_management.EnableTwoFactorSerializer",
            "DISABLE_TWO_FACTOR": "dj_auth_rest.serializers.two_factor_auth_management.DisableTwoFactorSerializer",
            "GET_TWO_FACTOR_AUTH_METHODS": "dj_auth_rest.serializers.two_factor_auth_management.GetTwoFactorAuthMethodsSerializer",
            "SET_DEFAULT_TWO_FACTOR_AUTH_METHOD": "dj_auth_rest.serializers.two_factor_auth_management.SetDefaultTwoFactorAuthMethodSerializer",
            "TOTP_CREATE_RESPONSE": "dj_auth_rest.serializers.two_factor_auth_management.TotpCreateResponseSerializer",
            "TOTP_CONFIRM_REQUEST": "dj_auth_rest.serializers.two_factor_auth_management.TotpConfirmRequestSerializer",
            "TOTP_REQUEST_BACKUP_CODES_AGAIN": "dj_auth_rest.serializers.two_factor_auth_management.TotpRequestBackupCodesAgainSerializer",
            "DISABLE_TOTP": "dj_auth_rest.serializers.two_factor_auth_management.DisableTotpSerializer",
            # Password management
            "PASSWORD_RESET_REQUEST": "dj_auth_rest.serializers.password_management.PasswordResetRequestSerializer",
            "PASSWORD_RESET_CONFIRM": "dj_auth_rest.serializers.password_management.PasswordResetConfirmSerializer",
            "CHANGE_PASSWORD": "dj_auth_rest.serializers.password_management.ChangePasswordSerializer",
            # Email management
            "REQUEST_NEW_EMAIL": "dj_auth_rest.serializers.email_management.RequestNewEmailSerializer",
            "CONFIRM_NEW_EMAIL": "dj_auth_rest.serializers.email_management.ConfirmNewEmailSerializer",
            # Account deletion and recovery
            "ACCOUNT_RECOVER_REQUEST": "dj_auth_rest.serializers.deletion_and_recovery.AccountRecoverRequestSerializer",
            "ACCOUNT_RECOVER_CONFIRM": "dj_auth_rest.serializers.deletion_and_recovery.AccountRecoverConfirmSerializer",
            "ACCOUNT_DELETION_REQUEST": "dj_auth_rest.serializers.deletion_and_recovery.AccountDeletionRequestSerializer",
            # User profile
            "USER_PROFILE": "dj_auth_rest.serializers.me.UserProfileSerializer",
            "DP_SERVER_UPLOAD": "dj_auth_rest.serializers.me.DpServerUploadSerializer",
            "DP_PRESIGNED_UPLOAD_URL": "dj_auth_rest.serializers.me.DpPresignedUploadUrlSerializer",
            "DP_PRESIGNED_UPLOAD_CONFIRM": "dj_auth_rest.serializers.me.DpPresignedUploadConfirmSerializer",
            # passkey management
            "PASSKEY": "dj_auth_rest.serializers.passkey.PasskeySerializer",
            "PASSKEY_REGISTER_BEGIN": "dj_auth_rest.serializers.passkey.PasskeyRegisterBeginSerializer",
            "PASSKEY_REGISTER_COMPLETE": "dj_auth_rest.serializers.passkey.PasskeyRegisterCompleteSerializer",
            "PASSKEY_LOGIN_BEGIN": "dj_auth_rest.serializers.passkey.PasskeyLoginBeginSerializer",
            "PASSKEY_LOGIN_COMPLETE": "dj_auth_rest.serializers.passkey.PasskeyLoginCompleteSerializer",
            "PASSKEY_DELETE": "dj_auth_rest.serializers.passkey.PasskeyDeleteSerializer",
            # Social authentication
            "SOCIAL_LINK_STATUS_LIST": "dj_auth_rest.serializers.social.SocialLinkStatusListSerializer",
            "GOOGLE_LOGIN_OR_REGISTER": "dj_auth_rest.serializers.social.google.LoginOrRegisterGoogleAuthSerializer",
            "GOOGLE_LINK": "dj_auth_rest.serializers.social.google.LinkGoogleAuthSerializer",
            "GOOGLE_UNLINK": "dj_auth_rest.serializers.social.google.UnlinkGoogleAuthSerializer",
            "GITHUB_STATE": "dj_auth_rest.serializers.social.github.StateGithubAuthSerializer",
            "GITHUB_LOGIN_OR_REGISTER": "dj_auth_rest.serializers.social.github.LoginOrRegisterGithubAuthSerializer",
            "GITHUB_LINK": "dj_auth_rest.serializers.social.github.LinkGithubAuthSerializer",
            "GITHUB_UNLINK": "dj_auth_rest.serializers.social.github.UnlinkGithubAuthSerializer",
        }
    ),
    "SOCIAL_AUTH": ObjDict(
        {
            "LINKED_ACCOUNT_EMAIL_UPDATE_POLICY": True,
            "PROVIDER_SETTINGS": ObjDict(
                {
                    SOCIAL_AUTH_GOOGLE: ObjDict(
                        {
                            "GOOGLE_CLIENT_ID": None,
                        }
                    ),
                    SOCIAL_AUTH_GITHUB: ObjDict(
                        {
                            "GITHUB_CLIENT_ID": None,
                            "GITHUB_CLIENT_SECRET": None,
                        }
                    ),
                }
            ),
        }
    ),
    "PASSKEY": ObjDict(
        {
            "PASSKEY_RP_ID": None,
            "PASSKEY_RP_NAME": None,
            "PASSKEY_RP_ORIGINS": None,
            "PASSKEY_CHALLENGE_TIMEOUT": 300,
        }
    ),
    "ADMIN": ObjDict(
        {
            "PENDING_USER_ID_SESSION_KEY": "dj_auth_rest_admin_pending_user",
            "REDIRECT_URL_SESSION_KEY": "dj_auth_rest_admin_pending_next",
            "ADMIN_OTP_FORM": "dj_auth_rest/admin/login_otp.html",
            "TOO_MANY_TEMPLATE": "dj_auth_rest/admin/too_many_requests.html",
            "SHOW": ObjDict(  # True = show the model in the admin panel, False = don't register it
                {
                    "USER": True,
                    "TOTP": True,
                    "BACKUP_CODE": True,
                    "PENDING_EMAIL_CHANGE": True,
                    "EMAIL_OTP": True,
                    "TWO_FACTOR_AUTH": True,
                    "SOCIAL_ACCOUNT_LINKED": True,
                    "WEBAUTHN_CREDENTIAL": True,
                }
            ),
        }
    ),
    "THROTTLING": ObjDict(
        {
            "GENERAL": ObjDict(
                {
                    "ANON_RATE": "40/min",
                    "USER_RATE": "40/min",
                }
            ),
        }
    ),
    "RATELIMITING": ObjDict(
        {
            "REGISTER": ObjDict(
                {
                    "MAX_ATTEMPTS_PER_IP": 10,
                    "MAX_ATTEMPTS_PER_USER": 3,  # not strictly needed since the user is not created yet, kept for consistency
                    "COOLDOWN_SECONDS": 3600,
                }
            ),
            "EMAIL": ObjDict(  # endpoints that send emails (resend verification, password reset, etc.)
                {
                    "MAX_ATTEMPTS_PER_IP": 2,
                    "MAX_ATTEMPTS_PER_USER": 1,
                    "COOLDOWN_SECONDS": 60,
                }
            ),
            "CHOOSE_TWO_FACTOR_EMAIL": ObjDict(  # sending the email OTP when choosing the two-factor method
                {
                    "MAX_ATTEMPTS_PER_IP": 2,
                    "MAX_ATTEMPTS_PER_USER": 1,
                    "COOLDOWN_SECONDS": 60,
                }
            ),
            "TOKEN": ObjDict(  # verifying uid + token
                {
                    "MAX_ATTEMPTS_PER_IP": 10,
                    "MAX_ATTEMPTS_PER_USER": 5,
                    "COOLDOWN_SECONDS": 300,
                }
            ),
            "OTP": ObjDict(  # verifying email OTP + TOTP codes
                {
                    "MAX_ATTEMPTS_PER_IP": 20,
                    "MAX_ATTEMPTS_PER_USER": 5,
                    "COOLDOWN_SECONDS": 900,
                }
            ),
            "PASSWORD": ObjDict(
                {
                    "MAX_ATTEMPTS_PER_IP": 10,
                    "MAX_ATTEMPTS_PER_USER": 5,
                    "COOLDOWN_SECONDS": 900,
                }
            ),
        }
    ),
}


def deep_merge(base: dict, override: dict) -> ObjDict:
    """Recursively merge override into a copy of base, keeping base's dict type."""
    merged = type(base)(base) if isinstance(base, ObjDict) else ObjDict(base)

    for key, value in override.items():
        current = merged.get(key)

        if isinstance(value, dict) and isinstance(current, dict):
            merged[key] = deep_merge(current, value)
        elif isinstance(value, dict):
            merged[key] = ObjDict(value)
        else:
            merged[key] = value

    return merged


class Settings:
    def __init__(
        self,
        default_settings: dict[str, ObjDict],
        explicit_overriden_settings: dict | None = None,
    ) -> None:
        overriden_settings = (
            getattr(django_settings, DJ_AUTH_REST_SETTINGS_NAMESPACE, {})
            or explicit_overriden_settings
            or {}
        )

        self._load_default_settings(default_settings)
        self._override_settings(overriden_settings)

    def _load_default_settings(self, default_settings: dict[str, ObjDict]) -> None:
        for setting_name, setting_value in copy.deepcopy(default_settings).items():
            if setting_name.isupper():
                setattr(self, setting_name, setting_value)

    def _override_settings(self, overriden_settings: dict) -> None:
        for setting_name, setting_value in overriden_settings.items():
            if isinstance(setting_value, dict):
                base = getattr(self, setting_name, None)
                setting_value = (
                    deep_merge(base, setting_value)
                    if isinstance(base, dict)
                    else ObjDict(setting_value)
                )

            setattr(self, setting_name, setting_value)


class LazySettings(LazyObject):
    def _setup(self, explicit_overriden_settings: dict | None = None) -> None:
        self._wrapped = Settings(default_settings, explicit_overriden_settings)


settings = LazySettings()


def reload_dj_auth_rest_settings(*args, **kwargs) -> None:
    setting, value = kwargs["setting"], kwargs["value"]

    if setting == DJ_AUTH_REST_SETTINGS_NAMESPACE:
        settings._setup(explicit_overriden_settings=value)


setting_changed.connect(reload_dj_auth_rest_settings)
