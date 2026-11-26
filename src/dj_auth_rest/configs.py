"""
dj_auth_rest.configs
====================

Configuration settings for the dj_auth_rest app.
"""

from django.conf import settings as django_settings
from django.test.signals import setting_changed
from django.utils.functional import LazyObject
from django.utils.module_loading import import_string

DJ_AUTH_REST_SETTINGS_NAMESPACE = "DJ_AUTH_REST"


class ObjDict(dict):
    def __getattribute__(self, item):
        try:
            val = self[item]

            if isinstance(val, str) and "." in val:
                val = import_string(val)
            elif isinstance(val, (list, tuple)):
                val = [import_string(v) if isinstance(v, str) else v for v in val]

            self[item] = val

        except KeyError:
            val = super().__getattribute__(item)

        return val


default_settings = {
    "MODEL": ObjDict(
        {
            "USER": ObjDict(
                {
                    "ABSTRACT": False,
                    "ACCOUNT_DELETION_RETENTION_DAYS": 60,
                    "IS_USERNAME_REQUIRED": True,
                    "USERNAME_FIELD": "email",
                    "USERNAME_VALIDATOR_REGEX": r"[a-z][a-z0-9_-]*",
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
    "SERIALIZERS": ObjDict(
        {
            "EMPTY": "dj_auth_rest.serializers.EmptySerializer",
            "REGISTER": "dj_auth_rest.serializers.RegisterSerializer",
            "ACTIVATE_ACCOUNT": "dj_auth_rest.serializers.ActivateAccountSerializer",
            "RESEND_ACTIVATION_OTP": "dj_auth_rest.serializers.ResendActivationOtpSerializer",
            "LOGIN": "dj_auth_rest.serializers.LoginSerializer",
            "CHOOSE_TWO_FACTOR_METHOD": "dj_auth_rest.serializers.ChooseTwoFactorMethodSerializer",
            "VERIFY_TWO_FACTOR": "dj_auth_rest.serializers.VerifyTwoFactorSerializer",
            "LOGOUT": "dj_auth_rest.serializers.LogoutSerializer",
            "TOTP_CREATE_RESPONSE": "dj_auth_rest.serializers.TotpCreateResponseSerializer",
            "BACKUP_CODE_LIST": "dj_auth_rest.serializers.BackupCodeListSerializer",
            "TOTP_CONFIRM_REQUEST": "dj_auth_rest.serializers.TotpConfirmRequestSerializer",
            "PASSWORD_RESET_REQUEST": "dj_auth_rest.serializers.PasswordResetRequestSerializer",
            "PASSWORD_RESET_CONFIRM": "dj_auth_rest.serializers.PasswordResetConfirmSerializer",
            "CHANGE_PASSWORD": "dj_auth_rest.serializers.ChangePasswordSerializer",
            "CHANGE_EMAIL_REQUEST": "dj_auth_rest.serializers.ChangeEmailRequestSerializer",
            "CHANGE_EMAIL_CONFIRM": "dj_auth_rest.serializers.ChangeEmailConfirmSerializer",
            "ACCOUNT_DELETION_REQUEST": "dj_auth_rest.serializers.AccountDeletionRequestSerializer",
            "USER_PROFILE": "dj_auth_rest.serializers.UserProfileSerializer",
        }
    ),
    "SETTINGS": ObjDict(
        {
            "ENCRYPTION_KEY": None,
            "TOKEN_MAX_AGE_MINUTES": 10,
            "TOKEN_SALT": "dj-auth-rest",
        }
    ),
}


class Settings:
    def __init__(self, default_settings, explicit_overriden_settings=None):
        if explicit_overriden_settings is None:
            explicit_overriden_settings = {}

        overriden_settings = (
            getattr(django_settings, DJ_AUTH_REST_SETTINGS_NAMESPACE, {})
            or explicit_overriden_settings
        )

        self._load_default_settings()
        self._override_settings(overriden_settings)

    def _load_default_settings(self):
        for setting_name, setting_value in default_settings.items():
            if setting_name.isupper():
                setattr(self, setting_name, setting_value)

    def _override_settings(self, overriden_settings: dict):
        for setting_name, setting_value in overriden_settings.items():
            value = setting_value

            if isinstance(setting_value, dict):
                value = ObjDict(getattr(self, setting_name, {}))
                value.update(ObjDict(setting_value))

            setattr(self, setting_name, value)


class LazySettings(LazyObject):
    def _setup(self, explicit_overriden_settings=None):
        self._wrapped = Settings(default_settings, explicit_overriden_settings)


settings = LazySettings()


def reload_dj_auth_rest_settings(*args, **kwargs):
    setting, value = kwargs["setting"], kwargs["value"]

    if setting == DJ_AUTH_REST_SETTINGS_NAMESPACE:
        settings._setup(explicit_overriden_settings=value)


setting_changed.connect(reload_dj_auth_rest_settings)
