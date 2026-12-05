"""
dj_auth_rest.utils.throttle
===========================

Throttle classes for dj_auth_rest
"""

import time

from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured, ValidationError
from rest_framework.throttling import (
    AnonRateThrottle,
    SimpleRateThrottle,
    UserRateThrottle,
)

from ..configs import settings
from ..models import TwoFactorAuthType
from .email import decode_uid
from .token import TokenPurpose, get_user_from_challenge_token


def _get_user(request):
    if request.user.is_authenticated:
        return request.user

    field = {
        "login": "email",
        "verify_email": "uid",
        "password_reset_confirm": "uid",
        "account_recover_confirm": "uid",
        "choose_2fa_method": "challenge_token",
        "verify_2fa": "challenge_token",
    }.get(request.parser_context["view"].action)

    user_model = get_user_model()

    try:
        value = request.data.get(field)
        if not value:
            return None

        if field == "email":
            email_field = user_model.get_email_field_name()
            return user_model._default_manager.filter(
                **{f"{email_field}__iexact": value.strip()}
            ).first()

        if field == "uid":
            return user_model._default_manager.filter(pk=decode_uid(value)).first()

        return get_user_from_challenge_token(value, TokenPurpose.TWO_FACTOR_AUTH)
    except (AttributeError, TypeError, ValueError, OverflowError, ValidationError):
        return None


class FailedAttemptThrottle(SimpleRateThrottle):
    max_attempts = None
    cooldown_seconds = None
    scope = "failed_attempts"

    def get_rate(self):
        return None

    def get_cache_key(self, request, view):
        action = request.parser_context["view"].action
        user = _get_user(request)
        ident = f"user_{user.pk}" if user else f"ip_{self.get_ident(request)}"
        return f"{self.scope}_{action}_{ident}"

    def allow_request(self, request, view):
        self.key = self.get_cache_key(request, view)
        self.lock_key = f"{self.key}_locked"

        # Check if the user is locked.
        # The cache gives the time when the lock ends (or None if no lock).
        # If the lock is not over, save the time left and return False (block).
        locked_until = self.cache.get(self.lock_key)
        if locked_until:
            self.wait_time = locked_until - time.time()
            if self.wait_time > 0:
                return False

        # keep the original function, we need it later
        finalize_response = view.finalize_response

        def count_attempt(request, response, *args, **kwargs):
            if 400 <= response.status_code < 500:
                self.record_failure(request)
            elif 200 <= response.status_code < 300:
                self.reset_attempts(request)
            return finalize_response(request, response, *args, **kwargs)

        # Use our function in place of the original one.
        # DRF runs it after the view, so we can check the status code:
        #   4xx (failed)  -> add 1 to wrong attempts
        #   2xx (success) -> remove wrong attempts
        # Then it runs the original function, so the response is sent as normal.
        # return True means: let this request continue.
        view.finalize_response = count_attempt
        return True

    def wait(self):
        return getattr(self, "wait_time", None)

    @classmethod
    def record_failure(cls, request):
        # make an object, because get_cache_key() and cache need it
        instance = cls()
        key = instance.get_cache_key(request, None)  # name to save the count
        lock_key = f"{key}_locked"

        attempts = instance.cache.get(key, 0) + 1
        # the count is deleted after some time; each new failure restarts this time
        instance.cache.set(key, attempts, timeout=cls.cooldown_seconds)

        if attempts >= cls.max_attempts:
            # save when the lock ends, so allow_request() can find the time left
            locked_until = time.time() + cls.cooldown_seconds
            instance.cache.set(lock_key, locked_until, timeout=cls.cooldown_seconds)
            # delete the count, so it starts from 0 again
            instance.cache.delete(key)

    @classmethod
    def reset_attempts(cls, request):
        # delete the count after success (the lock is not removed)
        instance = cls()
        key = instance.get_cache_key(request, None)
        instance.cache.delete(key)


class PasswordThrottle(FailedAttemptThrottle):
    scope = "password"
    max_attempts = settings.RATELIMITING.BRUTE_FORCE.PASSWORD.MAX_ATTEMPTS
    cooldown_seconds = settings.RATELIMITING.BRUTE_FORCE.PASSWORD.COOLDOWN_MINUTES * 60


class OtpThrottle(FailedAttemptThrottle):
    scope = "otp"
    max_attempts = settings.RATELIMITING.BRUTE_FORCE.OTP.MAX_ATTEMPTS
    cooldown_seconds = settings.RATELIMITING.BRUTE_FORCE.OTP.COOLDOWN_MINUTES * 60


class LinkTokenThrottle(FailedAttemptThrottle):
    scope = "link_token"
    max_attempts = settings.RATELIMITING.BRUTE_FORCE.LINK_TOKEN.MAX_ATTEMPTS
    cooldown_seconds = (
        settings.RATELIMITING.BRUTE_FORCE.LINK_TOKEN.COOLDOWN_MINUTES * 60
    )


class EmailThrottle(FailedAttemptThrottle):
    scope = "email"
    max_attempts = settings.RATELIMITING.EMAIL_SENDING.MAX_ATTEMPTS
    cooldown_seconds = settings.RATELIMITING.EMAIL_SENDING.COOLDOWN_MINUTES * 60


class Choose2FAMethodThrottle(EmailThrottle):
    scope = "choose_2fa_method"

    def get_rate(self):
        try:
            rate = SimpleRateThrottle.get_rate(self)
        except ImproperlyConfigured:
            rate = None
        return rate or settings.RATELIMITING.GENERAL.USER_RATE

    def _is_email(self, request):
        data = request.data if isinstance(request.data, dict) else {}
        return data.get("method") == TwoFactorAuthType.EMAIL

    def allow_request(self, request, view):
        # if method is not email, use the normal limit (self.rate)
        if not self._is_email(request):
            return SimpleRateThrottle.allow_request(self, request, view)

        self.key = self.get_cache_key(request, view)
        locked_until = self.cache.get(f"{self.key}_locked")
        if locked_until:
            self.wait_time = locked_until - time.time()
            if self.wait_time > 0:
                return False

        finalize_response = view.finalize_response

        def count_success(request, response, *args, **kwargs):
            # count only success (record_failure is used to count here)
            if 200 <= response.status_code < 300:
                self.record_failure(request)
            return finalize_response(request, response, *args, **kwargs)

        view.finalize_response = count_success
        return True

    def wait(self):
        if hasattr(self, "history"):
            return SimpleRateThrottle.wait(self)
        return super().wait()


class GeneralAnonThrottle(AnonRateThrottle):
    scope = "general_anon"
    rate = settings.RATELIMITING.GENERAL.ANON_RATE


class GeneralUserThrottle(UserRateThrottle):
    scope = "general_user"
    rate = settings.RATELIMITING.GENERAL.USER_RATE
