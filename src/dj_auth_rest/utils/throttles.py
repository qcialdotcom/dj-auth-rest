"""
dj_auth_rest.utils.throttles
============================

This module contains the throttling classes for the dj-auth-rest package.
"""

import math

from rest_framework.exceptions import Throttled
from rest_framework.throttling import SimpleRateThrottle

from ..configs import settings


def _period_name(seconds):
    """Turn a period in seconds into a simple word, such as 'hour' or 'day'."""
    names = {60: "minute", 3600: "hour", 86400: "day"}
    return names.get(seconds, f"{seconds} seconds")


class BaseAuthThrottle(SimpleRateThrottle):
    rate_limit = None

    def get_rate(self):
        return self.rate_limit

    def get_wait_reason(self, seconds):
        return f"Too many requests. Please wait {seconds} seconds and try again."

    def allow_request(self, request, view):
        if super().allow_request(request, view):
            return True

        seconds = math.ceil(self.wait() or 1)

        exc = Throttled(wait=seconds)
        exc.detail = {
            "detail": self.get_wait_reason(seconds),
            "wait_seconds": seconds,
        }
        raise exc

    def get_cache_key(self, request, view):
        user = request.user
        ident = user.pk if user and user.is_authenticated else self.get_ident(request)
        return f"throttle_{self.__class__.__name__}_{ident}"


class EmailSendingThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.EMAIL_SENDING

    def get_wait_reason(self, seconds):
        num_requests, period = self.parse_rate(self.rate)
        return (
            f"You can send only {num_requests} emails in each {_period_name(period)}. "
            f"Please wait {seconds} seconds and try again."
        )


class RegistrationThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.REGISTRATION

    def get_wait_reason(self, seconds):
        return (
            f"Too many sign-up requests. Please wait {seconds} seconds and try again."
        )


class AuthenticationThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.AUTHENTICATION

    def get_wait_reason(self, seconds):
        return f"Too many login attempts. Please wait {seconds} seconds and try again."


class TwoFactorAuthManagementThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.TWO_FACTOR_AUTH_MANAGEMENT

    def get_wait_reason(self, seconds):
        return (
            "Too many two-factor authentication requests. "
            f"Please wait {seconds} seconds and try again."
        )


class PasswordManagementThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.PASSWORD_MANAGEMENT

    def get_wait_reason(self, seconds):
        return (
            f"Too many password requests. Please wait {seconds} seconds and try again."
        )


class EmailManagementThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.EMAIL_MANAGEMENT

    def get_wait_reason(self, seconds):
        return (
            "Too many email change requests. "
            f"Please wait {seconds} seconds and try again."
        )


class AccountDeletionAndRecoveryManagementThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.ACCOUNT_DELETION_AND_RECOVERY_MANAGEMENT

    def get_wait_reason(self, seconds):
        return (
            "Too many account deletion or recovery requests. "
            f"Please wait {seconds} seconds and try again."
        )


class UserProfileThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.USER_PROFILE

    def get_wait_reason(self, seconds):
        return (
            f"Too many profile requests. Please wait {seconds} seconds and try again."
        )


class SocialAuthThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.SOCIAL_AUTH

    def get_wait_reason(self, seconds):
        return (
            "Too many social login requests. "
            f"Please wait {seconds} seconds and try again."
        )
