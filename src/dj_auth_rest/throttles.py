"""
dj_auth_rest.throttles
======================

This module contains the throttling classes for the dj-auth-rest package.
"""

import math

from rest_framework.exceptions import Throttled
from rest_framework.throttling import SimpleRateThrottle

from .configs import settings


class BaseAuthThrottle(SimpleRateThrottle):
    rate_limit = None

    def get_rate(self):
        return self.rate_limit

    def allow_request(self, request, view):
        if super().allow_request(request, view):
            return True

        seconds = math.ceil(self.wait() or 1)

        exc = Throttled(wait=seconds)
        exc.detail = {
            "detail": f"Too many attempts. Please try again in {seconds} seconds.",
            "wait_seconds": seconds,
        }
        raise exc

    def get_cache_key(self, request, view):
        user = request.user
        ident = user.pk if user and user.is_authenticated else self.get_ident(request)
        return f"throttle_{self.__class__.__name__}_{ident}"


class EmailSendingThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.EMAIL_SENDING


class RegistrationThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.REGISTRATION


class AuthenticationThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.AUTHENTICATION


class TwoFactorAuthManagementThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.TWO_FACTOR_AUTH_MANAGEMENT


class PasswordManagementThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.PASSWORD_MANAGEMENT


class EmailManagementThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.EMAIL_MANAGEMENT


class AccountDeletionAndRecoveryManagementThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.ACCOUNT_DELETION_AND_RECOVERY_MANAGEMENT


class UserProfileThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.USER_PROFILE


class SocialAuthThrottle(BaseAuthThrottle):
    rate_limit = settings.THROTTLE_RATES.SOCIAL_AUTH
