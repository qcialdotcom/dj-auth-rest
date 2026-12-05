"""
dj_auth_rest.utils.throttle
===========================

Throttle classes for dj_auth_rest
"""

from rest_framework.throttling import AnonRateThrottle, UserRateThrottle

from ..configs import settings


class GeneralAnonThrottle(AnonRateThrottle):
    scope = "general_anon"
    rate = settings.RATELIMITING.GENERAL.ANON_RATE


class GeneralUserThrottle(UserRateThrottle):
    scope = "general_user"
    rate = settings.RATELIMITING.GENERAL.USER_RATE
