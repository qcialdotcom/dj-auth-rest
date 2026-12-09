"""
dj_auth_rest.utils.ratelimiting
===============================

Rate limiting utility functions for dj_auth_rest
"""

from dataclasses import dataclass
from datetime import datetime
from functools import wraps

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils import timezone
from rest_framework.exceptions import APIException, ValidationError
from rest_framework.throttling import BaseThrottle

from ..configs import settings
from ..constants import RATE_LIMIT_EXCEEDED
from ..exceptions import RateLimitExceeded
from .email import decode_uid
from .token import TokenPurpose, get_user_from_challenge_token

REGISTER_PURPOSE = "REGISTER"
EMAIL_PURPOSE = "EMAIL"
CHOOSE_TWO_FACTOR_EMAIL_PURPOSE = "CHOOSE_TWO_FACTOR_EMAIL"
TOKEN_PURPOSE = "TOKEN"
OTP_PURPOSE = "OTP"
PASSWORD_PURPOSE = "PASSWORD"


@dataclass
class RateLimitRecord:
    ip: str
    user: str | None
    url_path: str
    last_request_time: datetime
    purpose: str
    request_count: int = 0


def _get_client_ip(request) -> str:
    return BaseThrottle().get_ident(request)


def _get_url_path(request) -> str:
    return request.path


def _get_user(request, field_name):
    if request.user.is_authenticated:
        return request.user

    if not isinstance(request.data, dict):
        return None

    value = request.data.get(field_name)

    if not value or not isinstance(value, str):
        return None

    user_model = get_user_model()

    try:
        if field_name == "email":
            email_field = user_model.get_email_field_name()
            return user_model.objects.filter(
                **{f"{email_field}__iexact": value}
            ).first()

        if field_name == "username":
            return user_model.objects.filter(username__iexact=value).first()

        if field_name == "uid":
            return user_model.objects.filter(pk=decode_uid(value)).first()

        if field_name == "challenge_token":
            return get_user_from_challenge_token(value, TokenPurpose.TWO_FACTOR_AUTH)

    except (
        ValidationError,
        ValueError,
        TypeError,
        OverflowError,
        DjangoValidationError,
    ):
        return None

    return None


def _is_block(
    max_requests_allowed: int,
    request_count: int,
    last_request_time: datetime,
    cooldown_seconds: int,
) -> bool:
    if request_count < max_requests_allowed:
        return False

    return (timezone.now() - last_request_time).total_seconds() < cooldown_seconds


def _is_limited(
    ip_key: str,
    user_key: str | None,
    max_ip_attempts: int,
    max_user_attempts: int,
    cooldown_seconds: int,
) -> bool:
    ip_record = cache.get(ip_key)
    user_record = cache.get(user_key) if user_key else None

    return (
        ip_record is not None
        and _is_block(
            max_ip_attempts,
            ip_record.request_count,
            ip_record.last_request_time,
            cooldown_seconds,
        )
    ) or (
        user_record is not None
        and _is_block(
            max_user_attempts,
            user_record.request_count,
            user_record.last_request_time,
            cooldown_seconds,
        )
    )


def _is_user_failure_response(status_code: int) -> bool:
    # 4xx is a user failure. 5xx is a server error, so it is not counted.
    return 400 <= status_code < 500


def ratelimiting(
    *,
    max_ip_attempts: int,
    max_user_attempts: int,
    cooldown_seconds: int,
    purpose: str,
    count_user_failure_request: bool = False,
    user_field: str | None = None,
):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(view, request, *args, **kwargs):
            ip = _get_client_ip(request)
            url_path = _get_url_path(request)
            user = _get_user(request, user_field)
            user_id = str(user.pk) if user is not None else None

            ip_cache_key = f"ratelimit:{purpose}:{ip}:{url_path}"
            user_cache_key = (
                f"ratelimit:{purpose}:{user_id}:{url_path}" if user_id else None
            )

            ip_record = cache.get(ip_cache_key)
            user_record = cache.get(user_cache_key) if user_cache_key else None

            if _is_limited(
                ip_cache_key,
                user_cache_key,
                max_ip_attempts,
                max_user_attempts,
                cooldown_seconds,
            ):
                raise RateLimitExceeded(
                    {
                        "detail": {
                            "user_message": "Too many attempts. Please try again later.",
                            "developer_message": f"{RATE_LIMIT_EXCEEDED}: Ask the user to wait before trying again.",
                        }
                    }
                )

            user_failed = False
            server_error = (
                True  # stays True on a 5xx or unexpected error, so do not count it
            )
            try:
                response = view_func(view, request, *args, **kwargs)
                if response.status_code < 500:
                    server_error = False
                    user_failed = _is_user_failure_response(response.status_code)
            except APIException as exc:
                if exc.status_code < 500:
                    server_error = False
                    user_failed = _is_user_failure_response(exc.status_code)
                raise
            finally:
                if not server_error and user_failed == count_user_failure_request:
                    ip_record = ip_record or RateLimitRecord(
                        ip=ip,
                        user=user_id,
                        url_path=url_path,
                        purpose=purpose,
                        last_request_time=timezone.now(),
                    )
                    ip_record.request_count += 1
                    ip_record.last_request_time = timezone.now()
                    cache.set(ip_cache_key, ip_record, timeout=cooldown_seconds)

                    if user_cache_key:
                        user_record = user_record or RateLimitRecord(
                            ip=ip,
                            user=user_id,
                            url_path=url_path,
                            purpose=purpose,
                            last_request_time=timezone.now(),
                        )
                        user_record.request_count += 1
                        user_record.last_request_time = timezone.now()
                        cache.set(user_cache_key, user_record, timeout=cooldown_seconds)

            return response

        return wrapper

    return decorator


def register_ratelimiting(user_field: str | None = None):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(view, request, *args, **kwargs):
            config = settings.RATELIMITING.REGISTER
            return ratelimiting(
                max_ip_attempts=config.MAX_ATTEMPTS_PER_IP,
                max_user_attempts=config.MAX_ATTEMPTS_PER_USER,
                cooldown_seconds=config.COOLDOWN_SECONDS,
                purpose=REGISTER_PURPOSE,
                count_user_failure_request=False,
                user_field=user_field,
            )(view_func)(view, request, *args, **kwargs)

        return wrapper

    return decorator


def email_ratelimiting(user_field: str | None = None):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(view, request, *args, **kwargs):
            config = settings.RATELIMITING.EMAIL
            return ratelimiting(
                max_ip_attempts=config.MAX_ATTEMPTS_PER_IP,
                max_user_attempts=config.MAX_ATTEMPTS_PER_USER,
                cooldown_seconds=config.COOLDOWN_SECONDS,
                purpose=EMAIL_PURPOSE,
                count_user_failure_request=False,
                user_field=user_field,
            )(view_func)(view, request, *args, **kwargs)

        return wrapper

    return decorator


def choose_two_factor_email_ratelimiting(user_field: str | None = None):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(view, request, *args, **kwargs):
            from ..models import TwoFactorAuthType

            # Only the email method sends an email
            if (
                not isinstance(request.data, dict)
                or request.data.get("method") != TwoFactorAuthType.EMAIL
            ):
                return view_func(view, request, *args, **kwargs)

            config = settings.RATELIMITING.CHOOSE_TWO_FACTOR_EMAIL
            return ratelimiting(
                max_ip_attempts=config.MAX_ATTEMPTS_PER_IP,
                max_user_attempts=config.MAX_ATTEMPTS_PER_USER,
                cooldown_seconds=config.COOLDOWN_SECONDS,
                purpose=CHOOSE_TWO_FACTOR_EMAIL_PURPOSE,
                count_user_failure_request=False,
                user_field=user_field,
            )(view_func)(view, request, *args, **kwargs)

        return wrapper

    return decorator


def token_ratelimiting(user_field: str | None = None):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(view, request, *args, **kwargs):
            config = settings.RATELIMITING.TOKEN
            return ratelimiting(
                max_ip_attempts=config.MAX_ATTEMPTS_PER_IP,
                max_user_attempts=config.MAX_ATTEMPTS_PER_USER,
                cooldown_seconds=config.COOLDOWN_SECONDS,
                purpose=TOKEN_PURPOSE,
                count_user_failure_request=True,
                user_field=user_field,
            )(view_func)(view, request, *args, **kwargs)

        return wrapper

    return decorator


def otp_ratelimiting(user_field: str | None = None):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(view, request, *args, **kwargs):
            config = settings.RATELIMITING.OTP
            return ratelimiting(
                max_ip_attempts=config.MAX_ATTEMPTS_PER_IP,
                max_user_attempts=config.MAX_ATTEMPTS_PER_USER,
                cooldown_seconds=config.COOLDOWN_SECONDS,
                purpose=OTP_PURPOSE,
                count_user_failure_request=True,
                user_field=user_field,
            )(view_func)(view, request, *args, **kwargs)

        return wrapper

    return decorator


def password_ratelimiting(user_field: str | None = None):
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(view, request, *args, **kwargs):
            config = settings.RATELIMITING.PASSWORD
            return ratelimiting(
                max_ip_attempts=config.MAX_ATTEMPTS_PER_IP,
                max_user_attempts=config.MAX_ATTEMPTS_PER_USER,
                cooldown_seconds=config.COOLDOWN_SECONDS,
                purpose=PASSWORD_PURPOSE,
                count_user_failure_request=True,
                user_field=user_field,
            )(view_func)(view, request, *args, **kwargs)

        return wrapper

    return decorator
