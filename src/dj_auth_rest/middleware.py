"""
dj_auth_rest.middleware
=======================

Email OTP login for the Django admin and Rate limiting for login and OTP verification.
"""

from django.contrib import admin
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth import REDIRECT_FIELD_NAME, get_user_model, login
from django.core.cache import cache
from django.http import HttpResponseRedirect
from django.template.response import TemplateResponse
from django.urls import NoReverseMatch, reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from rest_framework.exceptions import ValidationError

from .configs import settings
from .models import EmailOtp, Purpose
from .utils.email import TwoFactorOtpEmail
from .utils.ratelimiting import RateLimitRecord, _get_client_ip, _is_limited

ADMIN_LOGIN_PURPOSE = "ADMIN_LOGIN"
ADMIN_OTP_PURPOSE = "ADMIN_OTP"

MODEL_BACKEND = "django.contrib.auth.backends.ModelBackend"


def _too_many_requests(request) -> TemplateResponse:
    context = {
        **admin.site.each_context(request),
        "title": "Too many requests",
        "subtitle": None,
    }
    return TemplateResponse(
        request, settings.ADMIN.TOO_MANY_TEMPLATE, context, status=429
    )


def _get_user_by_email(email):
    """The admin login form sends the email in the "username" field."""
    if not email or not isinstance(email, str):
        return None

    user_model = get_user_model()
    email_field = user_model.get_email_field_name()

    return user_model.objects.filter(**{f"{email_field}__iexact": email}).first()


def _count_failure(
    keys: list[str],
    *,
    ip: str,
    user_id: str | None,
    url_path: str,
    purpose: str,
    cooldown_seconds: int,
) -> None:
    for key in keys:
        record = cache.get(key) or RateLimitRecord(
            ip=ip,
            user=user_id,
            url_path=url_path,
            purpose=purpose,
            last_request_time=timezone.now(),
        )
        record.request_count += 1
        record.last_request_time = timezone.now()
        cache.set(key, record, timeout=cooldown_seconds)


def _render_login(request, form) -> TemplateResponse:
    context = {
        **admin.site.each_context(request),
        "title": "Log in",
        "subtitle": None,
        "app_path": request.get_full_path(),
        "username": request.user.get_username(),
        "form": form,
        REDIRECT_FIELD_NAME: request.POST.get(
            REDIRECT_FIELD_NAME, reverse("admin:index")
        ),
    }
    return TemplateResponse(
        request, admin.site.login_template or "admin/login.html", context
    )


def _render_otp(request, login_path: str, error: str | None = None) -> TemplateResponse:
    context = {
        **admin.site.each_context(request),
        "title": "Verify your login",
        "subtitle": None,
        "login_path": login_path,
        "error": error,
    }
    return TemplateResponse(request, settings.ADMIN.ADMIN_OTP_FORM, context)


class AdminLoginRateLimitAndEmailTwoFactorAuthMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        # Runs after CsrfViewMiddleware.process_view, so CSRF is already checked.
        if request.method != "POST":
            return None

        try:
            login_path = reverse("admin:login")
        except NoReverseMatch:
            return None

        if request.path != login_path:
            return None

        pending_user = self._get_pending_user(request)

        if pending_user is not None and "otp" in request.POST:
            return self._verify_otp(request, login_path, pending_user)

        return self._start_login(request, login_path)

    @staticmethod
    def _get_pending_user(request):
        user_id = request.session.get(settings.ADMIN.PENDING_USER_ID_SESSION_KEY)

        if not user_id:
            return None

        user = get_user_model().objects.filter(pk=user_id).first()

        if user is None or not user.is_active or not user.is_staff:
            request.session.pop(settings.ADMIN.PENDING_USER_ID_SESSION_KEY, None)
            request.session.pop(settings.ADMIN.REDIRECT_URL_SESSION_KEY, None)
            return None

        return user

    def _start_login(self, request, login_path: str):
        ip = _get_client_ip(request)
        config = settings.RATELIMITING.PASSWORD

        candidate = _get_user_by_email(request.POST.get("username"))
        candidate_id = str(candidate.pk) if candidate is not None else None

        ip_key = f"ratelimit:{ADMIN_LOGIN_PURPOSE}:{ip}:{login_path}"
        user_key = (
            f"ratelimit:{ADMIN_LOGIN_PURPOSE}:{candidate_id}:{login_path}"
            if candidate_id
            else None
        )

        if _is_limited(
            ip_key,
            user_key,
            config.MAX_ATTEMPTS_PER_IP,
            config.MAX_ATTEMPTS_PER_USER,
            config.COOLDOWN_SECONDS,
        ):
            return _too_many_requests(request)

        form = AdminAuthenticationForm(request, data=request.POST)

        if not form.is_valid():
            _count_failure(
                [key for key in (ip_key, user_key) if key],
                ip=ip,
                user_id=candidate_id,
                url_path=login_path,
                purpose=ADMIN_LOGIN_PURPOSE,
                cooldown_seconds=config.COOLDOWN_SECONDS,
            )
            return _render_login(request, form)

        user = form.get_user()

        try:
            code = EmailOtp.generate_otp(user, Purpose.TWO_FACTOR_AUTH)
        except ValidationError as exc:
            form.add_error(None, exc.detail["detail"]["user_message"])
            return _render_login(request, form)

        TwoFactorOtpEmail(user, code).send()

        request.session[settings.ADMIN.PENDING_USER_ID_SESSION_KEY] = user.pk
        request.session[settings.ADMIN.REDIRECT_URL_SESSION_KEY] = request.POST.get(
            REDIRECT_FIELD_NAME, ""
        )

        return _render_otp(request, login_path)

    def _verify_otp(self, request, login_path: str, user):
        ip = _get_client_ip(request)
        config = settings.RATELIMITING.OTP

        ip_key = f"ratelimit:{ADMIN_OTP_PURPOSE}:{ip}:{login_path}"
        user_key = f"ratelimit:{ADMIN_OTP_PURPOSE}:{user.pk}:{login_path}"

        if _is_limited(
            ip_key,
            user_key,
            config.MAX_ATTEMPTS_PER_IP,
            config.MAX_ATTEMPTS_PER_USER,
            config.COOLDOWN_SECONDS,
        ):
            return _too_many_requests(request)

        otp = request.POST.get("otp", "").strip()

        if (
            not otp
            or len(otp) > settings.MODEL.EMAIL_OTP.LENGTH
            or not EmailOtp.is_otp_valid(otp, user, Purpose.TWO_FACTOR_AUTH)
        ):
            _count_failure(
                [ip_key, user_key],
                ip=ip,
                user_id=str(user.pk),
                url_path=login_path,
                purpose=ADMIN_OTP_PURPOSE,
                cooldown_seconds=config.COOLDOWN_SECONDS,
            )
            return _render_otp(request, login_path, "Invalid or expired code.")

        next_url = request.session.pop(settings.ADMIN.REDIRECT_URL_SESSION_KEY, "")
        request.session.pop(settings.ADMIN.PENDING_USER_ID_SESSION_KEY, None)

        login(request, user, backend=MODEL_BACKEND)

        if not next_url or not url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            next_url = reverse("admin:index")

        return HttpResponseRedirect(next_url)
