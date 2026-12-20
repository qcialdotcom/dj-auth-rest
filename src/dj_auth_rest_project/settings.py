"""
dj_auth_rest_project.settings
=============================

Settings for dj_auth_rest_project project.
"""

import os
import sys
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlparse

import dj_database_url
from django.core.exceptions import ImproperlyConfigured

# ====================================
# Core setup
# ====================================

BASE_DIR = Path(__file__).resolve().parent.parent.parent

IGNORE_DIR = BASE_DIR / ".ignore"

DEBUG = os.getenv("DEBUG", "False").lower() == "true"

TESTING = "--test" in sys.argv


# ====================================
# Secret Key
# ====================================

if DEBUG or TESTING:
    _secret_key = "django-insecure-*m!0vpo9ljaxwj_w&heqh!lu0$0v2cj9inqyg95afryh_!7=ph"
else:
    _secret_key = os.getenv("DJANGO_SECRET_KEY")

if not _secret_key:
    raise ImproperlyConfigured("DJANGO_SECRET_KEY environment variable is required.")

SECRET_KEY = _secret_key


# ====================================
# Allowed Hosts
# ====================================

if DEBUG or TESTING:
    _allowed_hosts = ["localhost", "127.0.0.1"]
else:
    _allowed_hosts_value = os.getenv("DJANGO_ALLOWED_HOSTS")

    if not _allowed_hosts_value:
        raise ImproperlyConfigured(
            "DJANGO_ALLOWED_HOSTS environment variable is required."
        )

    _allowed_hosts = [
        host.strip() for host in _allowed_hosts_value.split(",") if host.strip()
    ]

ALLOWED_HOSTS = _allowed_hosts


# ====================================
# CORS configuration
# ====================================

if DEBUG or TESTING:
    _cors_allowed_origin_regexes = [
        r"^http://localhost:\d+$",
        r"^http://127\.0\.0\.1:\d+$",
    ]
else:
    _allowed_origins_value = os.getenv("DJANGO_CORS_ALLOWED_ORIGIN_REGEXES")

    if not _allowed_origins_value:
        raise ImproperlyConfigured(
            "DJANGO_CORS_ALLOWED_ORIGIN_REGEXES environment variable is required."
        )

    _cors_allowed_origin_regexes = [
        origin.strip() for origin in _allowed_origins_value.split(",") if origin.strip()
    ]

CORS_ALLOWED_ORIGIN_REGEXES = _cors_allowed_origin_regexes


# ====================================
# Production security settings
# ====================================

_https_only = os.getenv("DJANGO_HTTPS_ONLY", "True").lower() == "true"

if not DEBUG and not TESTING:
    CSRF_TRUSTED_ORIGINS = [
        ORIGIN.strip()
        for ORIGIN in os.getenv("DJANGO_CSRF_TRUSTED_ORIGINS", "").split(",")
        if ORIGIN
    ]
    if not CSRF_TRUSTED_ORIGINS:
        raise ImproperlyConfigured(
            "DJANGO_CSRF_TRUSTED_ORIGINS environment variable is not set."
        )
    CSRF_COOKIE_SECURE = _https_only
    SECURE_BROWSER_XSS_FILTER = True
    SECURE_CONTENT_TYPE_NOSNIFF = True
    SECURE_HSTS_SECONDS = 31536000 if _https_only else 0  # HTTPS for 1 year
    SECURE_HSTS_INCLUDE_SUBDOMAINS = _https_only
    SECURE_HSTS_PRELOAD = _https_only
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_SSL_REDIRECT = _https_only
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = _https_only
    SESSION_EXPIRE_AT_BROWSER_CLOSE = True
    SESSION_SAVE_EVERY_REQUEST = True
    X_FRAME_OPTIONS = "DENY"


# ====================================
# Installed Apps
# ====================================

_installed_apps = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # third-party apps
    "rest_framework",
    "corsheaders",
    "drf_spectacular",
    "rest_framework_simplejwt.token_blacklist",
    # project apps
    "dj_auth_rest.apps.DjAuthRestConfig",
]

if DEBUG or TESTING:
    _installed_apps += []

INSTALLED_APPS = _installed_apps


# ====================================
# Middleware
# ====================================

_middleware = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "dj_auth_rest.middleware.AdminLoginRateLimitAndEmailTwoFactorAuthMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

if DEBUG or TESTING:
    _middleware += []

MIDDLEWARE = _middleware


# ====================================
# Root url config
# ====================================

ROOT_URLCONF = "dj_auth_rest_project.urls"


# ====================================
# Template config
# ====================================

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]


# ====================================
# Application server type
# ====================================

WSGI_APPLICATION = "dj_auth_rest_project.wsgi.application"


# ====================================
# Database config
# ====================================

if DEBUG or TESTING:
    os.makedirs(IGNORE_DIR / ".db", exist_ok=True)

    _database = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": IGNORE_DIR / ".db" / "db.sqlite3",
        }
    }
else:
    _database = {
        "default": dj_database_url.config(
            env="DATABASE_URL",
            conn_max_age=600,
            ssl_require=True,
        )
    }


DATABASES = _database


# ====================================
# Auth User model
# ====================================

AUTH_USER_MODEL = "dj_auth_rest.DjAuthRestUser"


# ==============================
# REST Framework settings
# ==============================

REST_FRAMEWORK = {
    "COERCE_DECIMAL_TO_STRING": False,
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_AUTHENTICATION_CLASSES": (
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ),
    # How many proxies sit between the internet and Django (nginx, Cloudflare, ...).
    # 0 = none, so DRF uses the real connection IP and ignores X-Forwarded-For.
    "NUM_PROXIES": int(os.getenv("DJANGO_NUM_PROXIES", "0")),
    "EXCEPTION_HANDLER": "dj_auth_rest.exceptions.user_not_found_exception_handler",
}


# ==============================
# Simple JWT settings
# ==============================

SIMPLE_JWT = {
    "AUTH_HEADER_TYPES": ("Bearer",),
    "ACCESS_TOKEN_LIFETIME": timedelta(minutes=20),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=30),
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
}


# ====================================
# Password validation
# ====================================

AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]


# ====================================
# Internationalization
# ====================================

LANGUAGE_CODE = "en-us"

TIME_ZONE = "UTC"

USE_I18N = True

USE_TZ = True


# ====================================
# Static files
# ====================================

STATIC_ROOT = BASE_DIR / "staticfiles"

os.makedirs(BASE_DIR / "static", exist_ok=True)

STATICFILES_DIRS = [BASE_DIR / "static"]

if DEBUG or TESTING:
    _static_url = "/static/"
else:
    _static_url = os.getenv("DJANGO_STATIC_URL")

    if not _static_url:
        raise ImproperlyConfigured(
            "DJANGO_STATIC_URL environment variable is required."
        )

    _static_url = _static_url if _static_url.endswith("/") else _static_url + "/"

STATIC_URL = _static_url


# ====================================
# Storage (media files)
# ====================================

if DEBUG or TESTING:
    # local S3Proxy from docker compose
    _s3_access_key = "bucketadmin"
    _s3_secret_key = "bucketadmin123"
    _s3_bucket = "dev-bucket"
    _s3_endpoint = "http://localhost:9000"
    _s3_region = "us-east-1"
    _s3_url_expire_in_seconds = 600
else:
    _s3_access_key = os.getenv("DJANGO_S3_ACCESS_KEY_ID")
    _s3_secret_key = os.getenv("DJANGO_S3_SECRET_ACCESS_KEY")
    _s3_bucket = os.getenv("DJANGO_S3_BUCKET_NAME")
    _s3_endpoint = os.getenv("DJANGO_S3_ENDPOINT_URL") or None
    _s3_region = os.getenv("DJANGO_S3_REGION_NAME")
    _s3_url_expire_in_seconds = int(os.getenv("DJANGO_S3_URL_EXPIRE_IN_SECONDS", "600"))

    if not _s3_access_key:
        raise ImproperlyConfigured(
            "DJANGO_S3_ACCESS_KEY_ID environment variable is required."
        )
    if not _s3_secret_key:
        raise ImproperlyConfigured(
            "DJANGO_S3_SECRET_ACCESS_KEY environment variable is required."
        )
    if not _s3_bucket:
        raise ImproperlyConfigured(
            "DJANGO_S3_BUCKET_NAME environment variable is required."
        )
    if not _s3_region:
        raise ImproperlyConfigured(
            "DJANGO_S3_REGION_NAME environment variable is required."
        )

STORAGES = {
    "default": {
        "BACKEND": "storages.backends.s3.S3Storage",
        "OPTIONS": {
            "access_key": _s3_access_key,
            "secret_key": _s3_secret_key,
            "bucket_name": _s3_bucket,
            "endpoint_url": _s3_endpoint,
            "region_name": _s3_region,
            "signature_version": "s3v4",
            "addressing_style": "path" if _s3_endpoint else "virtual",
            "default_acl": None,  # keep objects private
            "querystring_auth": True,  # URLs are presigned
            "querystring_expire": _s3_url_expire_in_seconds,
            "file_overwrite": False,  # if flase then never replace an existing file; save under a new name instead
        },
    },
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}


# ====================================
# Email config
# ====================================

if DEBUG or TESTING:
    os.makedirs(IGNORE_DIR / ".emails", exist_ok=True)

    _mailer = {
        "default": {
            "BACKEND": "django.core.mail.backends.filebased.EmailBackend",
            "OPTIONS": {
                "file_path": IGNORE_DIR / ".emails",
            },
        }
    }
    _default_from_email = "dev@localhost"
    _default_recipient_email = "recipient@localhost"
else:
    _mailer = {
        "default": {
            "BACKEND": "django.core.mail.backends.smtp.EmailBackend",
            "OPTIONS": {
                "host": os.getenv("DJANGO_EMAIL_HOST"),
                "use_tls": os.getenv("DJANGO_EMAIL_USE_TLS", "True").lower() == "true",
                "username": os.getenv("DJANGO_EMAIL_HOST_USER"),
                "password": os.getenv("DJANGO_EMAIL_HOST_PASSWORD"),
            },
        }
    }
    _default_from_email = os.getenv("DJANGO_DEFAULT_FROM_EMAIL")
    _default_recipient_email = os.getenv("DJANGO_DEFAULT_RECIPIENT_EMAIL")

MAILERS = _mailer

DEFAULT_FROM_EMAIL = _default_from_email

DEFAULT_RECIPIENT_EMAIL = _default_recipient_email

# ==============================
# Spectacular settings
# ==============================

SPECTACULAR_SETTINGS = {
    "TITLE": "DJ Auth REST Project API",
    "DESCRIPTION": "API documentation for DJ Auth REST Project application.",
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
}


# ====================================
# dj_auth_rest app settings
# ====================================

if DEBUG or TESTING:
    _encryption_key = "rX_pFiUNcgLGgm_CMtJBTgQMjY9rBTQ2HzKSNBupx5I="
else:
    _encryption_key = os.getenv("DJANGO_ENCRYPTION_KEY")

    if not _encryption_key:
        raise ImproperlyConfigured(
            "DJANGO_ENCRYPTION_KEY environment variable is required."
        )

DJ_AUTH_REST = {
    "SETTINGS": {
        "ENCRYPTION_KEY": _encryption_key,
    },
    "MODEL": {
        "USER": {
            "USE_PRESIGNED_DP_UPLOAD": True,
        }
    },
    "SOCIAL_AUTH": {
        "PROVIDER_SETTINGS": {
            "GOOGLE": {
                "GOOGLE_CLIENT_ID": os.getenv("DJANGO_GOOGLE_CLIENT_ID"),
            },
            "GITHUB": {
                "GITHUB_CLIENT_ID": os.getenv("DJANGO_GITHUB_CLIENT_ID"),
                "GITHUB_CLIENT_SECRET": os.getenv("DJANGO_GITHUB_CLIENT_SECRET"),
            },
        }
    },
}


# ====================================
# Cache settings
# ====================================

if DEBUG or TESTING:
    os.makedirs(IGNORE_DIR / ".cache", exist_ok=True)

    _cache = {
        "default": {
            "BACKEND": "django.core.cache.backends.filebased.FileBasedCache",
            "LOCATION": IGNORE_DIR / ".cache",
        }
    }
else:
    _cache = {
        "default": {
            "BACKEND": "django.core.cache.backends.redis.RedisCache",
            "LOCATION": os.getenv("DJANGO_REDIS_CACHE_URL"),
        }
    }

CACHES = _cache


# ====================================
# Logging settings
# ====================================

if DEBUG or TESTING:
    os.makedirs(IGNORE_DIR / ".logs", exist_ok=True)

    _log_handler = {
        "class": "logging.handlers.RotatingFileHandler",
        "filename": IGNORE_DIR / ".logs" / "dj_auth_rest.log",
        "maxBytes": 5 * 1024 * 1024,
        "backupCount": 3,
        "formatter": "verbose",
    }
else:
    _log_http_url = os.getenv("DJANGO_LOG_HTTPS_URL")

    if not _log_http_url:
        raise ImproperlyConfigured(
            "DJANGO_LOG_HTTPS_URL environment variable is required."
        )

    _parsed_log_url = urlparse(_log_http_url)

    if _parsed_log_url.scheme != "https" or not _parsed_log_url.netloc:
        raise ImproperlyConfigured("DJANGO_LOG_HTTPS_URL must be a valid https:// URL.")

    _log_handler = {
        "class": "logging.handlers.HTTPHandler",
        "host": _parsed_log_url.netloc,
        "url": _parsed_log_url.path or "/",
        "method": "POST",
        "secure": True,
    }

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "{asctime} {levelname} {name} {message}",
            "style": "{",
        },
    },
    "handlers": {
        "main": _log_handler,
    },
    "root": {
        "handlers": ["main"],
        "level": "INFO",
    },
}
