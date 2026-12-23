"""
dj_auth_rest_project.urls
=========================

Root URL configuration for dj_auth_rest_project.
"""

from django.conf import settings
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView
from rest_framework.permissions import AllowAny, IsAdminUser

# Admin panel customization
admin.site.site_header = "Django REST Auth Admin"
admin.site.index_title = "Admin Panel | Django REST Auth"
admin.site.site_title = "Django REST Auth Admin"

# Swagger Docs permission: AllowAny in DEBUG, IsAdminUser otherwise
schema_permission = [AllowAny] if settings.DEBUG else [IsAdminUser]

schema_urlpatterns = [
    path(
        "api/schema/",
        SpectacularAPIView.as_view(permission_classes=schema_permission),
        name="schema",
    ),
    path(
        "api/docs/",
        SpectacularSwaggerView.as_view(
            url_name="schema", permission_classes=schema_permission
        ),
        name="docs",
    ),
]

dj_auth_rest_urlpatterns = [
    path("", include("dj_auth_rest.urls.helper")),
    path("api/auth/", include("dj_auth_rest.urls")),
    path("api/auth/", include("dj_auth_rest.urls.jwt")),
    path("api/auth/", include("dj_auth_rest.urls.me")),
    path("api/auth/", include("dj_auth_rest.urls.registration")),
    path("api/auth/", include("dj_auth_rest.urls.authentication")),
    path("api/auth/", include("dj_auth_rest.urls.two_factor_auth_management")),
    path("api/auth/", include("dj_auth_rest.urls.passkey")),
    path("api/auth/", include("dj_auth_rest.urls.password_management")),
    path("api/auth/", include("dj_auth_rest.urls.deletion_and_recovery")),
    path("api/auth/", include("dj_auth_rest.urls.email_management")),
    path("api/auth/", include("dj_auth_rest.urls.social")),
    path("api/auth/", include("dj_auth_rest.urls.social.google")),
    path("api/auth/", include("dj_auth_rest.urls.social.github")),
]

urlpatterns = [
    path("admin/", admin.site.urls),
    *schema_urlpatterns,
    *dj_auth_rest_urlpatterns,
]
