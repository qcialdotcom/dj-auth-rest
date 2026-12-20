"""
dj_auth_rest.urls.helper
========================

URL configuration for the development helper pages of dj_auth_rest.
"""

from django.urls import path

from ..views.helper import (
    DevToolsView,
    GitHubAuthToolView,
    GoogleAuthToolView,
    HomeView,
    PresignedUploadToolView,
    TotpQrToolView,
)

urlpatterns = [
    path("", HomeView.as_view(), name="home"),
    path("dev-tools/", DevToolsView.as_view(), name="dev-tools"),
    path(
        "dev-tools/presigned-upload/",
        PresignedUploadToolView.as_view(),
        name="presigned-upload-tool",
    ),
    path("dev-tools/totp-qr/", TotpQrToolView.as_view(), name="totp-qr-tool"),
    path(
        "dev-tools/github-auth/",
        GitHubAuthToolView.as_view(),
        name="github-auth-tool",
    ),
    path(
        "dev-tools/google-auth/",
        GoogleAuthToolView.as_view(),
        name="google-auth-tool",
    ),
]
