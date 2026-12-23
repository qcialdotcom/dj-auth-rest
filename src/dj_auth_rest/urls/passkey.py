"""
dj_auth_rest.urls.passkey
=======================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views.passkey import UserPasskeyViewSet

router = DefaultRouter()
router.register(r"users", UserPasskeyViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
