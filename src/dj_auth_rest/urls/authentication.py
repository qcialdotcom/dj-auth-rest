"""
dj_auth_rest.urls.authentication
================================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views.authentication import UserAuthenticationViewSet

router = DefaultRouter()
router.register(r"users", UserAuthenticationViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
