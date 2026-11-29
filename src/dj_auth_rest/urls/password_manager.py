"""
dj_auth_rest.urls.password_manager
==================================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views import UserPasswordManagerViewSet

router = DefaultRouter()
router.register(r"users", UserPasswordManagerViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
