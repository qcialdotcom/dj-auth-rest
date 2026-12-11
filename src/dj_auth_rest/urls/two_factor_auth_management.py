"""
dj_auth_rest.urls.two_factor_auth_management
============================================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views.two_factor_auth_management import UserTwoFactorAuthManagementViewSet

router = DefaultRouter()
router.register(r"users", UserTwoFactorAuthManagementViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
