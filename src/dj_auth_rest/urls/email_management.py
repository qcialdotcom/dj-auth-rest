"""
dj_auth_rest.urls.email_management
=================================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views.email_management import UserEmailManagementViewSet

router = DefaultRouter()
router.register(r"users", UserEmailManagementViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
