"""
dj_auth_rest.urls.deletion_and_recovery
=======================================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views import UserAccountDeletionAndRecoveryManagerViewSet

router = DefaultRouter()
router.register(r"users", UserAccountDeletionAndRecoveryManagerViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
