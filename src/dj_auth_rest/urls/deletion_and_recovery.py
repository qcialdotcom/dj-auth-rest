"""
dj_auth_rest.urls.deletion_and_recovery
=======================================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views.deletion_and_recovery import (
    UserAccountDeletionAndRecoveryManagementViewSet,
)

router = DefaultRouter()
router.register(r"users", UserAccountDeletionAndRecoveryManagementViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
