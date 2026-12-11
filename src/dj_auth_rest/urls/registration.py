"""
dj_auth_rest.urls.registration
==============================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views.registration import UserRegistrationViewSet

router = DefaultRouter()
router.register(r"users", UserRegistrationViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
