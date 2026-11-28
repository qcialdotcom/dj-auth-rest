"""
dj_auth_rest.urls
=================

URL configuration for dj_auth_rest.
"""

from django.urls import include, path
from rest_framework.routers import DefaultRouter

from ..views import UserProfileViewSet

router = DefaultRouter()
router.register(r"users", UserProfileViewSet, basename="user")


urlpatterns = [
    path("", include(router.urls)),
]
