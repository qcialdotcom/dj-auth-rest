"""
dj_auth_rest.urls.jwt
=====================

Jwt Urls for dj_auth_rest.
"""

from django.urls import path
from drf_spectacular.utils import extend_schema
from rest_framework_simplejwt import views


@extend_schema(tags=["JWT"], auth=[])
class TokenObtainPairView(views.TokenObtainPairView):
    pass


@extend_schema(tags=["JWT"], auth=[])
class TokenRefreshView(views.TokenRefreshView):
    pass


@extend_schema(tags=["JWT"], auth=[])
class TokenVerifyView(views.TokenVerifyView):
    pass


urlpatterns = [
    path(r"jwt/create/", TokenObtainPairView.as_view(), name="jwt-create"),
    path(r"jwt/refresh/", TokenRefreshView.as_view(), name="jwt-refresh"),
    path(r"jwt/verify/", TokenVerifyView.as_view(), name="jwt-verify"),
]
