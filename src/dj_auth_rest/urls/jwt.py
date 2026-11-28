"""
dj_auth_rest.urls.jwt
=====================

Jwt Urls for dj_auth_rest.
"""

from django.urls import path
from rest_framework_simplejwt import views

urlpatterns = [
    path(r"jwt/create/", views.TokenObtainPairView.as_view(), name="jwt-create"),
    path(r"jwt/refresh/", views.TokenRefreshView.as_view(), name="jwt-refresh"),
    path(r"jwt/verify/", views.TokenVerifyView.as_view(), name="jwt-verify"),
]
