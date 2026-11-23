"""
dj_auth_rest_project.urls
=========================

Root URL configuration for dj_auth_rest_project.
"""
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/', include('dj_auth_rest.urls')),
]
