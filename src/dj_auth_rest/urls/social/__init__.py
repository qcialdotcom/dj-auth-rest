"""
dj_auth_rest.urls.social
========================

URL configuration for dj_auth_rest.
"""

from django.urls import path

from ...views.social import SocialLinkStatusAPIView

urlpatterns = [
    path("social/link_status/", SocialLinkStatusAPIView.as_view(), name="social-link-status"),
]
