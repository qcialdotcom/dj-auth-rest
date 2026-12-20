"""
dj_auth_rest.urls.social.google
===============================

URL configuration for Google authentication.
"""

from rest_framework.routers import SimpleRouter

from ...views.social.google import GoogleAuthViewSet

router = SimpleRouter()
router.register("social/google", GoogleAuthViewSet, basename="social-google")

urlpatterns = router.urls
