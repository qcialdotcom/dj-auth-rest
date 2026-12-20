"""
dj_auth_rest.urls.social.github
===============================

URL configuration for GitHub authentication.
"""

from rest_framework.routers import SimpleRouter

from ...views.social.github import GithubAuthViewSet

router = SimpleRouter()
router.register("social/github", GithubAuthViewSet, basename="social-github")

urlpatterns = router.urls
