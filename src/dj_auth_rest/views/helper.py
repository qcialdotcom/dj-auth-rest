"""
dj_auth_rest.views.helper
=========================

Development-only pages that help while building with dj_auth_rest.
"""

from django.views.generic import TemplateView


class HomeView(TemplateView):
    """Landing page of the package."""

    template_name = "dj_auth_rest/home/index.html"


class DevToolsView(TemplateView):
    """Index page that lists the available dev tools."""

    template_name = "dj_auth_rest/dev_tools/index.html"


class PresignedUploadToolView(TemplateView):
    """Dev tool: upload a file to a presigned POST URL and copy the returned key."""

    template_name = "dj_auth_rest/dev_tools/presigned_upload.html"


class TotpQrToolView(TemplateView):
    """Dev tool: turn a TOTP uri and secret into a scannable QR code."""

    template_name = "dj_auth_rest/dev_tools/totp_qr.html"


class GitHubAuthToolView(TemplateView):
    """Dev tool: generate a GitHub OAuth state token and copy it."""

    template_name = "dj_auth_rest/dev_tools/github_auth.html"


class GoogleAuthToolView(TemplateView):
    """Dev tool: generate a Google OAuth state token and copy it."""

    template_name = "dj_auth_rest/dev_tools/google_auth.html"

    def render_to_response(self, context, **response_kwargs):
        """Allow the Google sign-in popup to talk back to this page.

        Django sends ``Cross-Origin-Opener-Policy: same-origin`` by default,
        which blocks the popup and leaves it stuck on ``gsi/transform``.
        """

        response = super().render_to_response(context, **response_kwargs)
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
        return response
