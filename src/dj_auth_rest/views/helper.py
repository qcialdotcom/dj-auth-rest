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
