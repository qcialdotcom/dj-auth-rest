"""
dj_auth_rest.apps
=================

Application configuration for the dj_auth_rest Django app.
"""

from django.apps import AppConfig


class DjAuthRestConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "dj_auth_rest"
    verbose_name = "Authentication Management"

    def ready(self) -> None:
        from .utils import checks  # noqa: F401  (registers the system check)
