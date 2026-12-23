"""
dj_auth_rest.forms
==================

Forms for the Dj Auth Rest.
"""

from django import forms
from rest_framework.exceptions import ValidationError


class DjAuthRestUserAdminForm(forms.ModelForm):
    """Show the model's ValidationError as a form error, not as a crash page."""

    def _post_clean(self) -> None:
        try:
            super()._post_clean()
        except ValidationError as error:
            self.add_error(None, error.detail["detail"])
