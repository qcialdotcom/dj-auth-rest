"""
dj_auth_rest.models
===================

Models for the dj_auth_rest app.
"""

from django.contrib.auth.models import AbstractUser


class User(AbstractUser):
    """
    Custom User model extending Django's AbstractUser.
    """

    def __str__(self):
        return self.username
