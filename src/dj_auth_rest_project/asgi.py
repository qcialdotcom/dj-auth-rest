"""
dj_auth_rest_project.asgi
=========================

ASynchronous Server Gateway Interface (ASGI) config for dj_auth_rest_project.
"""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'dj_auth_rest_project.settings')

application = get_asgi_application()
