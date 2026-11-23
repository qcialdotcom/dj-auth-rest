"""
dj_auth_rest_project.wsgi
=========================

WSGI config for dj_auth_rest_project.
"""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'dj_auth_rest_project.settings')

application = get_wsgi_application()
