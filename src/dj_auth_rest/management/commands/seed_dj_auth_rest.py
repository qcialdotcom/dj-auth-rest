"""
dj_auth_rest.management.commands.seed_dj_auth_rest
==================================================

Wrapper module for the management command to seed dummy
data for development and testing.

command: `uv run python src/manage.py seed_dj_auth_rest`
"""


from ._seed_dj_auth_rest import Command

__all__ = ["Command"]
