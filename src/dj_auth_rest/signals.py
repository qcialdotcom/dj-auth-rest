"""
dj_auth_rest.signals
====================

Signals for dj_auth_rest.
"""

from django.dispatch import Signal

# Registration & activation
new_user_registered = Signal()
user_activated = Signal()
user_deactivated = Signal()

# Authentication
login_successful = Signal()
logout_successful = Signal()

# Account linking
link_account_successful = Signal()
unlink_account_successful = Signal()

# Two-factor authentication
two_factor_auth_enabled = Signal()
two_factor_auth_disabled = Signal()

# Account deletion & restoration
account_marked_for_deletion = Signal()
account_deleted = Signal()
account_restored = Signal()

# Credentials & profile changes
password_changed = Signal()
email_changed = Signal()
