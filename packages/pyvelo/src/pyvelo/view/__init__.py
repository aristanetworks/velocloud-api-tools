"""Read-only answers about what a tenant's edges are configured to do.

`open_tenant` lists a tenant; the view it gives answers in text small enough to read
whole, and each answer says what it could not show.
"""

from pyvelo.view.answer import Answer, Unseen
from pyvelo.view.rule_ends import RuleEnd, VlanEnd
from pyvelo.view.tenant import TenantView, open_tenant

__all__ = ["Answer", "RuleEnd", "TenantView", "Unseen", "VlanEnd", "open_tenant"]
