"""Authorization context and role-based access control for privileged memory operations.

This module defines the application-level authorization primitives used by
the Memory Gateway for security-sensitive operations (quarantine, source trust
review, etc.).  It is intentionally separate from the trust-policy evaluator
so that the two concerns — policy (what is allowed) and authorization (who is
allowed) — remain independently testable.

Design constraints
------------------
- ``AuthorizationContext`` must be constructed by a trusted layer (e.g., an
  authenticated API handler) and passed explicitly to gateway methods.
- Gateway methods must call ``require_authorization`` before any state change.
- Role membership is checked against an explicit allowlist per operation.
- No role or approval flag may be supplied from untrusted request bodies
  without server-side verification.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ActorRole(str, Enum):
    """Roles that may perform privileged memory operations."""

    AGENT = "agent"
    """AI agent that reads from memory but may not perform privileged writes."""

    REVIEWER = "reviewer"
    """Human reviewer who can quarantine/release claim versions and assess source trust."""

    RECOVERY_SERVICE = "recovery_service"
    """Automated recovery service that may quarantine claim versions during repair."""

    SYSTEM = "system"
    """Internal system operations; not available to human actors."""


@dataclass(frozen=True)
class AuthorizationContext:
    """Resolved identity of the actor requesting a privileged operation.

    Instances must be constructed by a server-controlled authentication layer,
    not from arbitrary client-supplied data.

    Attributes
    ----------
    actor_id:
        Stable opaque identifier for the actor (e.g. a user ID or service name).
    role:
        The role under which this operation is being performed.
    workspace_id:
        The workspace this actor is authorized to operate in.  An actor may
        hold different roles in different workspaces.
    """

    actor_id: str
    role: ActorRole
    workspace_id: str


class AuthorizationDeniedError(Exception):
    """Raised when an actor lacks the required role for a privileged operation."""


def require_authorization(
    actor: AuthorizationContext,
    workspace_id: str,
    allowed_roles: frozenset[ActorRole],
) -> None:
    """Assert that *actor* is authorized to perform an operation in *workspace_id*.

    Parameters
    ----------
    actor:
        The resolved authorization context.
    workspace_id:
        The workspace the operation targets.
    allowed_roles:
        The set of roles permitted for this operation.

    Raises
    ------
    AuthorizationDeniedError
        If the actor's workspace does not match, or their role is not in
        *allowed_roles*.
    """
    if actor.workspace_id != workspace_id:
        raise AuthorizationDeniedError(
            "Actor is not authorized for workspace "
            f"'{workspace_id}' (authorized workspace: '{actor.workspace_id}')."
        )
    if actor.role not in allowed_roles:
        raise AuthorizationDeniedError(
            f"Role '{actor.role.value}' is not permitted for this operation. "
            f"Required: {sorted(r.value for r in allowed_roles)}."
        )
