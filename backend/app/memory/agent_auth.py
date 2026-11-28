"""Server-controlled agent authentication and workspace authorization.

Credential configuration contains SHA-256 fingerprints of random,
high-entropy bearer tokens, never plaintext credentials.

This module does not authenticate human reviewers or grant elevated
memory review privileges.

Only trusted application entry points should construct and use the
registry. Agent-supplied workspace keys and identity claims must never
be treated as authorization.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest


class AgentAuthenticationError(Exception):
    """An agent credential is missing, invalid, or unauthorized."""


class AgentAuthorizationError(Exception):
    """An authenticated agent cannot access the requested workspace."""


class AgentConfigurationError(Exception):
    """The server's credential configuration is invalid."""


@dataclass(frozen=True)
class AgentPrincipal:
    """Identity derived from a verified credential."""

    agent_id: str
    workspace_keys: frozenset[str]


@dataclass(frozen=True)
class _CredentialEntry:
    agent_id: str
    token_sha256: str
    workspace_keys: frozenset[str]


class AgentCredentialRegistry:
    """Verify bearer tokens against a trusted server-side registry."""

    ENV_NAME = "MEMORYSHIELD_AGENT_CREDENTIALS_JSON"

    def __init__(self, entries: tuple[_CredentialEntry, ...]) -> None:
        self._entries = entries

    @classmethod
    def from_environment(cls) -> AgentCredentialRegistry:
        """Load credentials from server-controlled environment data.

        Expected JSON:
        [
          {
            "agent_id": "procurepilot",
            "token_sha256": "<64 hexadecimal characters>",
            "workspace_keys": ["procurepilot-demo"]
          }
        ]
        """
        raw = os.environ.get(cls.ENV_NAME)

        if not raw:
            raise AgentConfigurationError(
                "Agent credential registry is not configured."
            )

        try:
            items = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AgentConfigurationError(
                "Agent credential configuration is not valid JSON."
            ) from exc

        if not isinstance(items, list) or not items:
            raise AgentConfigurationError(
                "Credential configuration must be a nonempty list."
            )

        entries = []
        seen_agents = set()
        seen_digests = set()

        for item in items:
            if not isinstance(item, dict):
                raise AgentConfigurationError(
                    "Each credential entry must be an object."
                )

            if set(item) != {
                "agent_id",
                "token_sha256",
                "workspace_keys",
            }:
                raise AgentConfigurationError(
                    "Credential entry has missing or unsupported fields."
                )

            agent_id = item["agent_id"]
            digest = item["token_sha256"]
            workspaces = item["workspace_keys"]

            if not isinstance(agent_id, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}",
                agent_id,
            ):
                raise AgentConfigurationError("Invalid agent ID.")

            if (
                not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            ):
                raise AgentConfigurationError("Invalid credential fingerprint.")

            if (
                not isinstance(workspaces, list)
                or not workspaces
                or any(
                    not isinstance(workspace, str)
                    or not workspace.strip()
                    or len(workspace) > 100
                    for workspace in workspaces
                )
                or len(set(workspaces)) != len(workspaces)
            ):
                raise AgentConfigurationError(
                    "Invalid or duplicate workspace permissions."
                )

            if agent_id in seen_agents:
                raise AgentConfigurationError("Duplicate agent ID.")

            if digest in seen_digests:
                raise AgentConfigurationError("Duplicate credential fingerprint.")

            seen_agents.add(agent_id)
            seen_digests.add(digest)

            entries.append(
                _CredentialEntry(
                    agent_id=agent_id,
                    token_sha256=digest,
                    workspace_keys=frozenset(workspaces),
                )
            )

        return cls(tuple(entries))

    def authenticate(self, token: str) -> AgentPrincipal:
        """Authenticate a high-entropy bearer credential.

        Return only the trusted server-side identity and permissions.
        """
        if not isinstance(token, str) or not token or len(token) > 512:
            raise AgentAuthenticationError("Invalid agent credential.")

        fingerprint = sha256(token.encode("utf-8")).hexdigest()

        matched = None

        # Check every configured credential fingerprint.
        for entry in self._entries:
            if compare_digest(
                fingerprint,
                entry.token_sha256,
            ):
                matched = entry

        if matched is None:
            raise AgentAuthenticationError("Invalid agent credential.")

        return AgentPrincipal(
            agent_id=matched.agent_id,
            workspace_keys=matched.workspace_keys,
        )

    def require_workspace(
        self,
        principal: AgentPrincipal,
        workspace_key: str,
    ) -> str:
        """Authorize a requested workspace for a verified principal.

        Returns the permitted workspace key for gateway resolution.
        """
        if (
            not isinstance(workspace_key, str)
            or not workspace_key.strip()
            or len(workspace_key) > 100
        ):
            raise AgentAuthorizationError("Invalid or unauthorized workspace.")

        if workspace_key not in principal.workspace_keys:
            raise AgentAuthorizationError("Invalid or unauthorized workspace.")

        return workspace_key

    def authenticate_for_workspace(
        self,
        token: str,
        workspace_key: str,
    ) -> tuple[AgentPrincipal, str]:
        """Verify identity and permissions in the same trusted operation."""
        principal = self.authenticate(token)

        authorized_workspace = self.require_workspace(
            principal,
            workspace_key,
        )

        return principal, authorized_workspace
