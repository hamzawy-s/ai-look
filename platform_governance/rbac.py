"""Workspace-aware administrative RBAC policy for AI Look governance & CLI."""
from __future__ import annotations

from enum import Enum
from typing import Dict, FrozenSet


class Role(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


class Permission(str, Enum):
    READ_STATUS = "read_status"
    READ_SESSIONS = "read_sessions"
    WRITE_SESSIONS = "write_sessions"
    MANAGE_SCOPES = "manage_scopes"
    RUN_OFFLINE_REPLAY = "run_offline_replay"
    EXPORT_REPORTS = "export_reports"
    READ_AUDIT = "read_audit"


class PermissionDeniedError(PermissionError):
    """Raised when an operator role lacks a required administrative permission."""

    def __init__(self, role: Role, permission: Permission) -> None:
        super().__init__(f"Role '{role.value}' lacks permission '{permission.value}'.")
        self.role = role
        self.permission = permission


ROLE_PERMISSIONS: Dict[Role, FrozenSet[Permission]] = {
    Role.VIEWER: frozenset({
        Permission.READ_STATUS,
        Permission.READ_SESSIONS,
        Permission.EXPORT_REPORTS,
        Permission.READ_AUDIT,
    }),
    Role.ANALYST: frozenset({
        Permission.READ_STATUS,
        Permission.READ_SESSIONS,
        Permission.WRITE_SESSIONS,
        Permission.RUN_OFFLINE_REPLAY,
        Permission.EXPORT_REPORTS,
        Permission.READ_AUDIT,
    }),
    Role.ADMIN: frozenset(Permission),
}


def parse_role(value: str | Role | None, *, default: Role = Role.VIEWER) -> Role:
    if isinstance(value, Role):
        return value
    if not value:
        return default
    return Role(str(value).strip().lower())


def has_permission(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def require_permission(role: Role, permission: Permission) -> None:
    if not has_permission(role, permission):
        raise PermissionDeniedError(role, permission)
