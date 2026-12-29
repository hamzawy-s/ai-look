"""Administrative scope governance, session registry, RBAC, and offline fixture replay."""
from .models import (
    AdminSessionRecord,
    GovernanceAuditRecord,
    ScopeGovernanceRecord,
    ScopeRevisionRecord,
    SessionFindingRecord,
    TargetInventoryItem,
)
from .rbac import Permission, PermissionDeniedError, Role, ROLE_PERMISSIONS, has_permission, require_permission
from .replay import OFFLINE_FIXTURES, list_offline_fixtures, run_offline_fixture_replay, validate_config_file
from .store import (
    ExpiredScopeError,
    GovernanceStoreError,
    PlatformGovernanceStore,
    ScopeNotFoundError,
    SessionNotFoundError,
)

__all__ = [
    "AdminSessionRecord",
    "ExpiredScopeError",
    "GovernanceAuditRecord",
    "GovernanceStoreError",
    "OFFLINE_FIXTURES",
    "Permission",
    "PermissionDeniedError",
    "PlatformGovernanceStore",
    "ROLE_PERMISSIONS",
    "Role",
    "ScopeGovernanceRecord",
    "ScopeNotFoundError",
    "ScopeRevisionRecord",
    "SessionFindingRecord",
    "SessionNotFoundError",
    "TargetInventoryItem",
    "has_permission",
    "list_offline_fixtures",
    "require_permission",
    "run_offline_fixture_replay",
    "validate_config_file",
]
