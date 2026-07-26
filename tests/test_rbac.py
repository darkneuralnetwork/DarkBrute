import pytest

from darkbrute.rbac import (
    RBACError,
    Permission,
    has_permission,
    normalize_role,
    require_permission,
)


def test_normalize_role_case_insensitive():
    assert normalize_role("Approver") == "approver"
    assert normalize_role("AUDITOR") == "auditor"


def test_unknown_role_raises():
    with pytest.raises(RBACError):
        normalize_role("admin")


def test_viewer_cannot_run_inspection():
    assert not has_permission("viewer", Permission.RUN_INSPECTION)
    with pytest.raises(RBACError):
        require_permission("viewer", Permission.RUN_INSPECTION)


def test_auditor_can_inspect_not_validate():
    require_permission("auditor", Permission.RUN_INSPECTION)
    assert not has_permission("auditor", Permission.RUN_CREDENTIAL_VALIDATION)
    with pytest.raises(RBACError):
        require_permission("auditor", Permission.RUN_CREDENTIAL_VALIDATION)


def test_approver_can_validate():
    require_permission("approver", Permission.RUN_CREDENTIAL_VALIDATION)
    require_permission("approver", Permission.RUN_INSPECTION)
    require_permission("approver", Permission.MANAGE_SCOPE)


def test_viewer_can_view():
    require_permission("viewer", Permission.VIEW)
