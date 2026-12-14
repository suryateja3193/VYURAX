"""Pure service privilege preflight; no system mutations or execution authority."""
from dataclasses import dataclass


@dataclass(frozen=True)
class PrivilegeResult:
    eligible: bool
    issues: tuple[str, ...]
    operational_execution_authorized: bool = False


def assess_service_identity(*, uid, gid, effective_capabilities, no_new_privileges, data_owner_uid, data_mode, data_is_symlink, dedicated_identity, isolation_verified):
    issues = []
    if type(uid) is not int or uid <= 0 or type(gid) is not int or gid <= 0:
        issues.append('non_root_identity')
    if type(effective_capabilities) is not int or effective_capabilities != 0:
        issues.append('effective_capabilities')
    if no_new_privileges is not True:
        issues.append('no_new_privileges')
    if type(data_owner_uid) is not int or type(uid) is not int or data_owner_uid != uid:
        issues.append('data_owner')
    if type(data_mode) is not int or data_mode != 0o700:
        issues.append('data_mode')
    if data_is_symlink is not False:
        issues.append('data_symlink')
    if dedicated_identity is not True:
        issues.append('dedicated_identity')
    if isolation_verified is not True:
        issues.append('process_isolation')
    return PrivilegeResult(not issues, tuple(issues))
