from backend.app.core.production_privilege_preflight import assess_service_identity


def check(**changes):
    args = dict(uid=1200, gid=1200, effective_capabilities=0, no_new_privileges=True, data_owner_uid=1200, data_mode=0o700, data_is_symlink=False, dedicated_identity=True, isolation_verified=True)
    args.update(changes)
    return assess_service_identity(**args)


def test_production_privilege_valid_reference_only():
    result = check()
    assert result.eligible and not result.operational_execution_authorized


def test_production_privilege_rejects_root():
    assert 'non_root_identity' in check(uid=0).issues


def test_production_privilege_rejects_capabilities():
    assert 'effective_capabilities' in check(effective_capabilities=1).issues


def test_production_privilege_requires_no_new_privileges():
    assert 'no_new_privileges' in check(no_new_privileges=False).issues


def test_production_privilege_rejects_foreign_data_owner():
    assert 'data_owner' in check(data_owner_uid=1201).issues


def test_production_privilege_rejects_broad_permissions():
    assert 'data_mode' in check(data_mode=0o755).issues


def test_production_privilege_rejects_data_symlink():
    assert 'data_symlink' in check(data_is_symlink=True).issues


def test_production_privilege_requires_dedicated_identity():
    assert 'dedicated_identity' in check(dedicated_identity=False).issues


def test_production_privilege_requires_isolation():
    assert 'process_isolation' in check(isolation_verified=False).issues


def test_production_privilege_rejects_boolean_as_uid():
    assert 'non_root_identity' in check(uid=True).issues
