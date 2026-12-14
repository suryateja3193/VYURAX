from backend.app.core.production_config_preflight import assess_configuration


def check(**changes):
    args = dict(database_path='/var/lib/vyurax/event.sqlite3', shared_secret='ab' * 32, monitoring_key='Synthetic-monitoring-key-' * 2, bind_host='127.0.0.1', profile='integration_lab')
    args.update(changes)
    return assess_configuration(**args)


def test_production_config_valid_lab_only():
    result = check()
    assert result.eligible and not result.operational_execution_authorized


def test_production_config_rejects_relative_path():
    assert 'database_path' in check(database_path='data/db.sqlite3').issues


def test_production_config_rejects_parent_traversal():
    assert 'database_path' in check(database_path='/var/../db.sqlite3').issues


def test_production_config_rejects_short_secret():
    assert 'shared_secret' in check(shared_secret='ab').issues


def test_production_config_rejects_nonhex_secret():
    assert 'shared_secret' in check(shared_secret='zz' * 32).issues


def test_production_config_rejects_short_monitoring_key():
    assert 'monitoring_key' in check(monitoring_key='tiny').issues


def test_production_config_rejects_shared_credential():
    assert 'secret_separation' in check(monitoring_key='ab' * 32).issues


def test_production_config_rejects_external_bind():
    assert 'bind_host' in check(bind_host='0.0.0.0').issues


def test_production_config_rejects_unauthorized_profile():
    assert 'profile' in check(profile='production').issues


def test_production_config_does_not_echo_secrets():
    value = 'Synthetic-secret-invalid-value'
    assert value not in repr(check(shared_secret=value, monitoring_key=value))
