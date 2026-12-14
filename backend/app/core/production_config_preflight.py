"""Pure production configuration preflight; never reads secrets or authorizes execution."""
from dataclasses import dataclass
from pathlib import PurePosixPath


@dataclass(frozen=True)
class ConfigurationResult:
    eligible: bool
    issues: tuple[str, ...]
    operational_execution_authorized: bool = False


def assess_configuration(database_path, shared_secret, monitoring_key, bind_host, profile):
    issues = []
    if type(database_path) is not str or not database_path or len(database_path) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in database_path):
        issues.append('database_path')
    else:
        path = PurePosixPath(database_path)
        if not path.is_absolute() or '..' in path.parts or path.name in ('', '.', '..') or database_path.startswith('//'):
            issues.append('database_path')
    if type(shared_secret) is not str or not 64 <= len(shared_secret) <= 512 or len(shared_secret) % 2 or any(c not in '0123456789abcdefABCDEF' for c in shared_secret) or len(set(shared_secret.lower())) < 2:
        issues.append('shared_secret')
    if type(monitoring_key) is not str or not 32 <= len(monitoring_key) <= 512 or any(ord(c) < 33 or ord(c) > 126 for c in monitoring_key) or len(set(monitoring_key)) < 2:
        issues.append('monitoring_key')
    if type(shared_secret) is str and type(monitoring_key) is str and shared_secret.lower() == monitoring_key.lower():
        issues.append('secret_separation')
    if type(bind_host) is not str or bind_host not in ('127.0.0.1', '::1'):
        issues.append('bind_host')
    if type(profile) is not str or profile not in ('development', 'integration_lab'):
        issues.append('profile')
    return ConfigurationResult(not issues, tuple(issues))
