"""Detached configuration/dependency comparisons; no live collection or remediation."""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from backend.app.models.layer5_application_models import (
    ReferenceBoundary, DeploymentScope, ConfigurationReference, DependencyReference,
    VulnerabilityReference, _copy, _exact, _boundary, _identifier, _integer, _utc, _version,
)
from backend.app.core.layer5_application_inventory import (
    _inventory, resolve_deployment_reference, InventoryOutcome, MAX_REFERENCE_AGE,
)

MAX_DEPENDENCIES = 4096
MAX_VULNERABILITIES = 4096


def _vulnerability(value):
    _exact(value, VulnerabilityReference)
    if value.exploitability_established is not False or value.compromise_confirmed is not False:
        raise ValueError('Unexpected vulnerability authority')
    return _copy(value, VulnerabilityReference)


@dataclass(frozen=True, slots=True)
class IntegritySnapshot(ReferenceBoundary):
    scope: DeploymentScope
    release_version: str
    observed_at: datetime
    configuration: ConfigurationReference | None
    dependency_manifest_id: str
    dependency_manifest_revision: int
    dependencies: tuple[DependencyReference, ...] | None
    vulnerabilities: tuple[VulnerabilityReference, ...] = ()

    def __post_init__(self):
        scope = _copy(self.scope, DeploymentScope)
        _version(self.release_version)
        at = _utc(self.observed_at)
        _identifier(self.dependency_manifest_id)
        _integer(self.dependency_manifest_revision)
        config = None if self.configuration is None else _copy(self.configuration, ConfigurationReference)
        if config is not None and (config.scope != scope or config.observed_at > at):
            raise ValueError('Configuration scope or time mismatch')
        deps = self.dependencies
        if deps is not None:
            if type(deps) is not tuple or len(deps) > MAX_DEPENDENCIES:
                raise ValueError('Invalid dependency collection')
            deps = tuple(_copy(x, DependencyReference) for x in deps)
            if any(x.scope != scope or x.manifest_id != self.dependency_manifest_id
                   or x.manifest_revision != self.dependency_manifest_revision
                   or x.observed_at > at for x in deps):
                raise ValueError('Dependency manifest, scope or time mismatch')
            if len({x.dependency_id for x in deps}) != len(deps):
                raise ValueError('Duplicate dependency identity')
            deps = tuple(sorted(deps, key=lambda x: x.dependency_id))
        if type(self.vulnerabilities) is not tuple or len(self.vulnerabilities) > MAX_VULNERABILITIES:
            raise ValueError('Invalid vulnerability collection')
        vulns = tuple(_vulnerability(x) for x in self.vulnerabilities)
        by_id = {x.dependency_id: x for x in deps or ()}
        keys = {(v.dependency.dependency_id, v.vulnerability_id, v.source_reference) for v in vulns}
        if len(keys) != len(vulns):
            raise ValueError('Duplicate vulnerability reference')
        if any(by_id.get(v.dependency.dependency_id) != v.dependency or v.observed_at > at for v in vulns):
            raise ValueError('Vulnerability dependency binding or time mismatch')
        object.__setattr__(self, 'scope', scope)
        object.__setattr__(self, 'observed_at', at)
        object.__setattr__(self, 'configuration', config)
        object.__setattr__(self, 'dependencies', deps)
        object.__setattr__(self, 'vulnerabilities', tuple(sorted(vulns, key=lambda v: (v.dependency.dependency_id, v.vulnerability_id, v.source_reference))))


class IntegrityOutcome(str, Enum):
    MATCH_REPORTED = 'MATCH_REPORTED'
    INDICATORS_PRESENT = 'INDICATORS_PRESENT'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class IntegrityReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    REPORT_UNAVAILABLE = 'REPORT_UNAVAILABLE'
    BASELINE_UNKNOWN = 'BASELINE_UNKNOWN'
    INCOMPLETE_REPORT = 'INCOMPLETE_REPORT'
    INVENTORY_UNKNOWN = 'INVENTORY_UNKNOWN'
    INVENTORY_CONFLICT = 'INVENTORY_CONFLICT'
    STALE_REFERENCE = 'STALE_REFERENCE'
    TIME_CONFLICT = 'TIME_CONFLICT'
    SCOPE_MISMATCH = 'SCOPE_MISMATCH'


class IntegrityIndicator(str, Enum):
    CONFIGURATION_MANIFEST_MISMATCH = 'CONFIGURATION_MANIFEST_MISMATCH'
    CONFIGURATION_REVISION_MISMATCH = 'CONFIGURATION_REVISION_MISMATCH'
    CONFIGURATION_DIGEST_MISMATCH = 'CONFIGURATION_DIGEST_MISMATCH'
    DEPENDENCY_MANIFEST_MISMATCH = 'DEPENDENCY_MANIFEST_MISMATCH'
    DEPENDENCY_REVISION_MISMATCH = 'DEPENDENCY_REVISION_MISMATCH'
    DEPENDENCY_MISSING = 'DEPENDENCY_MISSING'
    DEPENDENCY_UNEXPECTED = 'DEPENDENCY_UNEXPECTED'
    DEPENDENCY_VERSION_MISMATCH = 'DEPENDENCY_VERSION_MISMATCH'
    DEPENDENCY_DIGEST_MISMATCH = 'DEPENDENCY_DIGEST_MISMATCH'
    VULNERABILITY_REPORTED = 'VULNERABILITY_REPORTED'


@dataclass(frozen=True, slots=True)
class IntegrityFinding(ReferenceBoundary):
    indicator: IntegrityIndicator
    count: int

    def __post_init__(self):
        _exact(self.indicator, IntegrityIndicator)
        _integer(self.count, max(MAX_DEPENDENCIES, MAX_VULNERABILITIES))
        if self.indicator in tuple(IntegrityIndicator)[:5] and self.count != 1:
            raise ValueError('Invalid manifest finding count')


@dataclass(frozen=True, slots=True)
class ApplicationIntegrityAssessment(ReferenceBoundary):
    outcome: IntegrityOutcome
    reason: IntegrityReason
    inventory_revision: int
    evaluated_at: datetime
    findings: tuple[IntegrityFinding, ...] = ()
    compared_dependencies: int = 0
    reported_vulnerabilities: int = 0
    configuration_bytes_verified: bool = field(default=False, init=False)
    dependency_bytes_verified: bool = field(default=False, init=False)
    inventory_completeness_authenticated: bool = field(default=False, init=False)
    vulnerability_absence_established: bool = field(default=False, init=False)
    exploitability_established: bool = field(default=False, init=False)
    compromise_confirmed: bool = field(default=False, init=False)
    remediation_authorized: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, IntegrityOutcome)
        _exact(self.reason, IntegrityReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, 'evaluated_at', _utc(self.evaluated_at))
        _integer(self.compared_dependencies, MAX_DEPENDENCIES, minimum=0)
        _integer(self.reported_vulnerabilities, MAX_VULNERABILITIES, minimum=0)
        if type(self.findings) is not tuple or len(self.findings) > len(IntegrityIndicator):
            raise ValueError('Invalid finding collection')
        findings = tuple(_copy(x, IntegrityFinding) for x in self.findings)
        if len({x.indicator for x in findings}) != len(findings):
            raise ValueError('Duplicate finding')
        O, R = IntegrityOutcome, IntegrityReason
        valid = {O.MATCH_REPORTED: (R.REFERENCE_ONLY,), O.INDICATORS_PRESENT: (R.REFERENCE_ONLY,),
                 O.UNKNOWN: (R.BASELINE_UNKNOWN, R.INCOMPLETE_REPORT, R.INVENTORY_UNKNOWN, R.STALE_REFERENCE),
                 O.UNAVAILABLE: (R.REPORT_UNAVAILABLE,),
                 O.REJECTED: (R.INVALID_REFERENCE, R.INVENTORY_CONFLICT, R.TIME_CONFLICT, R.SCOPE_MISMATCH)}
        if self.reason not in valid[self.outcome] or bool(findings) != (self.outcome is O.INDICATORS_PRESENT):
            raise ValueError('Inconsistent integrity result')
        if self.outcome not in (O.MATCH_REPORTED, O.INDICATORS_PRESENT) and (self.compared_dependencies or self.reported_vulnerabilities):
            raise ValueError('Unresolved result carries counts')
        if next((x.count for x in findings if x.indicator is IntegrityIndicator.VULNERABILITY_REPORTED), 0) != self.reported_vulnerabilities:
            raise ValueError('Vulnerability count mismatch')
        if any(x.count > self.compared_dependencies for x in findings if x.indicator in (IntegrityIndicator.DEPENDENCY_VERSION_MISMATCH, IntegrityIndicator.DEPENDENCY_DIGEST_MISMATCH)):
            raise ValueError('Dependency count mismatch')
        object.__setattr__(self, 'findings', tuple(sorted(findings, key=lambda x: x.indicator.value)))


def _snapshot(value):
    return _copy(value, IntegritySnapshot)


def assess_application_integrity(report, baseline, inventory, expected_inventory_revision, evaluated_at):
    """Compare supplied manifests; an empty vulnerability list is not a safety claim.

    Invalid evaluation context raises; invalid supplied evidence is rejected.
    Historical baselines are permitted but must precede the compared observations.
    """
    _integer(expected_inventory_revision)
    now = _utc(evaluated_at)
    O, R, F = IntegrityOutcome, IntegrityReason, IntegrityIndicator

    def result(outcome, reason, findings=(), compared=0, vulnerabilities=0):
        return ApplicationIntegrityAssessment(outcome, reason, expected_inventory_revision, now, findings, compared, vulnerabilities)

    try:
        snapshot = _inventory(inventory)
        if snapshot.revision != expected_inventory_revision:
            return result(O.REJECTED, R.INVENTORY_CONFLICT)
        if snapshot.observed_at > now:
            return result(O.REJECTED, R.TIME_CONFLICT)
        if now - snapshot.observed_at >= MAX_REFERENCE_AGE:
            return result(O.UNKNOWN, R.STALE_REFERENCE)
        if report is None:
            return result(O.UNAVAILABLE, R.REPORT_UNAVAILABLE)
        current = _snapshot(report)
        prior = None if baseline is None else _snapshot(baseline)
        if prior is not None and prior.vulnerabilities:
            return result(O.REJECTED, R.INVALID_REFERENCE)
        resolution = resolve_deployment_reference(snapshot, current.scope, expected_inventory_revision, now)
        state = resolution.outcome
        if state is InventoryOutcome.STALE_REFERENCE:
            return result(O.UNKNOWN, R.STALE_REFERENCE)
        if state in (InventoryOutcome.UNKNOWN_APPLICATION, InventoryOutcome.UNKNOWN_DEPLOYMENT, InventoryOutcome.LIFECYCLE_UNKNOWN):
            return result(O.UNKNOWN, R.INVENTORY_UNKNOWN)
        if state is not InventoryOutcome.REFERENCE_FOUND:
            return result(O.REJECTED, R.INVENTORY_CONFLICT)
        dep = resolution.deployment
        if current.release_version != dep.release_version or (prior is not None and (prior.scope != current.scope or prior.release_version != current.release_version)):
            return result(O.REJECTED, R.SCOPE_MISMATCH)
        members = (current,) + (() if current.configuration is None else (current.configuration,)) + (current.dependencies or ()) + current.vulnerabilities
        if any(x.observed_at > now or x.observed_at < dep.observed_at for x in members):
            return result(O.REJECTED, R.TIME_CONFLICT)
        if any(now - x.observed_at >= MAX_REFERENCE_AGE for x in members):
            return result(O.UNKNOWN, R.STALE_REFERENCE)
        if prior is not None and any(prior.observed_at > x.observed_at for x in members):
            return result(O.REJECTED, R.TIME_CONFLICT)
        if prior is None or prior.configuration is None or prior.dependencies is None:
            return result(O.UNKNOWN, R.BASELINE_UNKNOWN)
        if current.configuration is None or current.dependencies is None:
            return result(O.UNKNOWN, R.INCOMPLETE_REPORT)
        counts = {}

        def add(indicator, count=1):
            if count:
                counts[indicator] = count

        a, b = prior.configuration, current.configuration
        add(F.CONFIGURATION_MANIFEST_MISMATCH, int(a.manifest_id != b.manifest_id))
        add(F.CONFIGURATION_REVISION_MISMATCH, int(a.configuration_revision != b.configuration_revision))
        add(F.CONFIGURATION_DIGEST_MISMATCH, int(a.reported_sha256 != b.reported_sha256))
        add(F.DEPENDENCY_MANIFEST_MISMATCH, int(prior.dependency_manifest_id != current.dependency_manifest_id))
        add(F.DEPENDENCY_REVISION_MISMATCH, int(prior.dependency_manifest_revision != current.dependency_manifest_revision))
        old = {x.dependency_id: x for x in prior.dependencies}
        new = {x.dependency_id: x for x in current.dependencies}
        common = old.keys() & new.keys()
        add(F.DEPENDENCY_MISSING, len(old.keys()-new.keys()))
        add(F.DEPENDENCY_UNEXPECTED, len(new.keys()-old.keys()))
        add(F.DEPENDENCY_VERSION_MISMATCH, sum(old[k].version != new[k].version for k in common))
        add(F.DEPENDENCY_DIGEST_MISMATCH, sum(old[k].reported_sha256 != new[k].reported_sha256 for k in common))
        add(F.VULNERABILITY_REPORTED, len(current.vulnerabilities))
        return result(O.INDICATORS_PRESENT if counts else O.MATCH_REPORTED, R.REFERENCE_ONLY,
                      tuple(IntegrityFinding(k,v) for k,v in counts.items()), len(common), len(current.vulnerabilities))
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(O.REJECTED, R.INVALID_REFERENCE)
