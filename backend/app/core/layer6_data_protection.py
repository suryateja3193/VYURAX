"""Compare detached Layer 6 protection metadata; never perform cryptography or data access."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.layer6_data_models import (
    ReferenceBoundary, PolicyReference, DataCopyScope, ProtectionReference,
    IntegrityReference, ReportedState, KeyLifecycle, _copy, _exact, _integer,
    _identifier, _utc, _set,
)
from backend.app.core.layer6_data_inventory import (
    DataInventory, InventoryOutcome, resolve_data_copy_reference,
)

MAX_REFERENCE_AGE = timedelta(seconds=300)


@dataclass(frozen=True, slots=True)
class ProtectionBaseline(ReferenceBoundary):
    policy: PolicyReference
    scope: DataCopyScope
    baseline_id: str
    baseline_revision: int
    storage_revision: int
    profile_reference: str
    key_issuer_reference: str
    key_id: str
    key_revision: int
    expected_integrity: IntegrityReference
    effective_at: datetime

    def __post_init__(self):
        _set(self, 'policy', _copy(self.policy, PolicyReference))
        _set(self, 'scope', _copy(self.scope, DataCopyScope))
        _set(self, 'expected_integrity', _copy(self.expected_integrity, IntegrityReference))
        _set(self, 'effective_at', _utc(self.effective_at))
        for name in ('baseline_id', 'profile_reference', 'key_issuer_reference', 'key_id'):
            _identifier(getattr(self, name))
        for name in ('baseline_revision', 'storage_revision', 'key_revision'):
            _integer(getattr(self, name))
        if self.scope.asset != self.policy.scope or self.expected_integrity.scope != self.scope:
            raise ValueError('Baseline scope mismatch')
        if not self.policy.effective_at <= self.effective_at or self.expected_integrity.observed_at > self.effective_at:
            raise ValueError('Baseline chronology mismatch')


class ProtectionOutcome(str, Enum):
    MATCH_REPORTED = 'MATCH_REPORTED'
    INDICATORS_PRESENT = 'INDICATORS_PRESENT'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class ProtectionFinding(str, Enum):
    REFERENCES_MATCH = 'REFERENCES_MATCH'
    MISSING_BASELINE = 'MISSING_BASELINE'
    MISSING_REFERENCE = 'MISSING_REFERENCE'
    SOURCE_UNAVAILABLE = 'SOURCE_UNAVAILABLE'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    BASELINE_REVISION_MISMATCH = 'BASELINE_REVISION_MISMATCH'
    SCOPE_MISMATCH = 'SCOPE_MISMATCH'
    INVENTORY_UNRESOLVED = 'INVENTORY_UNRESOLVED'
    STORAGE_REFERENCE_CONFLICT = 'STORAGE_REFERENCE_CONFLICT'
    FUTURE_REFERENCE = 'FUTURE_REFERENCE'
    BASELINE_NOT_EFFECTIVE = 'BASELINE_NOT_EFFECTIVE'
    STALE_PROTECTION = 'STALE_PROTECTION'
    STALE_INTEGRITY = 'STALE_INTEGRITY'
    PROTECTION_UNKNOWN = 'PROTECTION_UNKNOWN'
    PROTECTION_ABSENT_REPORTED = 'PROTECTION_ABSENT_REPORTED'
    PROFILE_UNKNOWN = 'PROFILE_UNKNOWN'
    PROFILE_MISMATCH = 'PROFILE_MISMATCH'
    KEY_UNKNOWN = 'KEY_UNKNOWN'
    KEY_STALE = 'KEY_STALE'
    KEY_REFERENCE_MISMATCH = 'KEY_REFERENCE_MISMATCH'
    KEY_INACTIVE = 'KEY_INACTIVE'
    KEY_REVOKED = 'KEY_REVOKED'
    KEY_RETIRED = 'KEY_RETIRED'
    MANIFEST_MISMATCH = 'MANIFEST_MISMATCH'
    DIGEST_MISMATCH = 'DIGEST_MISMATCH'


_INDICATORS = frozenset((ProtectionFinding.PROTECTION_ABSENT_REPORTED,
    ProtectionFinding.PROFILE_MISMATCH, ProtectionFinding.KEY_REFERENCE_MISMATCH,
    ProtectionFinding.KEY_INACTIVE, ProtectionFinding.KEY_REVOKED,
    ProtectionFinding.KEY_RETIRED, ProtectionFinding.DIGEST_MISMATCH))
_UNCERTAIN = frozenset((ProtectionFinding.PROTECTION_UNKNOWN, ProtectionFinding.PROFILE_UNKNOWN,
    ProtectionFinding.KEY_UNKNOWN, ProtectionFinding.KEY_STALE,
    ProtectionFinding.STALE_PROTECTION, ProtectionFinding.STALE_INTEGRITY))


@dataclass(frozen=True, slots=True)
class DataProtectionAssessment(ReferenceBoundary):
    outcome: ProtectionOutcome
    findings: tuple[ProtectionFinding, ...]
    evaluated_at: datetime
    inventory_revision: int | None = None
    baseline_revision: int | None = None

    def __post_init__(self):
        _exact(self.outcome, ProtectionOutcome)
        _set(self, 'evaluated_at', _utc(self.evaluated_at))
        _exact(self.findings, tuple)
        if not self.findings or len(self.findings) > len(ProtectionFinding):
            raise ValueError('Invalid finding count')
        for f in self.findings:
            _exact(f, ProtectionFinding)
        if len(set(self.findings)) != len(self.findings):
            raise ValueError('Duplicate finding')
        paired = self.inventory_revision is not None and self.baseline_revision is not None
        if paired:
            _integer(self.inventory_revision)
            _integer(self.baseline_revision)
        elif self.inventory_revision is not None or self.baseline_revision is not None:
            raise ValueError('Partial revision reference')
        if self.outcome is ProtectionOutcome.MATCH_REPORTED:
            if not paired or self.findings != (ProtectionFinding.REFERENCES_MATCH,):
                raise ValueError('Invalid match result')
        elif self.outcome is ProtectionOutcome.INDICATORS_PRESENT:
            if not paired or not set(self.findings) & _INDICATORS or not set(self.findings) <= _INDICATORS | _UNCERTAIN:
                raise ValueError('Invalid indicator result')
        elif paired or ProtectionFinding.REFERENCES_MATCH in self.findings or set(self.findings) & _INDICATORS:
            raise ValueError('Nonmatching result exposes match references or indicators')
        if self.outcome is ProtectionOutcome.UNAVAILABLE and self.findings != (ProtectionFinding.SOURCE_UNAVAILABLE,):
            raise ValueError('Invalid unavailable result')


def assess_data_protection_reference(protection, integrity, baseline, inventory,
                                     expected_inventory_revision, expected_baseline_revision,
                                     evaluated_at, *, available=True):
    """Assess explicit report and baseline metadata; no proof of live protection."""
    evaluated_at = _utc(evaluated_at)
    O, F = ProtectionOutcome, ProtectionFinding

    def result(outcome, *findings, matched=False):
        return DataProtectionAssessment(outcome, tuple(findings), evaluated_at,
            expected_inventory_revision if matched else None,
            expected_baseline_revision if matched else None)

    try:
        _exact(available, bool)
        _integer(expected_inventory_revision)
        _integer(expected_baseline_revision)
        if not available:
            return result(O.UNAVAILABLE, F.SOURCE_UNAVAILABLE)
        if baseline is None:
            return result(O.UNKNOWN, F.MISSING_BASELINE)
        if protection is None or integrity is None or inventory is None:
            return result(O.UNKNOWN, F.MISSING_REFERENCE)
        baseline = _copy(baseline, ProtectionBaseline)
        protection = _copy(protection, ProtectionReference)
        integrity = _copy(integrity, IntegrityReference)
        inventory = _copy(inventory, DataInventory)
        if baseline.baseline_revision != expected_baseline_revision:
            return result(O.REJECTED, F.BASELINE_REVISION_MISMATCH)
        if protection.storage.scope != baseline.scope or integrity.scope != baseline.scope:
            return result(O.REJECTED, F.SCOPE_MISMATCH)
        if max(protection.observed_at, integrity.observed_at, baseline.effective_at) > evaluated_at:
            return result(O.REJECTED, F.FUTURE_REFERENCE)
        if min(protection.observed_at, integrity.observed_at) < baseline.effective_at:
            return result(O.REJECTED, F.BASELINE_NOT_EFFECTIVE)
        if (integrity.manifest_id, integrity.manifest_revision) != (baseline.expected_integrity.manifest_id, baseline.expected_integrity.manifest_revision):
            return result(O.REJECTED, F.MANIFEST_MISMATCH)
        resolution = resolve_data_copy_reference(inventory, baseline.scope,
            baseline.policy.classification_id, baseline.policy.classification_revision,
            baseline.storage_revision, expected_inventory_revision, evaluated_at)
        if resolution.outcome is not InventoryOutcome.REFERENCE_FOUND:
            return result(O.UNKNOWN, F.INVENTORY_UNRESOLVED)
        if resolution.storage != protection.storage:
            return result(O.REJECTED, F.STORAGE_REFERENCE_CONFLICT)
        findings = []
        if evaluated_at - protection.observed_at >= MAX_REFERENCE_AGE:
            findings.append(F.STALE_PROTECTION)
        else:
            if protection.protection is ReportedState.UNKNOWN:
                findings.append(F.PROTECTION_UNKNOWN)
            elif protection.protection is ReportedState.ABSENT_REPORTED:
                findings.append(F.PROTECTION_ABSENT_REPORTED)
            if protection.profile_reference is None:
                findings.append(F.PROFILE_UNKNOWN)
            elif protection.profile_reference != baseline.profile_reference:
                findings.append(F.PROFILE_MISMATCH)
            key = protection.key
            if key is None:
                findings.append(F.KEY_UNKNOWN)
            elif evaluated_at - key.observed_at >= MAX_REFERENCE_AGE:
                findings.append(F.KEY_STALE)
            else:
                if (key.key_issuer_reference, key.key_id, key.key_revision) != (baseline.key_issuer_reference, baseline.key_id, baseline.key_revision):
                    findings.append(F.KEY_REFERENCE_MISMATCH)
                lifecycle_findings = {KeyLifecycle.UNKNOWN: F.KEY_UNKNOWN,
                    KeyLifecycle.INACTIVE: F.KEY_INACTIVE, KeyLifecycle.REVOKED: F.KEY_REVOKED,
                    KeyLifecycle.RETIRED: F.KEY_RETIRED}
                if key.lifecycle in lifecycle_findings:
                    findings.append(lifecycle_findings[key.lifecycle])
        if evaluated_at - integrity.observed_at >= MAX_REFERENCE_AGE:
            findings.append(F.STALE_INTEGRITY)
        elif integrity.reported_sha256 != baseline.expected_integrity.reported_sha256:
            findings.append(F.DIGEST_MISMATCH)
        if set(findings) & _INDICATORS:
            return result(O.INDICATORS_PRESENT, *findings, matched=True)
        if findings:
            return result(O.UNKNOWN, *findings)
        return result(O.MATCH_REPORTED, F.REFERENCES_MATCH, matched=True)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(O.REJECTED, F.INVALID_REFERENCE)
