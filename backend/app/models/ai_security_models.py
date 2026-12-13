"""Bounded, immutable AI advisory references; no execution or provenance authority."""
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
import re

MAX_EVIDENCE = 64
MAX_AGE = timedelta(seconds=300)


def exact(value, kind):
    if type(value) is not kind:
        raise ValueError('Invalid reference type')


def identifier(value):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value):
        raise ValueError('Invalid identifier')


def digest_reference(value):
    if type(value) is not str or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise ValueError('Invalid digest reference')


def utc(value):
    if type(value) is not datetime or value.tzinfo is not timezone.utc:
        raise ValueError('UTC timestamp required')


class EvidenceState(Enum):
    REPORTED = 'reported'
    MISSING = 'missing'
    STALE = 'stale'
    CONFLICTING = 'conflicting'
    UNTRUSTED = 'untrusted'
    UNAVAILABLE = 'unavailable'
    UNKNOWN = 'unknown'


class EvidenceKind(Enum):
    SECURITY_EVENT = 'security_event'
    HEALTH = 'health'
    POLICY = 'policy'
    INTEGRITY = 'integrity'
    OWNERSHIP = 'ownership'


class AnalysisTask(Enum):
    CORRELATION = 'correlation'
    PRIORITIZATION = 'prioritization'
    THREAT_CONTEXT = 'threat_context'
    INCIDENT_SUMMARY = 'incident_summary'
    DEFENSIVE_RECOMMENDATION = 'defensive_recommendation'
    ASLFR_REVIEW = 'aslfr_review'
    CADR_REVIEW = 'cadr_review'
    ACRR_REVIEW = 'acrr_review'


class AdvisoryOutcome(Enum):
    REVIEW_REQUIRED = 'review_required'
    NO_INDICATOR_REPORTED = 'no_indicator_reported'
    UNKNOWN = 'unknown'
    UNAVAILABLE = 'unavailable'
    REJECTED = 'rejected'


class RiskLevel(Enum):
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'
    UNKNOWN = 'unknown'


@dataclass(frozen=True, slots=True)
class EvidenceReference:
    reference_id: str
    layer: int
    kind: EvidenceKind
    state: EvidenceState
    observed_at: datetime
    evidence_digest: str

    def __post_init__(self):
        identifier(self.reference_id)
        if type(self.layer) is not int or not 1 <= self.layer <= 8:
            raise ValueError('Invalid layer')
        exact(self.kind, EvidenceKind)
        exact(self.state, EvidenceState)
        utc(self.observed_at)
        digest_reference(self.evidence_digest)


def detached_evidence(value):
    exact(value, EvidenceReference)
    return EvidenceReference(value.reference_id, value.layer, value.kind, value.state,
                             value.observed_at, value.evidence_digest)


@dataclass(frozen=True, slots=True)
class AnalysisRequest:
    request_id: str
    task: AnalysisTask
    evaluated_at: datetime
    evidence: tuple[EvidenceReference, ...]

    def __post_init__(self):
        identifier(self.request_id)
        exact(self.task, AnalysisTask)
        utc(self.evaluated_at)
        if type(self.evidence) is not tuple or not 1 <= len(self.evidence) <= MAX_EVIDENCE:
            raise ValueError('Invalid evidence count')
        refs = tuple(detached_evidence(ref) for ref in self.evidence)
        if len({ref.reference_id for ref in refs}) != len(refs):
            raise ValueError('Duplicate evidence identity')
        if any(ref.observed_at > self.evaluated_at for ref in refs):
            raise ValueError('Future evidence')
        if any(ref.state is EvidenceState.REPORTED and self.evaluated_at-ref.observed_at > MAX_AGE for ref in refs):
            raise ValueError('Reported evidence is stale')
        object.__setattr__(self, 'evidence', refs)


def detached_request(value):
    exact(value, AnalysisRequest)
    return AnalysisRequest(value.request_id, value.task, value.evaluated_at, value.evidence)


@dataclass(frozen=True, slots=True)
class AdvisoryReference:
    request_id: str
    outcome: AdvisoryOutcome
    risk: RiskLevel
    evidence_ids: tuple[str, ...] = ()
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)

    def __post_init__(self):
        identifier(self.request_id)
        exact(self.outcome, AdvisoryOutcome)
        exact(self.risk, RiskLevel)
        if type(self.evidence_ids) is not tuple or len(self.evidence_ids) > MAX_EVIDENCE:
            raise ValueError('Invalid evidence identities')
        for ref in self.evidence_ids:
            identifier(ref)
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError('Duplicate evidence identity')
        if self.outcome is AdvisoryOutcome.REVIEW_REQUIRED:
            if not self.evidence_ids:
                raise ValueError('Review requires evidence references')
        elif self.risk is not RiskLevel.UNKNOWN:
            raise ValueError('Non-review outcome requires unknown risk')
        if self.outcome in (AdvisoryOutcome.UNKNOWN, AdvisoryOutcome.UNAVAILABLE, AdvisoryOutcome.REJECTED) and self.evidence_ids:
            raise ValueError('Inconclusive result cannot assert evidence support')


def detached_advisory(value):
    exact(value, AdvisoryReference)
    if (value.reference_only is not True or value.human_review_required is not True
            or value.operational_execution_authorized is not False or value.source_provenance_authenticated is not False):
        raise ValueError('Invalid advisory boundary')
    return AdvisoryReference(value.request_id, value.outcome, value.risk, value.evidence_ids)
