"""Read-only backup and restoration exercise reference assessment."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer8_critical_asset_models import (
    AssetScope, ReferenceBoundary, detached, identifier, revision, utc, fresh,
    exact, digest_reference,
)
from backend.app.core.layer8_continuity import assess_continuity, ContinuityState


class BackupState(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    REPORTED_NOT_READY = 'REPORTED_NOT_READY'
    UNKNOWN = 'UNKNOWN'
    REJECTED = 'REJECTED'


class ExerciseState(str, Enum):
    PASSED_REPORTED = 'PASSED_REPORTED'
    FAILED_REPORTED = 'FAILED_REPORTED'
    UNKNOWN = 'UNKNOWN'


@dataclass(frozen=True, slots=True)
class BackupReference(ReferenceBoundary):
    scope: AssetScope
    backup_reference: str
    backup_revision: int
    snapshot_at: datetime
    digest: str
    observed_at: datetime
    isolated_copy_reported: bool

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.backup_reference)
        revision(self.backup_revision)
        digest_reference(self.digest)
        utc(self.snapshot_at)
        utc(self.observed_at)
        exact(self.isolated_copy_reported, bool)
        if self.snapshot_at > self.observed_at:
            raise ValueError('Snapshot timestamp inconsistent')


@dataclass(frozen=True, slots=True)
class RestorationExercise(ReferenceBoundary):
    scope: AssetScope
    backup_reference: str
    backup_revision: int
    backup_digest: str
    restored_digest: str
    started_at: datetime
    completed_at: datetime
    observed_at: datetime
    state: ExerciseState
    isolated_exercise_reported: bool

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.backup_reference)
        revision(self.backup_revision)
        digest_reference(self.backup_digest)
        digest_reference(self.restored_digest)
        for value in (self.started_at, self.completed_at, self.observed_at):
            utc(value)
        exact(self.state, ExerciseState)
        exact(self.isolated_exercise_reported, bool)
        if not self.started_at <= self.completed_at <= self.observed_at:
            raise ValueError('Exercise timestamp inconsistent')


@dataclass(frozen=True, slots=True)
class BackupAssessment(ReferenceBoundary):
    state: BackupState

    def __post_init__(self):
        exact(self.state, BackupState)


def assess_backup_readiness(inventory, scope, objective, estimate, expected_plan_reference,
                            expected_plan_revision, boundaries, backup, exercise,
                            expected_backup_reference, expected_backup_revision, now):
    try:
        scope = detached(scope, AssetScope)
        identifier(expected_backup_reference)
        revision(expected_backup_revision)
        utc(now)
        continuity = assess_continuity(inventory, scope, objective, estimate,
                                       expected_plan_reference, expected_plan_revision, boundaries, now)
        if continuity.state is ContinuityState.REJECTED:
            return BackupAssessment(BackupState.REJECTED)
        if backup is None or exercise is None:
            return BackupAssessment(BackupState.UNKNOWN)
        backup = detached(backup, BackupReference)
        exercise = detached(exercise, RestorationExercise)
        if (backup.scope != scope or exercise.scope != scope
                or backup.backup_reference != expected_backup_reference
                or exercise.backup_reference != expected_backup_reference
                or backup.backup_revision != expected_backup_revision
                or exercise.backup_revision != expected_backup_revision
                or exercise.backup_digest != backup.digest
                or backup.snapshot_at > exercise.started_at
                or backup.observed_at > now or exercise.observed_at > now):
            return BackupAssessment(BackupState.REJECTED)
        if (not fresh(backup.observed_at, now) or not fresh(exercise.observed_at, now)
                or not fresh(exercise.completed_at, now) or exercise.state is ExerciseState.UNKNOWN
                or continuity.state is ContinuityState.UNKNOWN):
            return BackupAssessment(BackupState.UNKNOWN)
        if (continuity.state is ContinuityState.REPORTED_EXCEEDS_OBJECTIVES
                or not backup.isolated_copy_reported or not exercise.isolated_exercise_reported
                or exercise.state is ExerciseState.FAILED_REPORTED or exercise.restored_digest != backup.digest
                or (exercise.completed_at-exercise.started_at).total_seconds() > objective.maximum_outage_seconds
                or (now-backup.snapshot_at).total_seconds() > objective.maximum_data_loss_seconds):
            return BackupAssessment(BackupState.REPORTED_NOT_READY)
        return BackupAssessment(BackupState.REVIEWABLE_REFERENCE)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return BackupAssessment(BackupState.REJECTED)
