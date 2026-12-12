from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer8_continuity import fixture, NOW
from backend.app.core.layer8_backup_readiness import (
    BackupReference, RestorationExercise, ExerciseState, BackupState, assess_backup_readiness,
)


def backup_fixture():
    f=fixture(); scope=f['scope']
    f.update(backup=BackupReference(scope,'backup',1,NOW-timedelta(seconds=90),'a'*64,NOW,True),
             exercise=RestorationExercise(scope,'backup',1,'a'*64,'a'*64,NOW-timedelta(seconds=60),NOW,NOW,
                                          ExerciseState.PASSED_REPORTED,True),
             expected_backup_reference='backup',expected_backup_revision=1)
    return f


def test_reviewable():
    result=assess_backup_readiness(**backup_fixture())
    assert result.state is BackupState.REVIEWABLE_REFERENCE
    assert result.reference_only and result.human_review_required and not result.recovery_executed
    assert not result.operational_execution_authorized and not result.source_provenance_authenticated


@pytest.mark.parametrize('field,value,state', [('isolated_copy_reported',False,BackupState.REPORTED_NOT_READY),
    ('backup_revision',2,BackupState.REJECTED),('backup_reference','other',BackupState.REJECTED),
    ('digest','b'*64,BackupState.REJECTED),('snapshot_at',NOW-timedelta(seconds=121),BackupState.REPORTED_NOT_READY),
    ('snapshot_at',NOW-timedelta(seconds=30),BackupState.REJECTED),('observed_at',NOW+timedelta(seconds=1),BackupState.REJECTED)])
def test_backup_reference(field,value,state):
    f=backup_fixture(); f['backup']=replace(f['backup'],**{field:value}); assert assess_backup_readiness(**f).state is state


@pytest.mark.parametrize('field,value,state', [('state',ExerciseState.FAILED_REPORTED,BackupState.REPORTED_NOT_READY),
    ('state',ExerciseState.UNKNOWN,BackupState.UNKNOWN),('restored_digest','b'*64,BackupState.REPORTED_NOT_READY),
    ('isolated_exercise_reported',False,BackupState.REPORTED_NOT_READY),('backup_revision',2,BackupState.REJECTED),
    ('backup_reference','other',BackupState.REJECTED),('started_at',NOW-timedelta(seconds=61),BackupState.REPORTED_NOT_READY),
    ('observed_at',NOW+timedelta(seconds=1),BackupState.REJECTED)])
def test_exercise_reference(field,value,state):
    f=backup_fixture(); f['exercise']=replace(f['exercise'],**{field:value}); assert assess_backup_readiness(**f).state is state


@pytest.mark.parametrize('name,value,state', [('backup',None,BackupState.UNKNOWN),('exercise',None,BackupState.UNKNOWN),
    ('objective',None,BackupState.UNKNOWN),('expected_backup_revision',True,BackupState.REJECTED),
    ('expected_backup_reference','wrong',BackupState.REJECTED)])
def test_missing_mismatch(name,value,state):
    f=backup_fixture(); f[name]=value; assert assess_backup_readiness(**f).state is state


def test_stale_backup():
    f=backup_fixture(); f['backup']=replace(f['backup'],snapshot_at=NOW-timedelta(seconds=400),observed_at=NOW-timedelta(seconds=301))
    assert assess_backup_readiness(**f).state is BackupState.UNKNOWN


def test_old_exercise():
    f=backup_fixture(); f['backup']=replace(f['backup'],snapshot_at=NOW-timedelta(seconds=400))
    f['exercise']=replace(f['exercise'],started_at=NOW-timedelta(seconds=350),completed_at=NOW-timedelta(seconds=301))
    assert assess_backup_readiness(**f).state is BackupState.UNKNOWN


def test_continuity_exceeds():
    f=backup_fixture(); f['estimate']=replace(f['estimate'],estimated_outage_seconds=61)
    assert assess_backup_readiness(**f).state is BackupState.REPORTED_NOT_READY


def test_invalid_flag():
    with pytest.raises(ValueError): replace(backup_fixture()['backup'],isolated_copy_reported=1)


def test_tampered_boundary():
    f=backup_fixture(); object.__setattr__(f['exercise'],'recovery_executed',True)
    assert assess_backup_readiness(**f).state is BackupState.REJECTED
