import pytest
from backend.app.core.ai_privacy import project_telemetry, PrivacyProjection
from backend.app.core.ai_telemetry import BoundTelemetry
from test_ai_telemetry import norm, row

KEY=bytes(range(32))


def test_project_no_raw_identity_or_digest():
    original=norm(row())
    projected=project_telemetry(original,KEY).telemetry.request
    assert projected.request_id.startswith('req:') and len(projected.request_id)==68
    ref=projected.evidence[0]
    assert ref.reference_id.startswith('ev:') and len(ref.reference_id)==67
    assert ref.evidence_digest != original.request.evidence[0].evidence_digest
    assert (ref.layer,ref.kind,ref.state,ref.observed_at)==(original.request.evidence[0].layer,original.request.evidence[0].kind,original.request.evidence[0].state,original.request.evidence[0].observed_at)
    assert projected.task is original.request.task
    assert 'event-1' not in repr(projected) and 'review-1' not in repr(projected)


def test_key_domain_and_stability():
    a=norm(row())
    assert project_telemetry(a,KEY)==project_telemetry(a,KEY)
    assert project_telemetry(a,KEY)!=project_telemetry(a,bytes(reversed(KEY)))


@pytest.mark.parametrize('key', [None,'x'*32,b'',b'x'*32,b'x'*31,b'x'*33,bytearray(range(32))])
def test_invalid_key(key):
    with pytest.raises(ValueError):
        project_telemetry(norm(row()),key)


def test_unprojected_rejected():
    with pytest.raises(ValueError):
        PrivacyProjection(norm(row()))


def test_revalidate_binding():
    a=norm(row())
    object.__setattr__(a,'metadata_sha256','0'*64)
    with pytest.raises(ValueError):
        project_telemetry(a,KEY)


def test_multi_reference_stable():
    a=project_telemetry(norm(row(),row(reference_id='event-2')),KEY).telemetry.request
    assert len({r.reference_id for r in a.evidence})==2
    assert tuple(sorted(r.reference_id for r in a.evidence))==tuple(r.reference_id for r in a.evidence)
