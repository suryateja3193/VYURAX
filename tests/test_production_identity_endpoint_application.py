from dataclasses import replace
import pytest
from backend.app.core.production_ingestion_reference import ReferenceEvent, event_tag
from backend.app.core.production_layer_integration import LayerReport, report_digest, snapshot_digest


def registry():
    rows=[]
    for layer in range(1,9):
        for formation in ('primary','secondary'):
            p=f'L{layer}-{formation.upper()}'
            rows.extend(((p+'-ACTIVE',layer,formation,'reference','active','healthy',None,1,0),(p+'-STANDBY',layer,formation,'reference','standby','healthy',p+'-ACTIVE',1,0)))
    return tuple(rows)


def fixture(layers,rows=None):
    rows=registry() if rows is None else rows
    td=snapshot_digest(rows); keys={}; reports=[]
    for layer in layers:
        for i,formation in enumerate(('primary','secondary')):
            source=f'L{layer}-{formation}'
            # Public deterministic synthetic keys, never operational secrets.
            key=bytes([layer*2+i])*32; keys[source]=key
            e=ReferenceEvent(source,'fixture',100,report_digest(layer,formation,1,'reported_consistent',td))
            reports.append(LayerReport(layer,formation,1,'reported_consistent',e,event_tag(e,key)))
    return rows,tuple(reports),keys

from backend.app.core.production_identity_endpoint_application import review_identity_endpoint_application as review

LAYERS=(3, 4, 5)


def test_complete():
    rows,reports,keys=fixture(LAYERS)
    r=review(rows,reports,keys,150)
    assert r.outcome=='REFERENCE_REVIEW_COMPLETE' and r.layers==LAYERS and len(r.evidence_digest)==64
    assert r.reference_only and not r.operational_execution_authorized

@pytest.mark.parametrize('case',['missing','duplicate','wrong_layer','invalid_tag','unknown_source','stale','foreign_topology','invalid_revision','unhealthy'])
def test_withholds(case):
    rows,reports,keys=fixture(LAYERS); now=150
    if case=='missing': reports=reports[:-1]
    elif case=='duplicate': reports=reports[:-1]+(reports[0],)
    elif case=='wrong_layer': reports=(replace(reports[0],layer=9),)+reports[1:]
    elif case=='invalid_tag': reports=(replace(reports[0],tag='0'*64),)+reports[1:]
    elif case=='unknown_source': keys=dict(keys); keys.pop(reports[0].event.source)
    elif case=='stale': now=401
    elif case=='foreign_topology': rows=(rows[0][:-1]+(1,),)+rows[1:]
    elif case=='invalid_revision': reports=(replace(reports[0],policy_revision=True),)+reports[1:]
    elif case=='unhealthy':
        rows=tuple(r[:5]+('degraded',)+r[6:] if r[1]==LAYERS[0] else r for r in rows)
        rows,reports,keys=fixture(LAYERS,rows)
    r=review(rows,reports,keys,now)
    assert r.outcome=='WITHHELD_EVIDENCE' and not r.operational_execution_authorized and not r.evidence_digest
