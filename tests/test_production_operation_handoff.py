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

from backend.app.core.production_operation_handoff import prepare_review, review_operation
from backend.app.core.production_authorization_reference import ReferenceApproval


def case():
    rows=registry(); groups=tuple(fixture(layers,rows)[1:] for layers in ((1,2),(3,4,5),(6,7,8)))
    return rows,groups

@pytest.mark.parametrize('operation',['ASLFR','CADR','ACRR'])
def test_review_only(operation):
    rows,groups=case(); d=prepare_review(operation,rows,groups,150)
    assert isinstance(d,str) and len(d)==64
    a=(ReferenceApproval('a',d,100,200),ReferenceApproval('b',d,100,200))
    assert review_operation(operation,rows,groups,a,frozenset(('a','b')),150,False)=='REFERENCE_REVIEW_COMPLETE_NO_EXECUTION_AUTHORITY'

@pytest.mark.parametrize('fault',['stop','unknown_stop','missing_group','missing_report','wrong_operation','foreign_approval','expired'])
def test_rejected(fault):
    rows,groups=case(); op='ASLFR'; d=prepare_review(op,rows,groups,150)
    a=(ReferenceApproval('a',d,100,200),ReferenceApproval('b',d,100,200)); stop=False; now=150
    if fault=='stop': stop=True
    elif fault=='unknown_stop': stop=None
    elif fault=='missing_group': groups=groups[:2]
    elif fault=='missing_report': groups=((groups[0][0][:-1],groups[0][1]),)+groups[1:]
    elif fault=='wrong_operation': op='CADR'
    elif fault=='foreign_approval': a=(a[0],replace(a[1],action_digest='0'*64))
    elif fault=='expired': now=200
    assert review_operation(op,rows,groups,a,frozenset(('a','b')),now,stop).startswith('WITHHELD_')
