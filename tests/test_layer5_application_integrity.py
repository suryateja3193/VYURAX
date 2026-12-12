from dataclasses import fields, replace, FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest
from backend.app.models import layer5_application_models as M
from backend.app.core import layer5_application_inventory as I
from backend.app.core import layer5_application_integrity as G

NOW = datetime(2026,12,12,tzinfo=timezone.utc)
OLD = NOW-timedelta(days=1)
T0 = NOW-timedelta(seconds=10)
O,R,F = G.IntegrityOutcome,G.IntegrityReason,G.IntegrityIndicator


def setup():
    a=M.ApplicationReference(M.ApplicationKey('issuer-1','app-1'),M.ApplicationKind.API_SERVICE,M.ApplicationLifecycle.ACTIVE,1,T0)
    d=M.DeploymentReference(M.DeploymentScope(a.key,1,'dep-1',1),M.ApplicationLifecycle.ACTIVE,'v1',T0)
    s=I.ApplicationInventory(1,T0,(a,),(d,))
    c=M.ConfigurationReference(d.scope,'config-1',1,'a'*64,NOW)
    p=M.DependencyReference(d.scope,'manifest-1',1,'package-1','1.0','b'*64,NOW)
    report=G.IntegritySnapshot(d.scope,'v1',NOW,c,'manifest-1',1,(p,))
    baseline=replace(report,observed_at=OLD,configuration=replace(c,observed_at=OLD),dependencies=(replace(p,observed_at=OLD),))
    return dict(report=report,baseline=baseline,inventory=s,expected_inventory_revision=1,evaluated_at=NOW)


def run(data=None,**changes):
    data=setup() if data is None else data
    result=G.assess_application_integrity(**{**data,**changes})
    for f in fields(M.ReferenceBoundary):
        assert getattr(result,f.name) is f.default
    for name in ('configuration_bytes_verified','dependency_bytes_verified','inventory_completeness_authenticated','vulnerability_absence_established','exploitability_established','compromise_confirmed','remediation_authorized'):
        assert getattr(result,name) is False
    return result


def check(result,outcome,reason=R.REFERENCE_ONLY,findings=(),compared=0,vulns=0):
    assert result.outcome is outcome and result.reason is reason
    assert {x.indicator:x.count for x in result.findings}==dict(findings)
    assert result.compared_dependencies==compared and result.reported_vulnerabilities==vulns


def test_match_historical_baseline():
    data=setup(); check(run(data),O.MATCH_REPORTED,compared=1)
    assert data['baseline'].observed_at==OLD


def test_empty_manifest_is_not_missing():
    data=setup(); check(run(data,report=replace(data['report'],dependencies=()),baseline=replace(data['baseline'],dependencies=())),O.MATCH_REPORTED)


@pytest.mark.parametrize('field,value,indicator',[('manifest_id','config-2',F.CONFIGURATION_MANIFEST_MISMATCH),('configuration_revision',2,F.CONFIGURATION_REVISION_MISMATCH),('reported_sha256','c'*64,F.CONFIGURATION_DIGEST_MISMATCH)])
def test_configuration_difference(field,value,indicator):
    data=setup(); r=data['report']; r=replace(r,configuration=replace(r.configuration,**{field:value}))
    check(run(data,report=r),O.INDICATORS_PRESENT,findings=((indicator,1),),compared=1)


@pytest.mark.parametrize('field,value,indicator',[('dependency_manifest_id','manifest-2',F.DEPENDENCY_MANIFEST_MISMATCH),('dependency_manifest_revision',2,F.DEPENDENCY_REVISION_MISMATCH)])
def test_manifest_difference(field,value,indicator):
    data=setup(); r=data['report']; p=replace(r.dependencies[0],**{field.removeprefix('dependency_'):value})
    check(run(data,report=replace(r,dependencies=(p,),**{field:value})),O.INDICATORS_PRESENT,findings=((indicator,1),),compared=1)


@pytest.mark.parametrize('field,value,indicator',[('version','2.0',F.DEPENDENCY_VERSION_MISMATCH),('reported_sha256','c'*64,F.DEPENDENCY_DIGEST_MISMATCH)])
def test_dependency_difference(field,value,indicator):
    data=setup(); r=data['report']; p=replace(r.dependencies[0],**{field:value})
    check(run(data,report=replace(r,dependencies=(p,))),O.INDICATORS_PRESENT,findings=((indicator,1),),compared=1)


@pytest.mark.parametrize('mode,expected,compared',[('missing',((F.DEPENDENCY_MISSING,1),),0),('unexpected',((F.DEPENDENCY_UNEXPECTED,1),),1),('substituted',((F.DEPENDENCY_MISSING,1),(F.DEPENDENCY_UNEXPECTED,1)),0)])
def test_dependency_membership(mode,expected,compared):
    data=setup(); r=data['report']; p=r.dependencies[0]; other=replace(p,dependency_id='package-2')
    deps={'missing':(),'unexpected':(p,other),'substituted':(other,)}[mode]
    check(run(data,report=replace(r,dependencies=deps)),O.INDICATORS_PRESENT,findings=expected,compared=compared)


@pytest.mark.parametrize('count',[1,2,3])
def test_reported_vulnerabilities(count):
    data=setup(); r=data['report']; vulns=tuple(M.VulnerabilityReference(r.dependencies[0],f'vuln-{n}','source-1',NOW) for n in range(count))
    check(run(data,report=replace(r,vulnerabilities=vulns)),O.INDICATORS_PRESENT,findings=((F.VULNERABILITY_REPORTED,count),),compared=1,vulns=count)


def test_multiple_discrepancies():
    data=setup(); r=data['report']; p=replace(r.dependencies[0],version='2.0',reported_sha256='d'*64)
    r=replace(r,configuration=replace(r.configuration,reported_sha256='c'*64),dependencies=(p,),vulnerabilities=(M.VulnerabilityReference(p,'vuln-1','source-1',NOW),))
    check(run(data,report=r),O.INDICATORS_PRESENT,findings=((F.CONFIGURATION_DIGEST_MISMATCH,1),(F.DEPENDENCY_VERSION_MISMATCH,1),(F.DEPENDENCY_DIGEST_MISMATCH,1),(F.VULNERABILITY_REPORTED,1)),compared=1,vulns=1)


@pytest.mark.parametrize('mode,outcome,reason',[('no-report',O.UNAVAILABLE,R.REPORT_UNAVAILABLE),('no-baseline',O.UNKNOWN,R.BASELINE_UNKNOWN),('baseline-config',O.UNKNOWN,R.BASELINE_UNKNOWN),('baseline-deps',O.UNKNOWN,R.BASELINE_UNKNOWN),('report-config',O.UNKNOWN,R.INCOMPLETE_REPORT),('report-deps',O.UNKNOWN,R.INCOMPLETE_REPORT),('invalid-report',O.REJECTED,R.INVALID_REFERENCE),('invalid-baseline',O.REJECTED,R.INVALID_REFERENCE),('invalid-inventory',O.REJECTED,R.INVALID_REFERENCE),('inventory-revision',O.REJECTED,R.INVENTORY_CONFLICT),('inventory-future',O.REJECTED,R.TIME_CONFLICT),('inventory-stale',O.UNKNOWN,R.STALE_REFERENCE),('unknown-app',O.UNKNOWN,R.INVENTORY_UNKNOWN),('unknown-dep',O.UNKNOWN,R.INVENTORY_UNKNOWN),('inactive',O.REJECTED,R.INVENTORY_CONFLICT),('unknown-state',O.UNKNOWN,R.INVENTORY_UNKNOWN),('release',O.REJECTED,R.SCOPE_MISMATCH),('baseline-release',O.REJECTED,R.SCOPE_MISMATCH),('baseline-future',O.REJECTED,R.TIME_CONFLICT),('report-future',O.REJECTED,R.TIME_CONFLICT),('report-before-deployment',O.REJECTED,R.TIME_CONFLICT),('report-revision',O.REJECTED,R.INVENTORY_CONFLICT),('baseline-vulnerability',O.REJECTED,R.INVALID_REFERENCE)])
def test_assessment_fail_closed(mode,outcome,reason):
    data=setup(); r=data['report']; b=data['baseline']; s=data['inventory']; a=s.applications[0]; d=s.deployments[0]
    if mode=='no-report': data['report']=None
    elif mode=='no-baseline': data['baseline']=None
    elif mode=='baseline-config': data['baseline']=replace(b,configuration=None)
    elif mode=='baseline-deps': data['baseline']=replace(b,dependencies=None)
    elif mode=='report-config': data['report']=replace(r,configuration=None)
    elif mode=='report-deps': data['report']=replace(r,dependencies=None)
    elif mode.startswith('invalid-'): data[mode.split('-')[1]]=object()
    elif mode=='inventory-revision': data['expected_inventory_revision']=2
    elif mode=='inventory-future': data['inventory']=replace(s,observed_at=NOW+timedelta(seconds=1))
    elif mode=='inventory-stale': data['inventory']=I.ApplicationInventory(1,OLD,(replace(a,observed_at=OLD),),(replace(d,observed_at=OLD),))
    elif mode=='unknown-app': data['inventory']=replace(s,applications=(),deployments=())
    elif mode=='unknown-dep': data['inventory']=replace(s,deployments=())
    elif mode in ('inactive','unknown-state'): data['inventory']=replace(s,deployments=(replace(d,lifecycle=M.ApplicationLifecycle.INACTIVE if mode=='inactive' else M.ApplicationLifecycle.UNKNOWN),))
    elif mode=='release': data['report']=replace(r,release_version='v2')
    elif mode=='baseline-release': data['baseline']=replace(b,release_version='v2')
    elif mode=='baseline-future': data['baseline']=replace(b,observed_at=NOW+timedelta(seconds=1))
    elif mode=='report-future': data['report']=replace(r,observed_at=NOW+timedelta(seconds=1))
    elif mode=='report-before-deployment': data['report']=b
    elif mode=='report-revision': data['report']=replace(r,scope=replace(r.scope,deployment_revision=2),configuration=None,dependencies=None)
    elif mode=='baseline-vulnerability': data['baseline']=replace(b,vulnerabilities=(M.VulnerabilityReference(b.dependencies[0],'vuln-1','source-1',OLD),))
    check(run(data),outcome,reason)


@pytest.mark.parametrize('age',[299,300,301])
def test_freshness_boundary(age):
    data=setup(); r=data['report']; s=data['inventory']; at=NOW-timedelta(seconds=age)
    data['inventory']=I.ApplicationInventory(1,NOW,(replace(s.applications[0],observed_at=at),),(replace(s.deployments[0],observed_at=at),))
    data['report']=replace(r,configuration=replace(r.configuration,observed_at=at))
    check(run(data),O.MATCH_REPORTED if age<300 else O.UNKNOWN,R.REFERENCE_ONLY if age<300 else R.STALE_REFERENCE,compared=1 if age<300 else 0)


@pytest.mark.parametrize('mode',['duplicate-dep','list-dep','wrong-dep','dep-scope','dep-manifest','dep-revision','dep-future','config-scope','config-future','duplicate-vuln','list-vuln','wrong-vuln','vuln-version','vuln-digest','vuln-id','vuln-time','vuln-no-deps','vuln-authority','config-authority','dep-authority','scope-authority','invalid-time','invalid-release','invalid-manifest','invalid-revision'])
def test_snapshot_rejection(mode):
    r=setup()['report']; p=r.dependencies[0]; v=M.VulnerabilityReference(p,'vuln-1','source-1',NOW); changes={}
    scope=replace(r.scope,deployment_id='other'); future=NOW+timedelta(seconds=1)
    if mode=='duplicate-dep': changes['dependencies']=(p,p)
    elif mode=='list-dep': changes['dependencies']=[p]
    elif mode=='wrong-dep': changes['dependencies']=(object(),)
    elif mode=='dep-scope': changes['dependencies']=(replace(p,scope=scope),)
    elif mode=='dep-manifest': changes['dependencies']=(replace(p,manifest_id='other'),)
    elif mode=='dep-revision': changes['dependencies']=(replace(p,manifest_revision=2),)
    elif mode=='dep-future': changes['dependencies']=(replace(p,observed_at=future),)
    elif mode=='config-scope': changes['configuration']=replace(r.configuration,scope=scope)
    elif mode=='config-future': changes['configuration']=replace(r.configuration,observed_at=future)
    elif mode=='duplicate-vuln': changes['vulnerabilities']=(v,v)
    elif mode=='list-vuln': changes['vulnerabilities']=[v]
    elif mode=='wrong-vuln': changes['vulnerabilities']=(object(),)
    elif mode in ('vuln-version','vuln-digest','vuln-id'):
        f,val={'vuln-version':('version','2.0'),'vuln-digest':('reported_sha256','c'*64),'vuln-id':('dependency_id','other')}[mode]
        changes['vulnerabilities']=(replace(v,dependency=replace(p,**{f:val})),)
    elif mode=='vuln-time': changes['vulnerabilities']=(replace(v,observed_at=future),)
    elif mode=='vuln-no-deps': changes.update(dependencies=None,vulnerabilities=(v,))
    elif mode=='vuln-authority': object.__setattr__(v,'exploitability_established',True);changes['vulnerabilities']=(v,)
    elif mode=='config-authority': object.__setattr__(r.configuration,'operationally_authorized',True)
    elif mode=='dep-authority': object.__setattr__(p,'operationally_authorized',True)
    elif mode=='scope-authority': object.__setattr__(r.scope,'operationally_authorized',True)
    elif mode=='invalid-time': changes['observed_at']=datetime(2026,12,12)
    elif mode=='invalid-release': changes['release_version']='bad/version'
    elif mode=='invalid-manifest': changes['dependency_manifest_id']='bad/id'
    elif mode=='invalid-revision': changes['dependency_manifest_revision']=True
    with pytest.raises((TypeError,ValueError)):
        replace(r,**changes)


@pytest.mark.parametrize('attr',['MAX_DEPENDENCIES','MAX_VULNERABILITIES'])
def test_capacity(monkeypatch,attr):
    r=setup()['report']; v=M.VulnerabilityReference(r.dependencies[0],'vuln-1','source-1',NOW)
    monkeypatch.setattr(G,attr,0)
    with pytest.raises(ValueError): replace(r,vulnerabilities=(v,))


def test_immutable_detached_order():
    r=setup()['report']; p=r.dependencies[0]; q=replace(p,dependency_id='another'); v=M.VulnerabilityReference(p,'vuln-1','source-1',NOW)
    s=replace(r,dependencies=(p,q),vulnerabilities=(v,)); assert s.dependencies[0].dependency_id=='another'
    assert s.dependencies[1] is not p and s.vulnerabilities[0] is not v
    object.__setattr__(p,'version','changed'); assert s.dependencies[1].version=='1.0' and s.vulnerabilities[0].dependency.version=='1.0'
    with pytest.raises(FrozenInstanceError): s.release_version='v2'


@pytest.mark.parametrize('field,value',[('operationally_authorized',True),('dependencies',[]),('observed_at',None),('dependency_manifest_revision',True)])
def test_mutated_report_revalidation(field,value):
    data=setup(); object.__setattr__(data['report'],field,value); check(run(data),O.REJECTED,R.INVALID_REFERENCE)


@pytest.mark.parametrize('bad',[0,True,1.0,None,M.MAX_REVISION+1])
def test_invalid_evaluation_revision(bad):
    with pytest.raises(ValueError): run(expected_inventory_revision=bad)


@pytest.mark.parametrize('bad',[None,datetime(2026,12,12),'2026-12-12'])
def test_invalid_evaluation_time(bad):
    with pytest.raises(ValueError): run(evaluated_at=bad)


@pytest.mark.parametrize('mode',['bad-reason','missing-finding','duplicate-finding','count-mismatch','unknown-count','wrong-finding','bad-count','wrong-outcome'])
def test_result_invariant(mode):
    f=G.IntegrityFinding(F.VULNERABILITY_REPORTED,1); args=dict(outcome=O.INDICATORS_PRESENT,reason=R.REFERENCE_ONLY,inventory_revision=1,evaluated_at=NOW,findings=(f,),reported_vulnerabilities=1)
    if mode=='bad-reason': args['reason']=R.INVALID_REFERENCE
    elif mode=='missing-finding': args['findings']=()
    elif mode=='duplicate-finding': args['findings']=(f,f)
    elif mode=='count-mismatch': args['reported_vulnerabilities']=2
    elif mode=='unknown-count': args.update(outcome=O.UNKNOWN,reason=R.BASELINE_UNKNOWN,findings=())
    elif mode=='wrong-finding': args['findings']=(object(),)
    elif mode=='bad-count': args['compared_dependencies']=True
    elif mode=='wrong-outcome': args['outcome']='INDICATORS_PRESENT'
    with pytest.raises((TypeError,ValueError)): G.ApplicationIntegrityAssessment(**args)
