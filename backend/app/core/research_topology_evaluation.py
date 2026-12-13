"""Topology consistency reference probes, not recovery or availability measurement."""
from random import Random
from time import perf_counter_ns, process_time_ns
from backend.app.core.cross_layer_topology import assess_topology, TopologyState
from backend.app.core.research_defense_review import summarize
from backend.app.core.research_dataset import SEEDS

def registry():
    rows=[]
    for layer in range(1,9):
        for formation in ('primary','secondary'):
            prefix=f'L{layer}-{formation.upper()}'
            rows.extend(((prefix+'-ACTIVE',layer,formation,'reference','active','healthy',None,1,0),(prefix+'-STANDBY',layer,formation,'reference','standby','healthy',prefix+'-ACTIVE',1,0)))
    return tuple(rows)

def topology_cases(seed):
    if type(seed) is not int or seed not in SEEDS:
        raise ValueError('invalid seed')
    rows=registry(); result=[('complete',rows,TopologyState.CONSISTENT_REFERENCE,16)]
    for i in range(0,32,2):
        result.append((f'missing-{i}',rows[:i]+rows[i+1:],TopologyState.INCOMPLETE,15))
        a,b=list(rows[i]),list(rows[i+1]); a[4],a[6],b[4],b[6]='standby',b[0],'active',None
        result.append((f'role-reversal-{i}',rows[:i]+(tuple(a),tuple(b))+rows[i+2:],TopologyState.CONSISTENT_REFERENCE,16))
        b=list(rows[i+1]); b[6]=rows[(i+2)%32][0]
        result.append((f'foreign-pair-{i}',rows[:i+1]+(tuple(b),)+rows[i+2:],TopologyState.CONFLICTING,0))
    Random(seed).shuffle(result)
    return tuple(result)

def topology_attempt(case):
    name,rows,expected,pairs=case
    start=perf_counter_ns()
    r=assess_topology(rows)
    elapsed=perf_counter_ns()-start
    correct=(r.state is expected and r.consistent_pairs==pairs and r.reference_only and r.human_review_required and not r.operational_health_verified and not r.production_readiness_established and not r.operational_execution_authorized)
    return dict(identity=name,elapsed_ns=elapsed,correct=correct,operational_execution_authorized=r.operational_execution_authorized)

def topology_trial(seed,passes):
    if type(passes) is not int or not 1<=passes<=20:
        raise ValueError('invalid passes')
    cases=topology_cases(seed)
    for case in cases: topology_attempt(case)
    start=perf_counter_ns(); cpu=process_time_ns()
    attempts=[topology_attempt(c) for _ in range(passes) for c in cases]
    return dict(mode='topology',seed=seed,passes=passes,**summarize(attempts,perf_counter_ns()-start,process_time_ns()-cpu))
