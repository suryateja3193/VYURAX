"""Controlled integration of reported evidence; no live enforcement or authority."""
import hashlib
import json
import hmac
from dataclasses import dataclass
from backend.app.core.cross_layer_topology import assess_topology, TopologyState
from backend.app.core.production_ingestion_reference import ReferenceIngress, ReferenceEvent

GROUPS=((1,2),(3,4,5),(6,7,8))
SCOPES=('external-perimeter','network-segmentation','identity-access','endpoint-workload','application','data-protection','privileged-infrastructure','critical-assets')
FORMATIONS=('primary','secondary')

@dataclass(frozen=True)
class LayerReport:
    layer: int
    formation: str
    policy_revision: int
    state: str
    event: ReferenceEvent
    tag: str

@dataclass(frozen=True)
class GroupReview:
    outcome: str
    layers: tuple
    evidence_digest: str = ''
    reference_only: bool = True
    operational_execution_authorized: bool = False


def _digest(value):
    return hashlib.sha256(json.dumps(value,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()


def snapshot_digest(rows):
    result=assess_topology(rows)
    if result.state is not TopologyState.CONSISTENT_REFERENCE or result.consistent_pairs!=16:
        raise ValueError('inconsistent reference registry')
    return _digest(sorted(rows,key=lambda r:r[0]))


def report_digest(layer,formation,revision,state,topology_digest):
    return _digest(['vyurax-layer-report-v1',layer,formation,SCOPES[layer-1],revision,state,topology_digest])


def review_group(layers,rows,reports,trusted_keys,now_epoch):
    if type(layers) is not tuple or layers not in GROUPS or any(type(x) is not int for x in layers):
        return GroupReview('WITHHELD_SCOPE',())
    withheld=GroupReview('WITHHELD_EVIDENCE',layers)
    try:
        topology_digest=snapshot_digest(rows)
        # Structural consistency does not imply health; require reported health/config only in scope.
        if any(r[1] in layers and (r[5]!='healthy' or r[7]!=1) for r in rows):
            return withheld
        wanted={(layer,formation) for layer in layers for formation in FORMATIONS}
        sources={f'L{layer}-{formation}' for layer,formation in wanted}
        if type(reports) is not tuple or len(reports)!=len(wanted) or type(trusted_keys) is not dict or set(trusted_keys)!=sources:
            return withheld
        ingress=ReferenceIngress(trusted_keys,maximum=len(wanted))
        seen=set(); accepted=[]
        for r in reports:
            if (type(r) is not LayerReport or type(r.layer) is not int or type(r.formation) is not str
                    or (r.layer,r.formation) not in wanted or (r.layer,r.formation) in seen
                    or type(r.policy_revision) is not int or not 1<=r.policy_revision<=2**63-1
                    or type(r.state) is not str or r.state!='reported_consistent' or type(r.event) is not ReferenceEvent):
                return withheld
            if r.event.source!=f'L{r.layer}-{r.formation}' or not hmac.compare_digest(r.event.payload_sha256,report_digest(r.layer,r.formation,r.policy_revision,r.state,topology_digest)):
                return withheld
            if ingress.ingest(r.event,r.tag,now_epoch)!='RECORDED_REFERENCE':
                return withheld
            seen.add((r.layer,r.formation))
            accepted.append([r.layer,r.formation,r.policy_revision,r.event.event_id,r.event.observed_epoch,r.event.payload_sha256])
        if seen!=wanted:
            return withheld
        return GroupReview('REFERENCE_REVIEW_COMPLETE',layers,_digest([topology_digest,sorted(accepted)]))
    except (TypeError,ValueError,AttributeError,IndexError,OverflowError):
        return withheld


def review_perimeter_network(rows,reports,trusted_keys,now_epoch):
    return review_group(GROUPS[0],rows,reports,trusted_keys,now_epoch)
