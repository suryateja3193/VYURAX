# VYURAX Layer 2 Architecture

## 1. Scope and Classification

Phase 5, Major Step 2: Network Segmentation Architecture and Security Design.

Classification: controlled research prototype architecture. This document defines intended capabilities, not operationally deployed security controls.

The architecture preserves the existing 32 logical components, eight defensive layers, two formations and four Layer 2 component identities.

No production readiness, live policy enforcement, laboratory isolation, or operational recovery is established by this design.

## 2. Component Architecture

| Component identity | Formation | Initial role |
|---|---|---|
| L2-PRIMARY-ACTIVE | PRIMARY | ACTIVE |
| L2-PRIMARY-STANDBY | PRIMARY | STANDBY |
| L2-SECONDARY-ACTIVE | SECONDARY | ACTIVE |
| L2-SECONDARY-STANDBY | SECONDARY | STANDBY |

Component identifiers remain immutable. Current roles may change through independently validated recovery operations. Identifier suffixes do not establish current roles.

Primary formation: Chakravyuham, clockwise logical coordination.

Secondary formation: Chakrashakata, anticlockwise logical coordination.

Both formations retain independent ownership.

## 3. Engineering Requirements

| Requirement | Description | Major steps |
|---|---|---|
| L2-REQ-01 | Preserve the existing 32-component deployment | 2, 4, 14 |
| L2-REQ-02 | Maintain four dedicated Layer 2 component identities | 2, 4, 13, 14 |
| L2-REQ-03 | Maintain independent formation ownership | 2, 4, 10, 11, 12 |
| L2-REQ-04 | Establish explicit security-zone definitions | 2, 4 |
| L2-REQ-05 | Validate inter-zone communication policies | 2, 7, 14 |
| L2-REQ-06 | Support controlled network topology observations | 4, 6, 13 |
| L2-REQ-07 | Support network security-tool health assessment | 5, 13, 14 |
| L2-REQ-08 | Process bounded network telemetry | 6, 8, 14 |
| L2-REQ-09 | Identify segmentation-policy violation evidence | 7, 8, 9 |
| L2-REQ-10 | Support lateral movement evidence classification | 8, 9, 14 |
| L2-REQ-11 | Introduce centralized security alert management | 9, 13, 14 |
| L2-REQ-12 | Integrate Layer 2 ASLFR safeguards | 10, 14 |
| L2-REQ-13 | Integrate Layer 2 CADR safeguards | 11, 14 |
| L2-REQ-14 | Integrate Layer 2 ACRR safeguards | 12, 14 |
| L2-REQ-15 | Preserve durable security-event processing | 9, 10, 11, 12, 14 |
| L2-REQ-16 | Extend read-only monitoring | 13, 14 |
| L2-REQ-17 | Prevent unauthorized network execution | 2, 3, 5, 6, 7, 14 |
| L2-REQ-18 | Preserve Layer 1 and demonstration functionality | 1, 10, 11, 12, 13, 14, 15 |
| L2-REQ-19 | Establish reproducible engineering validation | 1, 14, 15 |
| L2-REQ-20 | Maintain controlled release and GitHub synchronization | 15 |

## 4. Mandatory Security Boundaries

- **B01:** Preserve original Layer 1 implementation
- **B02:** Preserve existing demonstration application
- **B03:** Keep permanent runtime database outside laboratory scope
- **B04:** Use independent laboratory credentials and data stores
- **B05:** Prohibit cross-layer component replacement
- **B06:** Prohibit cross-formation component replacement
- **B07:** Require verified standby eligibility
- **B08:** Require explicit operation ownership
- **B09:** Treat unknown or stale evidence as insufficient
- **B10:** Separate suspected compromise from confirmed compromise
- **B11:** Do not initiate recovery from an unverified alert alone
- **B12:** Preserve authenticated and idempotent event handling
- **B13:** Do not grant execution authority through monitoring
- **B14:** Default to no operational network execution
- **B15:** Require separate authorization for laboratory provisioning
- **B16:** Exclude existing host interfaces from laboratory mutation
- **B17:** Do not assume previous isolation survives a reboot
- **B18:** Do not install packages without reviewed necessity
- **B19:** Do not escalate privileges during software preparation
- **B20:** Do not perform live sensor execution without authorization
- **B21:** Do not mutate firewall rules without authorization
- **B22:** Do not enable network forwarding without authorization
- **B23:** Do not restore trust based solely on simulated remediation
- **B24:** Preserve accepted evidence and unique execution logs
- **B25:** Require regression validation before source acceptance
- **B26:** Require manual staged-source review before Git commit
- **B27:** Do not use force push
- **B28:** Verify actual remote synchronization after Git push
- **B29:** Do not claim production readiness from laboratory tests
- **B30:** Keep Layers 3-8 and AI implementation outside Phase 5

## 5. Architectural Invariants

- **I01:** Preserve exactly 32 logical component identities
- **I02:** Preserve exactly four Layer 2 component identities
- **I03:** Preserve two components per Layer 2 formation
- **I04:** Do not change permanent component identifiers
- **I05:** Distinguish current roles from identifier suffixes
- **I06:** Prohibit cross-layer replacement
- **I07:** Prohibit cross-formation replacement
- **I08:** Require eligible verified standby before promotion
- **I09:** Require durable operation ownership
- **I10:** Reject conflicting operation ownership
- **I11:** Do not infer trust from the standby role
- **I12:** Do not infer compromise solely from an alert
- **I13:** Do not infer execution authority from observations
- **I14:** Keep monitoring interfaces read-only
- **I15:** Preserve original Layer 1 and demonstration behavior
- **I16:** Keep permanent runtime data outside laboratory operations

## 6. Security-Zone Architecture

| Zone identity | Zone name | Restriction |
|---|---|---|
| L2-PRIMARY-Z01 | INGRESS_DMZ | RESTRICTED |
| L2-PRIMARY-Z02 | USER_ACCESS | RESTRICTED |
| L2-PRIMARY-Z03 | APPLICATION_SERVICES | RESTRICTED |
| L2-PRIMARY-Z04 | PROTECTED_RESOURCES | HIGH_RESTRICTION |
| L2-PRIMARY-Z05 | MANAGEMENT | PRIVILEGED |
| L2-PRIMARY-Z06 | QUARANTINE | ISOLATED |
| L2-SECONDARY-Z01 | INGRESS_DMZ | RESTRICTED |
| L2-SECONDARY-Z02 | USER_ACCESS | RESTRICTED |
| L2-SECONDARY-Z03 | APPLICATION_SERVICES | RESTRICTED |
| L2-SECONDARY-Z04 | PROTECTED_RESOURCES | HIGH_RESTRICTION |
| L2-SECONDARY-Z05 | MANAGEMENT | PRIVILEGED |
| L2-SECONDARY-Z06 | QUARANTINE | ISOLATED |

The 12 security zones are logical network resource identities, not additional defensive components.

All 144 directed zone pairs default to DENY, including intra-zone pairs.

There are 72 same-formation pairs, 72 cross-formation pairs and 44 quarantine-related pairs. Quarantine pairs overlap the formation classifications.

No operational allow policy is installed.

## 7. Trust Boundaries

- **TB01:** Network location does not establish trust
- **TB02:** Every zone has immutable identity and formation ownership
- **TB03:** Inter-zone communication defaults to deny
- **TB04:** Intra-zone communication does not imply unconditional trust
- **TB05:** Cross-formation network communication defaults to deny
- **TB06:** Authenticated event exchange does not authorize network access
- **TB07:** Unknown zone membership prevents authorization
- **TB08:** Ambiguous zone membership prevents authorization
- **TB09:** Stale topology evidence cannot establish authorization
- **TB10:** Quarantine membership does not establish restored trust
- **TB11:** Management access requires explicit authorization
- **TB12:** Protected-resource access requires explicit authorization
- **TB13:** Zone transitions require validated policy and ownership
- **TB14:** Unverified alerts cannot directly authorize isolation
- **TB15:** Recovery does not permit cross-formation resource ownership
- **TB16:** Logical component health does not prove network-path safety
- **TB17:** Monitoring provides observations without execution authority
- **TB18:** Laboratory authorization cannot modify host network interfaces
- **TB19:** Policy evaluation remains separate from network execution
- **TB20:** Missing operational evidence must remain explicitly unknown

## 8. Zone Membership Contract

- `membership_id`
- `resource_id`
- `formation`
- `zone_id`
- `component_id`
- `binding_reference`
- `policy_revision`
- `observed_at`
- `evidence_reference`
- `verification_state`
- `membership_generation`
- `execution_authorized`

Membership is not permission to communicate. Unknown, stale or conflicting evidence cannot establish authorization.

## 9. Technology Selection

| Technology | Selection | Responsibility |
|---|---|---|
| Linux network namespaces | SELECTED | Laboratory network isolation |
| Virtual Ethernet interfaces | SELECTED | Controlled laboratory connectivity |
| Linux bridges | CONDITIONAL | Zone connectivity where required |
| nftables | SELECTED | Segmentation policy enforcement |
| iproute2 | SELECTED | Topology management and observation |
| Suricata | SELECTED | Network security telemetry |
| Linux tc | CONDITIONAL | Traffic-control capabilities |
| tcpdump | CONDITIONAL | Controlled diagnostic evidence |
| TShark | CONDITIONAL | Offline packet evidence analysis |
| iptables | NOT_PRIMARY | Compatibility assessment |
| ipset | DEFERRED | Standalone address-set management |
| conntrack | DEFERRED | Connection-state diagnostics |

Technology selection reflects recorded binary availability and kernel configuration, not validated operational capability.

Linux bridges and traffic control remain conditional. The absence of ipset and conntrack command-line utilities does not currently require installation.

## 10. Laboratory Isolation Requirements

- **ISO01:** Laboratory resources must have explicit identities
- **ISO02:** Existing host interfaces must remain protected
- **ISO03:** No attachment to a physical host network interface
- **ISO04:** No laboratory bridge attachment to the host uplink
- **ISO05:** No unapproved external routing
- **ISO06:** No unapproved forwarding changes
- **ISO07:** No implicit IPv6 connectivity
- **ISO08:** No implicit inter-formation network connectivity
- **ISO09:** No implicit communication between security zones
- **ISO10:** Quarantine resources must retain isolation boundaries
- **ISO11:** Laboratory and permanent runtime data must remain separate
- **ISO12:** Laboratory credentials must remain separate
- **ISO13:** Network execution requires separate authorization
- **ISO14:** Operational bindings require current evidence
- **ISO15:** Isolation must be revalidated after relevant environment changes
- **ISO16:** Resource cleanup must preserve unrelated host resources
- **ISO17:** Observation failure must not imply healthy operation
- **ISO18:** Laboratory acceptance must include negative connectivity checks

## 11. Provisioning Readiness Gates

- **G01:** Explicit laboratory provisioning authorization
- **G02:** Current host and namespace inventory
- **G03:** Reviewed privilege boundaries
- **G04:** Collision-free resource identity allocation
- **G05:** Reviewed network address allocation
- **G06:** Independent laboratory storage and credentials
- **G07:** Verified isolation before tool execution
- **G08:** Controlled rollback and resource ownership
- **G09:** Positive and negative connectivity validation
- **G10:** Final laboratory security acceptance

Physical namespace allocation, interface allocation and network addressing remain deferred. Existing host interfaces are excluded from laboratory mutation.

## 12. Topology Observation Contract

- `topology_id`
- `topology_revision`
- `formation`
- `zone_id`
- `resource_id`
- `resource_type`
- `component_binding`
- `namespace_reference`
- `interface_reference`
- `network_address_reference`
- `policy_reference`
- `ownership_reference`
- `observation_reference`
- `observed_at`
- `verification_state`
- `execution_authorized`

Topology observation does not grant execution authority.

## 13. Segmentation Policy Requirements

- **PR01:** Default to deny without an explicit allow policy
- **PR02:** Require known source and destination zone identities
- **PR03:** Require attributable source resource identity
- **PR04:** Require attributable destination resource identity
- **PR05:** Require matching formation ownership
- **PR06:** Require verified zone membership
- **PR07:** Require current topology revision
- **PR08:** Require current policy revision
- **PR09:** Require bounded protocol and service scope
- **PR10:** Require a valid authorization reference
- **PR11:** Reject expired policy authorization
- **PR12:** Reject disabled allow policies
- **PR13:** Reject ambiguous or conflicting policy decisions
- **PR14:** Reject stale or conflicting membership evidence
- **PR15:** Reject unknown or insufficient evidence
- **PR16:** Preserve quarantine restrictions
- **PR17:** Preserve management access restrictions
- **PR18:** Preserve protected-resource access restrictions
- **PR19:** Require explicit intra-zone authorization
- **PR20:** Keep cross-formation communication denied by default
- **PR21:** Preserve authenticated security-event exchange
- **PR22:** Separate policy evaluation from operational execution
- **PR23:** Retain attributable policy decision evidence
- **PR24:** Require independent execution-boundary validation

## 14. Policy Authorization Contract

- `policy_id`
- `policy_revision`
- `formation`
- `source_zone`
- `destination_zone`
- `source_resource_scope`
- `destination_resource_scope`
- `protocol`
- `service_scope`
- `direction`
- `decision`
- `authorization_reference`
- `valid_from`
- `valid_until`
- `evidence_requirements`
- `enabled`

## 15. Policy Evaluation

| Decision | Meaning |
|---|---|
| ALLOW | Explicit policy conditions satisfied |
| DENY | Communication prohibited |
| INDETERMINATE | Evidence insufficient; no permission |

Default decision: DENY. Explicit denial takes precedence in the reference design. ALLOW is not independent operational execution authority.

Evaluation contract fields:

- `evaluation_id`
- `policy_id`
- `policy_revision`
- `topology_revision`
- `formation`
- `source_zone`
- `destination_zone`
- `source_resource`
- `destination_resource`
- `protocol`
- `service_scope`
- `direction`
- `membership_reference`
- `evidence_reference`
- `authorization_reference`
- `evaluated_at`
- `decision`
- `reason_codes`

## 16. Traffic-Control Architecture

- **TC01:** Use explicit laboratory resource identities
- **TC02:** Bind traffic-control policies to known resources
- **TC03:** Validate traffic-control policy revision
- **TC04:** Validate resource and formation ownership
- **TC05:** Require bounded rate and service parameters
- **TC06:** Reject invalid or unsupported parameter combinations
- **TC07:** Do not modify existing host interfaces
- **TC08:** Separate traffic-control proposals from execution
- **TC09:** Require controlled rollback evidence
- **TC10:** Record before-and-after observations
- **TC11:** Treat unavailable observations as unknown
- **TC12:** Require separate operational authorization

Linux tc remains a conditional implementation technology. No live traffic-control configuration has been generated.

## 17. Independent Execution Boundary

- **EG01:** Explicit operational authorization
- **EG02:** Current verified laboratory isolation
- **EG03:** Known resource binding and ownership
- **EG04:** Current topology and policy revisions
- **EG05:** Verified component eligibility
- **EG06:** Valid operation ownership
- **EG07:** Supported execution adapter
- **EG08:** Validated rollback plan
- **EG09:** Protected host-resource exclusion
- **EG10:** Attributable execution evidence

All mandatory execution gates must be satisfied before an independently authorized adapter may act.

Current execution authority: NONE.

## 18. Threat Classification

- **LT01:** SEGMENTATION_POLICY_VIOLATION
- **LT02:** SUSPECTED_LATERAL_MOVEMENT
- **LT03:** UNAUTHORIZED_INTER_ZONE_ACCESS
- **LT04:** UNAUTHORIZED_MANAGEMENT_ACCESS
- **LT05:** UNAUTHORIZED_PROTECTED_RESOURCE_ACCESS
- **LT06:** QUARANTINE_BOUNDARY_VIOLATION
- **LT07:** CROSS_FORMATION_COMMUNICATION_VIOLATION
- **LT08:** UNEXPECTED_TOPOLOGY_CHANGE
- **LT09:** UNEXPECTED_FORWARDING_CONFIGURATION
- **LT10:** SEGMENTATION_POLICY_INTEGRITY_ANOMALY
- **LT11:** SECURITY_TOOL_HEALTH_DEGRADATION
- **LT12:** CONFLICTING_OR_INVALID_SECURITY_EVIDENCE

Threat evidence fields:

- `observation_id`
- `observed_at`
- `received_at`
- `formation`
- `layer_id`
- `component_id`
- `component_generation`
- `source_zone`
- `destination_zone`
- `source_resource`
- `destination_resource`
- `topology_revision`
- `policy_revision`
- `evidence_reference`
- `evidence_origin`
- `evidence_integrity`
- `classification`
- `severity`
- `confidence`
- `assessment_state`

Threat assessment states:

- UNKNOWN
- INSUFFICIENT_EVIDENCE
- SUSPECTED
- CORROBORATED
- CONFIRMED
- REJECTED

Evidence origins initially distinguish SYNTHETIC and SUPPLIED observations. Neither establishes operational trust automatically.

## 19. Centralized Alert Management

Initial implementation: Major Step 9.

Monitoring integration: Major Step 13.

The alert contract is intended for future extension across all eight layers. Initial implementation scope remains Layer 2.

Required alert fields:

- `alert_id`
- `observed_at`
- `formation`
- `layer_id`
- `component_id`
- `severity`
- `evidence_reference`
- `evidence_origin`
- `confidence`
- `assessment_state`
- `alert_status`
- `recovery_reference`
- `remediation_reference`
- `correlation_reference`

Severity categories:

- INFORMATIONAL
- LOW
- MEDIUM
- HIGH
- CRITICAL

Proposed lifecycle states:

- NEW
- UNDER_REVIEW
- ACKNOWLEDGED
- RESOLVED
- CLOSED

Required alert behaviors:

- Stable alert identity
- Attributable evidence references
- Formation and layer ownership
- Component-generation validation
- Duplicate observation handling
- Conflict detection for repeated identities
- Persistent alert lifecycle history
- Explicit severity and confidence
- Separate suspected and confirmed conditions
- Authenticated read-only monitoring

Alerts do not confirm compromise, authorize recovery, or restore trust by themselves.

Monitoring acknowledgement and external notification execution remain unauthorized.

## 20. Recovery Integration

### ACRR

Implementation major step: 12.

- Current fenced-component identity
- Durable remediation ownership
- Validated containment
- Preserved forensic evidence
- Verified remediation evidence
- Independent trust assessment
- Authorized reintegration decision

### ASLFR

Implementation major step: 10.

- Attributable failure evidence
- Current component generation
- Eligible same-layer standby
- Eligible same-formation standby
- Verified replacement configuration
- Durable recovery ownership
- Replacement verification and rollback

### CADR

Implementation major step: 11.

- Current segmentation policy revision
- Known strategy identity
- Matching layer and formation
- Verified strategy configuration
- Operation ownership
- Rotation rate safeguards
- Post-rotation verification and rollback

Mandatory recovery boundaries:

- **RB01:** An alert alone does not authorize recovery
- **RB02:** Suspected compromise is not confirmed compromise
- **RB03:** Component identity must be attributable
- **RB04:** Component generation must be current
- **RB05:** Formation ownership must be preserved
- **RB06:** Recovery must remain within Layer 2
- **RB07:** Standby eligibility requires independent verification
- **RB08:** Conflicting operation ownership blocks execution
- **RB09:** Stale evidence cannot authorize an operation
- **RB10:** Logical fencing does not prove physical isolation
- **RB11:** Policy rotation requires current policy evidence
- **RB12:** Policy rotation requires rollback safeguards
- **RB13:** Remediation requires validated containment evidence
- **RB14:** Trust restoration requires independent assessment
- **RB15:** Simulated remediation cannot establish operational trust
- **RB16:** Reintegration requires an authorized decision
- **RB17:** All sensitive operations require durable ownership
- **RB18:** Laboratory isolation requires current verification
- **RB19:** Monitoring cannot grant execution authority
- **RB20:** Missing verification must remain explicitly unknown

Existing ASLFR, CADR, ACRR and shared durable operation-ownership mechanisms are retained.

## 21. Event Processing and Persistence

Proposed event types:

- `L2_HEALTH_OBSERVATION`
- `L2_TOPOLOGY_OBSERVATION`
- `L2_POLICY_ASSESSMENT`
- `L2_THREAT_OBSERVATION`
- `L2_ALERT_CREATED`
- `L2_ALERT_UPDATED`
- `L2_RECOVERY_ASSESSMENT`
- `L2_ROTATION_ASSESSMENT`
- `L2_REMEDIATION_ASSESSMENT`

Proposed event fields:

- `event_id`
- `event_type`
- `observed_at`
- `formation`
- `layer_id`
- `component_id`
- `component_generation`
- `evidence_reference`
- `alert_reference`
- `policy_revision`
- `topology_revision`
- `correlation_reference`

Preserve authenticated event exchange, idempotency, durable ownership and restart consistency.

No database schema migration is authorized by this architecture.

## 22. Monitoring Architecture

Candidate endpoint: `GET /api/v1/monitoring/layer2`.

Authentication: existing X-API-Key security contract.

Candidate observation domains:

- TOPOLOGY
- ZONE_MEMBERSHIP
- SECURITY_TOOL_HEALTH
- NETWORK_TELEMETRY
- SEGMENTATION_POLICY
- TRAFFIC_CONTROL
- THREAT_ASSESSMENT
- SECURITY_ALERTS
- ASLFR
- CADR
- ACRR

Initial authority flags:

- `automatic_recovery_authorized`: `false`
- `automatic_remediation_authorized`: `false`
- `automatic_rotation_authorized`: `false`
- `evidence_authenticated`: `false`
- `firewall_mutation_authorized`: `false`
- `laboratory_isolation_verified`: `false`
- `network_provisioning_authorized`: `false`
- `operational_execution_authorized`: `false`
- `operational_status_verified`: `false`
- `reintegration_authorized`: `false`
- `sensor_execution_authorized`: `false`
- `traffic_control_mutation_authorized`: `false`
- `trust_restoration_authorized`: `false`

Monitoring remains read-only. Snapshots are best-effort, not necessarily atomic. Unavailable observations must remain explicitly unavailable.

## 23. Architectural Validation Evidence

| Validation | Accepted result |
|---|---:|
| Engineering requirements | 20/20 |
| Mandatory security boundaries | 30/30 |
| Major-step traceability | 15/15 |
| Security-zone identities | 12/12 |
| Default-deny communication pairs | 144/144 |
| Synthetic policy scenarios | 20/20 |
| Synthetic matrix checks | 144/144 |
| Synthetic integration scenarios | 25/25 |
| Cumulative synthetic design checks | 189/189 |

Synthetic checks validate simplified reference models only. They are not permanent regression tests, live network tests or independent security assessments.

## 24. Implementation Roadmap

| Major step | Planned implementation |
|---:|---|
| 3 | Isolated network segmentation laboratory |
| 4 | Network topology and security-zone management |
| 5 | Security-tool health monitoring |
| 6 | Network and segmentation telemetry |
| 7 | Segmentation policy and access enforcement |
| 8 | Threat and lateral movement classification |
| 9 | Security events and centralized alerts |
| 10 | ASLFR integration |
| 11 | CADR integration |
| 12 | ACRR integration |
| 13 | Runtime, API and SOC dashboard integration |
| 14 | End-to-end validation |
| 15 | Final acceptance and release |

## 25. Implementation Boundaries

- Layer 2 operational implementation remains pending.
- Laboratory provisioning requires separate authorization.
- No host network interface mutation is authorized.
- No live firewall or sensor execution is authorized.
- No new production readiness claim is established.
- Existing Layer 1 and demonstration behavior is preserved.
- Layers 3 through 8 and AI implementation remain out of scope.
