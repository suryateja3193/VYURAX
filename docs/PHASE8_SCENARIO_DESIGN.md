# Controlled scenario design and scope

## Initial registered experiment

The initial fixture scenario family is the typed deterministic advisory contract. Seven evidence states across eight logical layers define 56 requests per seed. The five blocked repetitions rotate three seed orders; two warm-up and three measured passes are fixed per trial. The acceptance criterion is zero incorrect or invalid advisory outputs, not faster timing. Workload labels are contract expectations, not observed incidents. This initial scenario establishes a repeatable reference workload for later measurement of advisory processing overhead. No ranking-accuracy or complete architecture comparison is implied.

## Subsequent scenario families

The following are design specifications, not executed scenarios or acceptance evidence. Freeze exact fixtures, inputs, trial counts, success criteria, measurement boundaries and applicable comparisons before running each later experiment.

| Family | Controlled input | Outcome and required invariant |
|---|---|---|
| Event processing | Versioned synthetic security events, repeated and conflicting identifiers | Correct acceptance/rejection, durable counts, no duplicate side effects |
| Recovery | Disposable fixture with an eligible or ineligible same-layer standby | Correct validated transition or refusal, no cross-scope mutation |
| Rotation | Fixture with valid or stale strategy generation and restricted ownership | Correct eligibility or refusal; preserve policy and generation invariants |
| Remediation | Prepared or conflicting synthetic journal and operation claims | Correct validated disposition; no unauthorized state transition |
| Dual formation | Equivalent scoped reference configuration and matched workload | Completion and scope isolation; disclose resource and capability differences |
| AI advice | Held-out synthetic review labels and typed incomplete or conflicting inputs | Ranking quality only with independent review labels; abstentions, guard failures and latency retained |

Use only existing authorized laboratory interfaces, immutable candidate copies and disposable databases. No live firewall action, network traffic, external targets, actual credentials or production database. If the required isolation, comparator semantics or ground truth cannot be established, stop or report the comparison unavailable. For architecture-level comparisons, synthetic reference results must be labeled separately from actual runtime measurements. This document does not establish network isolation or authorize any future live experiment.
