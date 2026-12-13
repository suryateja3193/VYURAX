# Comparative hypotheses and baseline protocol

## Predeclared research questions

| ID | Candidate versus comparator | Primary outcome | Null hypothesis |
|---|---|---|---|
| H1 | Dual-formation reference vs matched single-formation reference | fraction of correctly completed synthetic recovery scenarios | no improvement |
| H2 | Full reference vs equivalent deterministic reference without rotation where meaningful | recovery completion and adverse state changes | no improvement |
| H3 | Bounded local statistical review vs deterministic reference | labelled evidence review rank quality | no improvement |
| H4 | AI-assisted vs deterministic reference under the same input workload | added latency and peak memory | no difference |
| H5 | Complete versus component-ablated reference | throughput and tail latency | no difference |

These are hypotheses, not measured results. A comparator is an experimental configuration to implement or validate in later steps, not an assertion about current deployment or third-party products. Baselines must use equivalent semantics and clearly defined differences. If an ablation cannot preserve matching functionality, report it as a different capability and do not claim a fair speedup.

## Comparison rules

Use identical versioned input fixtures, ground truth, event counts, seeds, resource limits, timing boundaries and success definitions. Hold resource budget constant where practical; otherwise disclose additional components and memory and provide both fixed-budget and fixed-configuration comparisons. Separate reference models, controlled runtime and production claims. Compare the local statistical provider only offline, using held-out synthetic labels or independently reviewed eligible labelled data. Never treat a review-order score as a probability of compromise. Do not use training data as independent test data.

Record hypotheses, primary metrics, sample plan, run order, exclusions, expected failures, applicable comparisons and uncertainty method before looking at outcomes. Use randomized blocked or alternating order, warm-up excluded consistently, paired runs by workload and seed, repeated trials and retained raw records. No post hoc removal of unfavorable results. Mark invalid runs with reason, preserve them, and report counts. Report all predeclared comparisons including null, negative or inconclusive results; multiple comparisons require explicit treatment.

## Scope and limitations

No specific external product comparison or literature conclusion is established here. External research, if later included, must identify source, version, retrieval date, comparable functionality and measurement boundaries. No unapproved installations, public network experiments, real incident replay or operational execution are permitted. Numerical pass thresholds and sample sizes will be frozen in the experiment protocol before measurement; later deviations must be recorded, not retroactively concealed.
