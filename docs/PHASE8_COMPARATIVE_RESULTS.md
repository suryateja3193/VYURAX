# Phase 8 comparative research results

Controlled offline synthetic contract measurements; not a production benchmark. Throughput is measured attempts per second (paired attempts for provider comparisons). Median p95 is the median of individual trial p95 values. Workloads differ in scope and must not be ranked as equivalent products.

| Step | Workload | Trials | Correct attempts | Median throughput/s | Median trial p95 (ms) |
|---:|---|---:|---:|---:|---:|
| 8 | deterministic advisory baseline | 15 | 2520 | 54170.412 | 0.024429 |
| 9 | pipeline | 15 | 8400 | 1655.858 | 0.786638 |
| 10 | pipeline | 15 | 8400 | 1702.726 | 0.705849 |
| 11 | reference | 3 | 5040 | 59440.985 | 0.019122 |
| 11 | pipeline | 3 | 5040 | 1581.568 | 0.838498 |
| 12 | fixed load 1 threads | 3 | 1680 | 1144.426 | 1.228392 |
| 12 | fixed load 2 threads | 3 | 1680 | 1097.666 | 1.781056 |
| 12 | fixed load 4 threads | 3 | 1680 | 999.550 | 15.444201 |
| 12 | bounded sustained load | 1 | 5096 | 1011.783 | 15.394779 |
| 13 | aslfr | 15 | 4200 | 1485.608 | 0.719770 |
| 14 | cadr | 15 | 4200 | 1012.569 | 1.214662 |
| 15 | acrr | 15 | 4200 | 1156.864 | 1.171573 |
| 16 | topology | 15 | 3675 | 30054.867 | 0.054067 |
| 17 | paired-providers | 15 | 4200 | 630.257 | 2.054935 |
| 18 | review-classification | 15 | 4200 | 614.534 | 2.164998 |
| 19 | structured-boundaries | 15 | 4200 | 2728.831 | 0.647239 |
| 20 | offline-ablation | 15 | 12600 | 2792.987 | 0.695311 |

## Repeated paired comparison

The original Step 17 and two fresh process sessions reuse three seeds and the same synthetic preference. Repeated trials within one VM are not independent deployments. No population confidence interval or significance claim is made.

| Session | Trials | Reference p95 median (ms) | Local model p95 median (ms) | Reference top-1 | Local top-1 |
|---|---:|---:|---:|---:|---:|
| original Step 17 | 15 | 0.883603 | 1.054571 | 250/600 | 600/600 |
| repeated session 1 | 15 | 1.077620 | 1.192358 | 250/600 | 600/600 |
| repeated session 2 | 15 | 1.088871 | 1.203209 | 250/600 | 600/600 |

## Interpretation and engineering recommendations

- Compare like-for-like requests and retain per-trial dispersion; do not treat repeated requests as independent incidents.
- Profile normalization, privacy projection and validation; preserve all safeguards during optimization.
- Evaluate process-based parallelism separately before changing deployment concurrency.
- Evaluate authenticated, independently labeled held-out incident data before claiming real detection accuracy or AI superiority.
- Measure actual failover, rotation, remediation and availability under isolated authorized workloads before claiming resilience improvement.
- Assess OS-level network isolation, resource exhaustion, deployment hardening, and independent security review in Phase 9 only after authorization.

## Limitations

Synthetic labels express contract expectations, not attack ground truth. Ranking preference follows the synthetic training design. Reference timings are not operational recovery or packet-processing times. CPU/RSS observations are process-level and VM-specific. Short sustained-load tests do not establish long-term stability. No external baseline product, actual availability improvement, real incident detection accuracy, or operational execution authorization has been established. The test fixture chronology correction in Step 19 is recorded separately; production validation was unchanged.
