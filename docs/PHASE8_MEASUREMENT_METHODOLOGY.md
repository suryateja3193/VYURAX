# Performance metrics and measurement methodology

## Units and boundaries

Use monotonic perf_counter_ns for elapsed measurements. Keep initialization, warm-up, processing, queue wait and end-to-end latency distinct. Throughput is successfully completed work divided by elapsed wall time, with attempts, failures, timeouts and dropped work reported separately. Report event counts, bytes and concurrency. Report p50/p95/p99 as nearest-rank quantiles, minimum, maximum and sample count; small samples cannot establish stable tail behavior. Do not use CPU time as wall time.

Record CPU time (user/system seconds), peak RSS and measurement scope (process vs worker tree), storage growth in bytes, and sampling frequency/limitations. Record available memory and CPU affinity. Do not confuse logical component count with physical network infrastructure. Record persistence/recovery success and state invariants separately from speed.

For independently labelled binary outcomes report TP, FP, TN, FN, precision, recall, false-positive rate, accuracy and F1. Undefined denominators are null, not zero or perfect performance. Abstentions and invalid inputs must be reported separately and coverage explicitly calculated; do not silently remove failures or label them benign. Evidence prioritization requires ranking metrics on held-out review-order labels, not security-risk calibration. No metric is interpreted as live detection accuracy absent appropriate labelled data.

Use paired comparisons only with matched workload, seed and run conditions. Store trial-level differences and uncertainty estimates, not just aggregate means. Define a smallest practically meaningful difference before experiments. The bounded pure helpers implement nearest-rank summary, throughput, binary classification and paired differences; they do not authenticate data, run experiments, estimate confidence intervals or establish causality. A maximum 100,000 samples per summary is enforced; larger experiments require versioned aggregation methods, not silent truncation.
