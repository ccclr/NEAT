# BSC → Solana W1
This directory contains the retained 100 successful measurements (20 + 64 + 16), merged from three runs on epoch 2.
Submission/certification worker limits were 100; this is not one uninterrupted 100-message run.
T2 is calibrated proposer entry to the original confirmed target notification, not evidence-query completion.

- T2 P50: 2.3069845765 s; P95: 2.7518498765 s.
- samples.jsonl: 100 unique verified samples.
- evidence/: original chain evidence for each retained message.
- provenance/: per-run configuration, committee and clock calibration.
- logs/: original node log lines within the three measurement windows.
- summary.json: statistics and limitations.

Old runs, preparation runs, and failed/cancelled sample files were removed at the user's request.
The two prebroadcast BlockhashNotFound interruptions remain disclosed in the summary; successful-only latency is not a failure-inclusive latency statistic.
Restart corruption remains unresolved. Source-router pool changes were not on the measured source RPC path.
