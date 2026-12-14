# Base → Solana W1

90 finalized transfers with valid T2, combined from three batches (72 + 7 + 11).
T2 P50: 5.635 s. T2 P95: 8.958 s. T2 starts at calibrated proposer entry
and ends at the original live observation of Solana confirmation.

- summary.json: pooled and per-batch statistics, including observation methods.
- samples.jsonl: verified rows with their batch labels and evidence references.
- evidence/: source receipt, target receipt and original confirmation observation for each row.
- provenance/: timing configuration, proposer clock probes and committee state for each contributing batch.
