# NEAT transfer benchmark

The benchmark samples successful native transfers from finalized blocks on Ethereum, Arbitrum, Avalanche, Base, BSC and Solana. Each selected destination receives the same source sample. Committee members independently check the source transaction before certifying it.

## Inspect the experiment

Run from the repository root with Python 3.11 or later. The plan lists all 30 directed chain pairs without submitting transactions.

```sh
python3 -m pip install -r benchmarks/neat/requirements.txt
python3 benchmarks/neat/benchmark.py plan
```

## Measure delivery

A live run requires deployed contracts, an active committee, RPC endpoints and funded submitters. Generate a configuration for each deployed direction with `scripts/prepare.py config` in this directory. Combine configurations for one source under a JSON `lanes` array. The following example uses two configured routes and submits destination transactions that can incur fees.

```sh
python3 benchmarks/neat/benchmark.py run --config base.json \
  --source base --targets bsc solana --messages 100 --workers 10 \
  --output target/neat-base
```

The finalized-snapshot runner starts its batch clock after sampling and preflight. Delivery latency includes queueing, source checks, certification, submission and observation of destination acceptance. It excludes the earlier wait for source finality. Each destination records samples and transaction evidence. The batch summary reports whether all selected routes completed.

See [archived results](../../results/) for the measurement definitions and data of each paper experiment.
