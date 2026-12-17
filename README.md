# NEAT

NEAT certifies source-chain observations with a committee of Lyquor nodes and delivers the certified messages to destination contracts. This repository contains the implementation and the experimental results used in the paper.

## Repository layout

- [Benchmark](benchmarks/neat/README.md) — transfer sampling, certification, delivery and measurement.
- [NEAT Lyquid](ldk/lyquid-examples/neat-benchmark/) — observation rules and committee operations.
- [Lyquor platform](platform/) — node, execution engine, sequencing, storage and inter-node communication.
- [Development kit](ldk/) and [toolchain](toolchain/) — guest runtime, deployment tools and chain adapters.
- [Evaluation results](results/) — overall performance, reconfiguration and fault experiments.

## Build

Use Rust 1.98.1 with the `wasm32-unknown-unknown` target. Native dependencies include a C/C++ compiler, CMake, libclang and pkg-config. Install Foundry for EVM contracts.

```sh
rustup target add wasm32-unknown-unknown --toolchain 1.98.1
cargo +1.98.1 build --locked --release -p lyquor-node --bin lyquor -p shaker --bin shaker
(cd ldk && cargo build --locked --release -p bartender -p neat-benchmark)
forge build --root benchmarks/neat
```

The benchmark requires a configured deployment for live measurements. The saved results can be inspected offline.
