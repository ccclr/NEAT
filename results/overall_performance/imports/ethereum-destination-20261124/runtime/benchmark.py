#!/usr/bin/env python3
"""Build a directed chain-pair plan for the NEAT experiment."""

import argparse
import json
from dataclasses import asdict, dataclass
from itertools import permutations
from pathlib import Path
import subprocess


@dataclass(frozen=True)
class Chain:
    name: str
    family: str


CHAINS = (
    Chain("ethereum", "evm"),
    Chain("arbitrum", "evm"),
    Chain("avalanche", "evm"),
    Chain("solana", "svm"),
    Chain("base", "evm"),
    Chain("bsc", "evm"),
)
ALIASES = {"ava": "avalanche", "avax": "avalanche", "bnb": "bsc"}


def chain_name(value: str) -> str:
    name = value.strip().lower()
    name = ALIASES.get(name, name)
    if name not in {chain.name for chain in CHAINS}:
        raise argparse.ArgumentTypeError(f"unknown chain: {value}")
    return name


def build_plan(source: str | None = None, destination: str | None = None) -> list[dict[str, str]]:
    if source is not None:
        source = chain_name(source)
    if destination is not None:
        destination = chain_name(destination)
    if source is not None and source == destination:
        raise ValueError("source and destination must be different chains")
    return [
        {"source": start.name, "destination": end.name}
        for start, end in permutations(CHAINS, 2)
        if (source is None or source == start.name) and (destination is None or destination == end.name)
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("chains", help="list supported chain families")
    plan = commands.add_parser("plan", help="list directed pairs; does not execute transactions")
    plan.add_argument("--source", type=chain_name)
    plan.add_argument("--destination", type=chain_name)
    run = commands.add_parser("run", help="deliver finalized samples to selected chains")
    run.add_argument("--config", type=Path, required=True, help="JSON containing deployed lane configs")
    run.add_argument("--targets", nargs="+", required=True, help="chain names or all")
    run.add_argument("--source", type=chain_name, help="require this source in the manifest")
    run.add_argument("--messages", type=int, default=100)
    run.add_argument("--workers", type=int, default=10)
    run.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "run":
        import sys
        from runner import load_lanes
        document = json.loads(args.config.read_text())
        try:
            load_lanes(document, args.targets, args.source)
        except (ValueError, argparse.ArgumentTypeError) as error:
            parser.error(str(error))
        subprocess.run([sys.executable, str(Path(__file__).with_name('runner.py')),
                        '--config', str(args.config), '--output', str(args.output),
                        '--messages', str(args.messages), '--workers', str(args.workers),
                        '--targets', *args.targets,
                        *(['--source', args.source] if args.source else [])], check=True)
        return
    if args.command == "chains":
        result = [asdict(chain) for chain in CHAINS]
    else:
        try:
            result = build_plan(args.source, args.destination)
        except ValueError as error:
            parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
