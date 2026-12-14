#!/usr/bin/env python3
"""Deliver one shared batch of finalized native transfers to configured targets."""
import argparse
from itertools import chain
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
from pathlib import Path
import threading
import time
import timing

from benchmark import CHAINS, chain_name
from evidence import Collector, committee_settings, save_evidence
from protocol import percentile
import transfers as t


def load_lanes(document, targets=None, source_name=None):
    lanes = document.get('lanes')
    if lanes is None:
        lanes = [document]  # A single deployed lane for local integration checks.
    if not lanes:
        raise ValueError('at least one deployed lane is required')
    source = lanes[0]['source']
    names = [lane['destination']['name'] for lane in lanes]
    if len(set(names)) != len(names) or source['name'] in names:
        raise ValueError('targets must be distinct and exclude the source')
    if any(lane['source'] != source or lane.get('network') != lanes[0].get('network') for lane in lanes):
        raise ValueError('all lanes must share the same source configuration and network')
    allowed = {chain.name for chain in CHAINS}
    if source['name'] not in allowed or not set(names) <= allowed:
        raise ValueError('unknown source or target chain')
    if source_name is not None and chain_name(source_name) != source['name']:
        raise ValueError('selected source does not match the manifest')
    if targets is None:
        return lanes
    if targets == ['all']:
        selected = allowed - {source['name']}
    else:
        if not targets or 'all' in targets:
            raise ValueError('all must be used alone')
        normalized = [chain_name(name) for name in targets]
        if len(set(normalized)) != len(normalized):
            raise ValueError('duplicate selected target')
        selected = set(normalized)
    if source['name'] in selected:
        raise ValueError('source cannot be a target')
    missing = selected - set(names)
    if missing:
        raise ValueError('missing deployed target configurations: ' + ', '.join(sorted(missing)))
    return [lane for lane in lanes if lane['destination']['name'] in selected]


def select_finalized(source, count, max_blocks=1000):
    """Read a bounded historical snapshot, never select a non-finalized head."""
    height = t.finalized_head(source)
    if source['family'] == 'svm':
        positions = reversed(t.rpc(source['rpc'], 'getBlocks',
                                  [max(0, height-max_blocks+1), height, {'commitment': 'finalized'}]))
    else:
        positions = range(height, max(-1, height-max_blocks), -1)
    selected = []
    for position in positions:
        if source['family'] == 'evm':
            block = t.rpc(source['rpc'], 'eth_getBlockByNumber', [hex(position), False])
            if not block:
                raise ValueError('finalized block unavailable')
            head = {'hash': block['hash']}
        else:
            head = {'slot': position}
        for transfer in sorted(t.transfer_candidates(source, head), key=t.rank):
            if source['family'] == 'evm':
                receipt = t.rpc(source['rpc'], 'eth_getTransactionReceipt', [transfer['reference']])
                if not receipt or t.integer(receipt['status']) != 1:
                    continue
                if receipt['blockHash'] != transfer['block_hash']:
                    raise ValueError('source receipt differs from finalized block')
            if not t.canonical(source, transfer, lambda: height):
                raise ValueError('source sample is not finalized')
            transfer.pop('t_inc_ns', None)
            selected.append(transfer)
            if len(selected) == count:
                return selected
    raise ValueError(f'only {len(selected)} eligible transfers in {max_blocks} finalized blocks')


def run(lanes, samples, output, workers, deliver=None, *, timing_mode="finalized_snapshot", source_timeout=3600):
    live = timing_mode == 'finalized_live'
    if live:
        if any(l['source']['family'] not in ('evm', 'svm') or l['destination']['family'] not in ('evm', 'svm') for l in lanes):
            raise ValueError('timing v5 requires an EVM or Solana source and target')
        lanes = [{**lane, 'timing_schema': 5} for lane in lanes]
    deliver = deliver or t.observe_transfer
    contexts = []
    for lane in lanes:
        t.check_w1_config(lane)
        snapshot = t.stable_committee_snapshot(Collector(lane, t.rpc, t.command))
        t.require_w1_committee(lane, snapshot, *committee_settings(lane))
        directory = output/lane['destination']['name']
        directory.mkdir()
        save_evidence(directory, 'committee-before', snapshot)
        # Separate halt state: failure in one lane cannot silently cancel another.
        contexts.append((lane, directory, snapshot['destination_oracle']['state'], threading.Event(),
                         threading.BoundedSemaphore(workers)))
    clocks = {}
    if live:
        # Fail before observation/submission when an old Lyquid lacks timing support.
        for lane, directory, *_ in contexts:
            probe = timing.clock_probe(lane, t.command, t.native_call, t.decode_w1_reply)
            clocks[lane['destination']['name']] = dict(before=probe)
            save_evidence(directory, 'clock-before', probe)
        selected = timing.live_finalized(lanes[0]['source'], samples, t, timeout=source_timeout)
        selected = iter(selected)
        selected = chain((next(selected),), selected)
    else:
        selected = select_finalized(lanes[0]['source'], samples)
        save_evidence(output, 'source-samples', selected)
        started = time.monotonic_ns()
        selected = [{**transfer, 'selected_ns': started} for transfer in selected]
    rows = {lane['destination']['name']: [] for lane in lanes}
    sampling_error = None
    pools = []
    events = []
    futures = []
    dispatchers = []
    source_evidence_lock = threading.Lock()
    evidence_slots = threading.BoundedSemaphore(4)
    try:
        for lane, directory, committee, halt, slots in contexts:
            pool = ThreadPoolExecutor(max_workers=workers)
            pools.append(pool)
            target_events = None
            delivery_pool = None
            if deliver is t.observe_transfer:
                observer = t.EvmW1Events if lane['destination']['family'] == 'evm' else t.SolanaW1Events
                target_events = observer(lane, halt)
                target_events.start()
                events.append(target_events)
                delivery_pool = ThreadPoolExecutor(max_workers=workers)
                pools.append(delivery_pool)
            context = (lane, directory, committee, halt, slots, pool, delivery_pool, target_events)
            dispatchers.append(context)
        try:
            for transfer in selected:
                if live:
                    t.append(output/'source-samples.jsonl', transfer)
                for lane, directory, committee, halt, slots, pool, delivery_pool, target_events in dispatchers:
                    if halt.is_set():
                        continue
                    future = pool.submit(deliver, lane, transfer, committee, directory, 1, slots, halt,
                                         lambda s=lane['source']: t.finalized_head(s),
                                         source_evidence_lock if lane['source']['family'] == 'svm' else nullcontext(),
                                         t.source_view_reader(lane), delivery_pool, target_events,
                                         evidence_slots)
                    futures.append((lane['destination']['name'], directory, transfer, future))
                if all(context[3].is_set() for context in dispatchers):
                    sampling_error = 'all lanes halted; no further messages submitted'
                    break
        except Exception as error:
            # Preserve completed/in-flight evidence even if source observation fails.
            sampling_error = type(error).__name__ + ': ' + str(error)
        for name, directory, transfer, future in futures:
            try:
                row = future.result()
                if isinstance(row, t.concurrent.futures.Future):
                    row = row.result()
            except Exception as error:
                row = dict(status='failed', source_transfer=transfer, error=str(error))
            t.append(directory/'samples.jsonl', row)
            rows[name].append(row)
    finally:
        for pool in pools:
            pool.shutdown(wait=True)
        for event_stream in events:
            event_stream.close()
    if live:
        for lane, directory, *_ in contexts:
            try:
                probe = timing.clock_probe(lane, t.command, t.native_call, t.decode_w1_reply)
                save_evidence(directory, 'clock-after', probe)
                clocks[lane['destination']['name']]['after'] = probe
            except Exception as error:
                clocks[lane['destination']['name']]['after_error'] = type(error).__name__
    summary = {'schema_version': 5 if live else 4, 'selection': timing_mode,
               't2_definition': timing.T2_DEFINITION if live else 'finalized_batch_start_to_A',
               'requested_per_target': samples, 'workers_per_target': workers, 'targets': {}}
    if live:
        summary['clocks'] = clocks
        summary['proposer_clock_policy'] = timing.CLOCK_ASSUMPTION
    if sampling_error:
        summary['sampling_error'] = sampling_error
    for name, results in rows.items():
        if live:
            for row in results:
                timing.calibrate(row, clocks.get(name, {}))
            journal = output/name/'samples.jsonl'
            temporary = journal.with_suffix('.tmp')
            temporary.write_text(''.join(json.dumps(row)+'\n' for row in results))
            temporary.replace(journal)
        verified = [row for row in results if row['status'] == 'verified']
        latency = [row['t2_ms'] for row in verified if row.get('t2_ms') is not None]
        if live:
            summary.setdefault('proposer_timing', {})[name] = dict(
                first_entries=sum('t_P' in row for row in results), messages=len(results),
                calibration=timing.calibration_summary(results, percentile))
        summary['targets'][name] = dict(verified=len(verified), attempts=len(results),
            t2_ms=dict(samples=len(latency), p50=percentile(latency, .5), p95=percentile(latency, .95)))
        if live:
            summary['targets'][name]['calibration'] = timing.calibration_summary(results, percentile)
    summary['complete'] = sampling_error is None and all(item['verified'] == samples for item in summary['targets'].values())
    if live:
        summary['complete'] = summary['complete'] and all(
            item['first_entries'] == samples and item['calibration']['calibrated'] == samples
            for item in summary['proposer_timing'].values())
    save_evidence(output, 'summary', summary)
    return 0 if summary['complete'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--messages', type=int, default=100)
    parser.add_argument('--workers', type=int, default=100)
    parser.add_argument('--timing', choices=['finalized_live', 'finalized_snapshot'], default='finalized_live',
                        help='live records observed finality; snapshot retains the historical batch metric')
    parser.add_argument('--source-timeout', type=float, default=3600,
                        help='maximum live source observation seconds')
    parser.add_argument('--targets', nargs='+', help='target chain names, or all')
    parser.add_argument('--source', type=chain_name, help='require this source in the manifest')
    args = parser.parse_args()
    if args.messages < 1 or args.workers < 1 or args.source_timeout <= 0:
        parser.error('messages and workers must be positive')
    try:
        lanes = load_lanes(json.loads(args.config.read_text()), args.targets, args.source)
    except (ValueError, argparse.ArgumentTypeError) as error:
        parser.error(str(error))
    if any(lane['destination']['family'] == 'svm' for lane in lanes) and args.messages > 127:
        parser.error('fixed-epoch Solana target permits at most 127 samples')
    args.output.mkdir(parents=True, exist_ok=False)
    save_evidence(args.output, 'config', {'lanes': lanes, 'timing': args.timing, 'source_timeout': args.source_timeout})
    # No automatic resume: unknown submissions must be reconciled before another run.
    return run(lanes, args.messages, args.output, args.workers, timing_mode=args.timing, source_timeout=args.source_timeout)


if __name__ == '__main__':
    raise SystemExit(main())
