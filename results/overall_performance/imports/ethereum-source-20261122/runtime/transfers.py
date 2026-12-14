#!/usr/bin/env python3
"""Observe native transfers and measure one W1 lane."""
import argparse
from collections import deque
import concurrent.futures
from contextlib import contextmanager, nullcontext
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import secrets
import threading
import time
import timing
from solana_wire import base58_encode
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit

from evidence import Collector, committee_ready, committee_settings, lyquid_call_args, save_evidence
from rpc import (SubscriptionInterrupted, Subscriptions, command, evm_acceptance_address, integer, native_call,
                 rpc as rpc_once, websocket_url)
from protocol import check_config, decode_submission, destination_acceptance, evm_destination_notification, percentile

SYSTEM_PROGRAM = '11111111111111111111111111111111'
SEED = b'neat-w1-native-transfer-v1'
SOURCE_NOT_READY = 'source transfer is not finalized and canonical'
QUORUM_REJECTED = 'LyquorRuntime("quorum not reached")'
CERTIFICATION_TIMEOUT = 'LyquorRuntime("UPC failed: Request timeout.")'
FINALIZED_BLOCK_READS = threading.BoundedSemaphore(6)
SOLANA_RETRY_ATTEST_SLOTS = threading.BoundedSemaphore(4)
MAINNET_EVM_IDS = dict(ethereum='1', arbitrum='42161', avalanche='43114', base='8453', bsc='56')
SOLANA_MAINNET_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'


def prebroadcast_failure(error):
    message = str(error)
    if SOURCE_NOT_READY in message:
        return 'source_view_rejected', 'source_view_retries'
    if message.startswith(('cast: Error: server returned an error response:', 'eth_call rejected (')):
        if QUORUM_REJECTED in message:
            return 'quorum_rejected', 'quorum_retries'
        if CERTIFICATION_TIMEOUT in message:
            return 'certification_timeout', 'certification_timeout_retries'
    return None


def prebroadcast_rejection(error):
    return prebroadcast_failure(error) is not None


def retry_read(read, *args):
    for delay in (0, 1, 3, 8, 15):
        time.sleep(delay)
        try:
            return read(*args)
        except HTTPError as error:
            if delay == 15 or error.code not in (429, 500, 502, 503, 504):
                raise
        except (TimeoutError, URLError):
            if delay == 15:
                raise


ARBITRUM_READ_URLS = (
    'https://arb1.arbitrum.io/rpc',
    'https://arbitrum-one-rpc.publicnode.com',
    'https://arbitrum.drpc.org',
)
ARBITRUM_READ_LOCK = threading.Lock()
ARBITRUM_READ_SLOTS = threading.BoundedSemaphore(5)
ARBITRUM_PACE_LOCK = threading.Lock()
ARBITRUM_NEXT_REQUEST = 0.0
ARBITRUM_RPC_PAUSED_UNTIL = {}
ARBITRUM_FINALIZED_HEAD = None


def rpc(url, method, params):
    global ARBITRUM_FINALIZED_HEAD, ARBITRUM_NEXT_REQUEST
    if url not in ARBITRUM_READ_URLS:
        return retry_read(rpc_once, url, method, params)
    finalized = method == 'eth_getBlockByNumber' and params == ['finalized', False]
    last_error = None
    for delay in (0, .25, .75, 2, 4, 8):
        time.sleep(delay)
        for endpoint in ARBITRUM_READ_URLS:
            with ARBITRUM_READ_SLOTS:
                if time.monotonic() < ARBITRUM_RPC_PAUSED_UNTIL.get(endpoint, 0):
                    continue
                try:
                    with ARBITRUM_PACE_LOCK:
                        start = max(time.monotonic(), ARBITRUM_NEXT_REQUEST)
                        ARBITRUM_NEXT_REQUEST = start+.07
                    time.sleep(max(0, start-time.monotonic()))
                    result = rpc_once(endpoint, method, params)
                    if result is None:
                        raise ValueError('Arbitrum read returned null')
                except HTTPError as error:
                    if error.code not in (403, 429, 500, 502, 503, 504):
                        raise
                    if error.code in (403, 429):
                        ARBITRUM_RPC_PAUSED_UNTIL[endpoint] = time.monotonic()+(25 if error.code == 403 else 6)
                    last_error = error
                    print(f'Arbitrum read fallback {method} {endpoint} HTTP {error.code}', flush=True)
                    continue
                except (TimeoutError, URLError, ValueError) as error:
                    last_error = error
                    print(f'Arbitrum read fallback {method} {endpoint} {type(error).__name__}', flush=True)
                    continue
            if not finalized:
                return result
            with ARBITRUM_READ_LOCK:
                if ARBITRUM_FINALIZED_HEAD:
                    previous = ARBITRUM_FINALIZED_HEAD
                    height = integer(result['number'])
                    previous_height = integer(previous['number'])
                    if height < previous_height:
                        continue
                    if height == previous_height and result['hash'] != previous['hash']:
                        raise ValueError('Arbitrum providers disagree on finalized block hash')
                ARBITRUM_FINALIZED_HEAD = result
                return result
        if finalized and ARBITRUM_FINALIZED_HEAD is not None:
            return ARBITRUM_FINALIZED_HEAD
    raise RuntimeError(f'All Arbitrum read providers unavailable for {method}') from last_error


def rank(candidate):
    return hashlib.sha256(SEED + candidate['reference'].encode('ascii') +
                          candidate['index'].to_bytes(32, 'big')).digest()


def solana_block(url, slot, commitment):
    return rpc(url, 'getBlock', [slot, dict(commitment=commitment, encoding='jsonParsed',
        transactionDetails='full', rewards=False, maxSupportedTransactionVersion=1)])


def transfer_candidates(src, head):
    url = src['rpc']
    if src['family'] == 'evm':
        for delay in (0, .15, .3, .6):
            time.sleep(delay)
            block = rpc(url, 'eth_getBlockByHash', [head['hash'], True])
            if block:
                break
        if not block or block['hash'] != head['hash']:
            raise ValueError('source block unavailable at subscribed hash')
        for tx in block['transactions']:
            if tx.get('input') == '0x' and tx.get('to') and integer(tx['value']) > 0:
                yield dict(reference=tx['hash'], index=integer(tx['transactionIndex']),
                           position=integer(block['number']), block_hash=block['hash'],
                           sender=tx['from'].lower(), recipient=tx['to'].lower(), amount=integer(tx['value']))
        return
    slot = head['slot']
    block = solana_block(url, slot, 'finalized')
    if block is None:
        raise ValueError('Solana block unavailable at finalized commitment')
    block_observed_ns = time.monotonic_ns()
    for item in block['transactions']:
        if item['meta'] is None or item['meta']['err'] is not None:
            continue
        tx = item['transaction']
        keys = {key['pubkey']: key for key in tx['message']['accountKeys']}
        for index, instruction in enumerate(tx['message']['instructions']):
            parsed = instruction.get('parsed')
            if (instruction.get('programId') != SYSTEM_PROGRAM or not isinstance(parsed, dict)
                    or parsed.get('type') != 'transfer'):
                continue
            info = parsed['info']
            sender = keys[info['source']]
            recipient = keys[info['destination']]
            if info['lamports'] > 0 and sender['signer'] and sender['writable'] and recipient['writable']:
                yield dict(reference=tx['signatures'][0], index=index, position=slot,
                           block_hash=block['blockhash'], sender=info['source'],
                           recipient=info['destination'], amount=info['lamports'], t_inc_ns=block_observed_ns)


def hash_text(value):
    return command('cast', 'keccak', '0x' + value.encode().hex())


def encode(src, transfer):
    identity = src['identity']
    reference, index = transfer['reference'], str(transfer['index'])
    key = command('cast', 'abi-encode', 'f(string,string,uint256)', identity, reference, index)
    message_id = command('cast', 'keccak', key)
    payload = command('cast', 'abi-encode',
        'f(bytes32,bytes32,bytes32,uint256,bytes32,bytes32,uint256,uint256)',
        hash_text('neat/native-transfer/v1'), hash_text(identity), hash_text(reference), index,
        hash_text(transfer['sender']), hash_text(transfer['recipient']), str(transfer['amount']),
        str(transfer['position']))
    return message_id, payload


def finalized_head(src, read=rpc):
    if src['family'] == 'svm':
        return read(src['rpc'], 'getSlot', [dict(commitment='finalized')])
    return integer(read(src['rpc'], 'eth_getBlockByNumber', ['finalized', False])['number'])


def shared_finality_reader(src, read_head=finalized_head):
    lock = threading.Lock()
    height, expires = 0, 0

    def read():
        nonlocal height, expires
        with lock:
            if time.monotonic() >= expires:
                height = read_head(src)
                expires = time.monotonic() + .75
            return height

    return read


def source_view_reader(config):
    src = config['source']
    endpoint = config.get('w1_source_view_rpc')
    if not endpoint:
        return None
    if src['family'] != 'evm' or endpoint != config['rpc_transport']['source_router']:
        raise ValueError('W1 source view must use the configured EVM source router')

    def read(_url, method, params):
        return rpc_once(endpoint, method, params, headers={'x-neat-source-chain': src['identity']})

    read_height = shared_finality_reader(src, lambda chain: finalized_head(chain, read))

    def view(transfer):
        height = read_height()
        if height < transfer['position']:
            return 'finalized_height_behind'
        with FINALIZED_BLOCK_READS:
            block = read(endpoint, 'eth_getBlockByNumber', [hex(transfer['position']), False])
        if not block:
            return 'block_unavailable'
        if block['hash'] != transfer['block_hash']:
            return 'canonical_hash_mismatch'
        return 'ready'

    return view


def wait_for_source_view(check, transfer, row, halt):
    deadline = time.monotonic()+60
    while not halt.is_set():
        try:
            status = check(transfer)
        except OSError:
            status = 'source_rpc_unavailable'
        except ValueError as error:
            if 'source RPC temporarily unavailable' not in str(error):
                raise
            status = 'source_rpc_unavailable'
        if status == 'ready':
            return True
        counts = row.setdefault('source_view_wait_reasons', {})
        counts[status] = counts.get(status, 0)+1
        if status == 'canonical_hash_mismatch' or time.monotonic() >= deadline:
            return False
        halt.wait(1)
    return False


def canonical(src, transfer, read_finalized=None):
    url, pos, block_hash = src['rpc'], transfer['position'], transfer['block_hash']
    latest = read_finalized() if read_finalized else finalized_head(src)
    if latest < pos:
        return False
    if src['family'] == 'svm':
        block = rpc(url, 'getBlock', [pos, dict(commitment='finalized', transactionDetails='signatures',
                                               rewards=False, maxSupportedTransactionVersion=1)])
        if not block or block['blockhash'] != block_hash or transfer['reference'] not in block['signatures']:
            raise ValueError('selected Solana transaction is absent from the finalized block')
        return True
    with FINALIZED_BLOCK_READS:
        block = rpc(url, 'eth_getBlockByNumber', [hex(pos), False])
    if not block or block['hash'] != block_hash:
        raise ValueError('selected EVM block is no longer canonical')
    return True


def evm_receipt_after_event(config, message_id, payload_hash, expected, event):
    for delay in (0, .25, .5, 1, 2, 4, 8, 16):
        time.sleep(delay)
        try:
            return destination_acceptance(config, message_id, payload_hash, expected, event)
        except RuntimeError as error:
            if 'accepted event has no verifiable receipt' not in str(error) or delay == 16:
                raise
        except HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or delay == 16:
                raise


def stable_committee_snapshot(collector):
    for delay in (0, 1, 2, 4, 8):
        time.sleep(delay)
        try:
            return retry_read(collector.committees)
        except ValueError as error:
            if str(error) != 'committee snapshot block changed' or delay == 8:
                raise


def require_w1_committee(config, snapshot, size, threshold):
    if not committee_ready(snapshot, size, threshold, native=True):
        raise ValueError(f'native transfer configuration or {threshold}-of-{size} committee does not match target')
    if config.get('network') == 'mainnet':
        source = config['source']
        for node in snapshot['source_oracle']['observations']:
            policy = node['state']['source_policy']
            if policy['identity'] != source['identity'] or policy['svm'] != (source['family'] == 'svm'):
                raise ValueError('Lyquid source policy does not match the configured mainnet')


def stable_transaction(collector, role, reference, expected=None):
    waits = (0, .25, .5, 1, 2, 4, 8, 16) if role == 'destination' else (0, .25, .5, 1, 2, 4)
    for delay in waits:
        time.sleep(delay)
        try:
            return collector.transaction(role, reference, expected)
        except ValueError as error:
            if delay == waits[-1] or str(error) not in (
                'transaction/block evidence mismatch', 'transaction evidence unavailable',
                'Solana transaction evidence unavailable', 'Solana signature missing from slot',
            ):
                raise


def audit_read(row, stage, read, *args, retry_rate_limit):
    row['evidence_stage'] = stage
    waits = (0, 10, 20, 40) if retry_rate_limit else (0,)
    for delay in waits:
        time.sleep(delay)
        try:
            return read(*args)
        except HTTPError as error:
            if error.code != 429 or delay == waits[-1]:
                raise
            row['evidence_rate_limit_retries'] = row.get('evidence_rate_limit_retries', 0)+1


def latency_decomposition(row):
    attempts = row['attest_attempts']
    profile = row['profile']
    if not attempts or attempts[-1]['status'] != 'returned' or not profile['timing_valid']:
        return None
    first, successful = attempts[0]['started_ns'], attempts[-1]['started_ns']
    dispatch = (first-row['t_fin_ns'])/1e6
    retrying = (successful-first)/1e6
    reading, certification = profile['source_observation_ms'], profile['certification_ms']
    remaining = row['t2_ms']-dispatch-retrying-reading-certification
    if min(dispatch, retrying, reading, certification, remaining) >= 0:
        return dict(dispatch=dispatch, retrying=retrying, source_reading=reading,
                    certification=certification, remaining=remaining)
    return None


def decode_w1_reply(value):
    result = json.loads(bytes.fromhex(value.removeprefix('0x')))
    if not isinstance(result, dict):
        raise ValueError('invalid W1 node reply')
    return result


def new_rpc_trace(config):
    transport = config.get('w1_trace_transport')
    if transport is not None:
        return dict(request_id='0x' + secrets.token_hex(32), transport=transport)


def require_hash(value, name):
    if (not isinstance(value, str) or len(value) != 66 or not value.startswith('0x') or
            len(bytes.fromhex(value[2:])) != 32):
        raise ValueError(f'invalid W1 {name}')


class EvmW1Events(Subscriptions):
    """Route one Receiver subscription to the in-flight W1 samples."""
    def __init__(self, config, halt):
        destination = config['destination']
        request = ('destination_logs', 'eth_subscribe', ['logs', dict(
            address=evm_acceptance_address(destination), topics=[config['accepted_topic']])])
        super().__init__(config, None, plan=[('destination', websocket_url(destination), [request])])
        self.halt = halt
        self.lock = threading.Lock()
        self.waiters = {}
        self.error = None

    def _put(self, event):
        with self.lock:
            if event['role'] == 'subscription_error':
                self.error = event['error']
                self.halt.set()
                for waiter in self.waiters.values():
                    waiter.put_nowait(event)
            else:
                topics = event['result'].get('topics', [])
                if len(topics) == 2 and (waiter := self.waiters.get(topics[1].lower())) is not None:
                    waiter.put_nowait(event)

    @contextmanager
    def watch(self, message_id):
        message_id = message_id.lower()
        waiter = queue.SimpleQueue()
        with self.lock:
            if self.error is not None:
                raise self.error
            if message_id in self.waiters:
                raise ValueError('destination observation already registered')
            self.waiters[message_id] = waiter
        try:
            yield waiter
        finally:
            with self.lock:
                del self.waiters[message_id]

    def acceptance(self, waiter, config, row, expected=None):
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                raise TimeoutError('destination event timeout; delivery outcome may be unknown')
            try:
                event = waiter.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError('destination event timeout; delivery outcome may be unknown') from None
            if event['role'] == 'subscription_error':
                raise event['error']
            accepted = evm_destination_notification(config, row['source_message_id'], row['payload_hash'],
                                                    event['result'])
            if accepted is not None:
                return accepted, event



class SolanaW1Events(EvmW1Events):
    """One confirmed-log subscription, registered before each transaction broadcast."""
    def __init__(self, config, halt):
        destination = config['destination']
        request = ('destination_logs', 'logsSubscribe',
                   [dict(mentions=[destination['account']]), dict(commitment='confirmed')])
        Subscriptions.__init__(self, config, None,
                               plan=[('destination', websocket_url(destination), [request])])
        self.halt = halt
        self.lock = threading.Lock()
        self.waiters = {}
        self.error = None

    def _put(self, event):
        with self.lock:
            if event['role'] == 'subscription_error':
                self.error = event['error']
                self.halt.set()
            # A notification can arrive before the broadcast call returns its signature.
            for waiter in self.waiters.values():
                waiter.put_nowait(event)

    def acceptance(self, waiter, config, row, expected=None):
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Solana confirmed notification timeout; outcome may be unknown')
            try:
                event = waiter.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError('Solana confirmed notification timeout; outcome may be unknown') from None
            if event['role'] == 'subscription_error':
                raise event['error']
            value = event['result']['value']
            if value['signature'] != row['submission']:
                continue
            if value['err'] is not None:
                raise ValueError(f"Solana transaction failed: {value['err']}")
            accepted = destination_acceptance(config, row['source_message_id'],
                                              row['payload_hash'], expected, event['result'])
            if accepted is None:
                raise ValueError('Solana transaction does not contain the expected certificate')
            return accepted, event

def certify_w1(config, row, input_data, attest_slots, halt):
    for delay in (0, 1, 2, 4, 8, 16):
        waiting = time.monotonic_ns()
        if halt.wait(delay):
            raise InterruptedError('cancelled before certification')
        with attest_slots:
            if halt.is_set():
                raise InterruptedError('cancelled before certification')
            started = time.monotonic_ns()
            row.setdefault('t_attest_ns', started)
            attempt = dict(started_ns=started, backoff_started_ns=waiting, configured_backoff_s=delay)
            row['attest_attempts'].append(attempt)
            trace = new_rpc_trace(config)
            if config.get('timing_schema') == 5:
                args = lyquid_call_args(config, 'certify_w1_timed', ('bytes',), (input_data,))
            elif trace is None:
                args = lyquid_call_args(config, 'certify_w1', ('bytes',), (input_data,))
            else:
                attempt['rpc_trace'] = trace
                args = lyquid_call_args(config, 'certify_w1_traced', ('bytes', 'bytes32'),
                                       (input_data, trace['request_id']))
            try:
                raw = native_call(command, config['endpoint'], config['lyquid_contract'], *args,
                                  rpc_timeout=math.ceil(config['timeout']), timeout=config['timeout']+10, trace=trace)
                result = decode_w1_reply(raw)
                if config.get('timing_schema') == 5:
                    timing.record_entry(row, attempt, result)
                    if 'certification_error' in result:
                        failure = result['certification_error']
                        attempt.update(status='rejected', error=failure)
                        if 'quorum not reached' in failure and delay != 16:
                            row['quorum_retries'] = row.get('quorum_retries', 0)+1
                            continue
                        raise RuntimeError('timed certification failed: '+failure)
                require_hash(result.get('ticket'), 'certificate ticket')
                attempt['status'] = 'returned'
                return result
            except RuntimeError as error:
                attempt.update(status='rejected', error=str(error))
                failure = prebroadcast_failure(error)
                if failure is None or delay == 16:
                    raise
                _, key = failure
                row[key] = row.get(key, 0) + 1
            except (ValueError, KeyError, TypeError) as error:
                attempt.update(status='rejected', error=str(error))
                raise
            finally:
                attempt['ended_ns'] = time.monotonic_ns()


def submit_w1(config, transfer, committee, output, row, expected, target, halt, evidence_slots):
    message_id = row['source_message_id']
    if halt.is_set():
        return dict(row, status='cancelled_before_submission')
    try:
        with target.watch(message_id) as waiter:
            if halt.is_set():
                return dict(row, status='cancelled_before_submission')
            location = output/'evidence'/message_id
            trace = new_rpc_trace(config)
            if trace is not None:
                row['submission_rpc_trace'] = trace
            for attempt in range(3):
                certificate = row['certification']
                args = ('submit_w1_certificate(bytes32)(bytes)', certificate.pop('ticket'))
                save_evidence(location, 'intent' if not attempt else f'intent-retry-{attempt}', row)
                row['submission_call_started_ns'] = time.monotonic_ns()
                row.setdefault('first_submission_call_started_ns', row['submission_call_started_ns'])
                row['submission_queue_ms'] = (row['submission_call_started_ns']-row['certificate_received_ns'])/1e6
                try:
                    raw = native_call(command, config['endpoint'], config['lyquid_contract'], *args,
                                      rpc_timeout=math.ceil(config['timeout']), timeout=config['timeout']+10, trace=trace)
                except RuntimeError as error:
                    if (attempt == 2 or config['destination']['family'] != 'svm' or
                            'Solana simulation failed' not in str(error) or 'BlockhashNotFound' not in str(error)):
                        raise
                    row.setdefault('prebroadcast_submission_retries', []).append(
                        dict(started_ns=row['submission_call_started_ns'],
                             rejected_ns=time.monotonic_ns(), error=str(error)))
                    row['certification'] = certify_w1(config, row, expected, SOLANA_RETRY_ATTEST_SLOTS, halt)
                    row['certificate_received_ns'] = time.monotonic_ns()
                else:
                    row['submission_call_returned_ns'] = time.monotonic_ns()
                    break
            submission = decode_w1_reply(raw)
            if config['destination']['family'] == 'evm':
                require_hash(submission.get('submission'), 'submission transaction hash')
            else:
                encoded = submission.get('submission')
                if not isinstance(encoded, str) or not encoded.startswith('0x'):
                    raise ValueError('invalid Solana submission signature')
                signature = bytes.fromhex(encoded[2:])
                if len(signature) != 64:
                    raise ValueError('invalid Solana submission signature length')
                submission['submission'] = base58_encode(signature)
            save_evidence(location, 'submitted', submission)
            profile = {**certificate, **submission}
            times = [profile[k] for k in ('entered_ms', 'observed_ms', 'certified_ms',
                                         'submission_started_ms', 'submitted_ms')]
            profile['timing_valid'] = all(type(value) is int and value >= 0 for value in times) and times == sorted(times)
            row['submission'], row['profile'] = decode_submission(
                json.dumps(profile).encode().hex(), True)
            if profile['timing_valid']:
                row['profile']['node_certificate_to_submission_ms'] = times[3]-times[2]
                row['profile']['node_submit_call_ms'] = times[4]-times[3]
            accepted, event = target.acceptance(waiter, config, row, expected)
            row['t_recv_ns'] = event['received_ns']
            if config.get('timing_schema') == 5:
                row['t_A'] = dict(monotonic_ns=event['received_ns'], unix_ns=event['received_unix_ns'],
                                 clock='controller', semantics=('Accepted_subscription_observation'
                                     if config['destination']['family'] == 'evm'
                                     else 'Solana_confirmed_success_notification_observation'))
            row.update(target_message_id=message_id, target_transaction=accepted['transaction'],
                       target_acceptance=accepted)
            if row['submission'] != accepted['transaction']:
                raise ValueError('destination acceptance transaction differs from submission')
        with evidence_slots:
            verify_delivery(config, transfer, committee, location, row, expected, event, nullcontext())
    except Exception as error:
        # Independent Solana proofs can complete even if this submitted transaction needs reconciliation.
        if config['destination']['family'] != 'svm' or 'submission_call_started_ns' not in row:
            halt.set()
        row.update(status='delivery_unverified' if 'submission_call_started_ns' in row else 'cancelled_before_submission',
                   error=str(error))
    return finish_sample(row, transfer)


def observe_transfer(config, transfer, committee, output, finality_timeout, submit_lock, halt,
                     read_finalized, source_evidence_lock, check_source_view, delivery_pool=None, delivery_events=None,
                     evidence_slots=None):
    src = config['source']
    message_id, payload = encode(src, transfer)
    row = dict(status='selected', source_chain=src['name'], destination_chain=config['destination']['name'],
               source_transfer=transfer, source_message_id=message_id, payload_hash=command('cast', 'keccak', payload))
    if not canonical(src, transfer, read_finalized):
        raise ValueError('sample is not finalized')
    if config.get('timing_schema') == 5:
        row['timing_schema'] = 5
        row['t_F'] = transfer['finality']
        row['t_fin_ns'] = transfer['finality']['observed']['monotonic_ns']
    else:
        row['t_fin_ns'] = transfer['selected_ns']
    if check_source_view:
        ready = wait_for_source_view(check_source_view, transfer, row, halt)
        row['source_view_wait_ms'] = (time.monotonic_ns()-row['t_fin_ns'])/1e6
        if not ready:
            return dict(row, status='cancelled_before_submission' if halt.is_set() else 'source_view_unready')
    expected = command('cast', 'abi-encode', 'f(bytes32,string,string,uint256,bytes)', message_id,
                       src['identity'], transfer['reference'], str(transfer['index']), payload)
    if delivery_pool is not None:
        row['attest_attempts'] = []
        try:
            row['certification'] = certify_w1(config, row, expected, submit_lock, halt)
            row['certificate_received_ns'] = time.monotonic_ns()
        except Exception as error:
            rejection = prebroadcast_failure(error)
            status = ('cancelled_before_submission' if isinstance(error, InterruptedError) else
                      rejection[0] if rejection else 'certification_failed')
            if status == 'certification_failed':
                halt.set()
            return dict(row, status=status, error=str(error))
        return delivery_pool.submit(submit_w1, config, transfer, committee, output, row, expected,
                                    delivery_events, halt, evidence_slots)
    target_plan = Subscriptions(config, message_id).plan[1:]
    target = Subscriptions(config, message_id, plan=target_plan)
    try:
        target.start()
        return attest_transfer(config, transfer, target, committee, output, row, expected, submit_lock, halt,
                               source_evidence_lock)
    finally:
        target.close()


def attest_transfer(config, transfer, target, committee, output, row, expected, submit_lock, halt,
                    source_evidence_lock):
    message_id = row['source_message_id']
    evm = config['destination']['family'] == 'evm'
    # Keep the original submission intent even if the process or RPC stops mid-call.
    save_evidence(output/'evidence'/message_id, 'intent', row)
    row['attest_attempts'] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        def submit():
            for delay in (0, 1, 2, 4, 8, 16):
                wait_started = time.monotonic_ns()
                if halt.wait(delay):
                    raise InterruptedError('cancelled before submission')
                wait_ended = time.monotonic_ns()
                try:
                    # Workers share the funded ingress and its transaction nonce.
                    with submit_lock:
                        if halt.is_set():
                            raise InterruptedError('cancelled before submission')
                        started = time.monotonic_ns()
                        row.setdefault('t_attest_ns', started)
                        attempt = dict(started_ns=started, backoff_started_ns=wait_started,
                                       backoff_ended_ns=wait_ended, configured_backoff_s=delay)
                        row['attest_attempts'].append(attempt)
                        try:
                            call = lyquid_call_args(config, 'attest_profiled', ('bytes32', 'string', 'uint256'),
                                                    (message_id, transfer['reference'], transfer['index']))
                            result = native_call(command, config['endpoint'], config['lyquid_contract'], *call,
                                                 rpc_timeout=math.ceil(config['timeout']), timeout=config['timeout']+10)
                            attempt['status'] = 'returned'
                            return result
                        except Exception as error:
                            attempt.update(status='rejected', error=str(error))
                            if not prebroadcast_rejection(error):
                                halt.set()
                            raise
                        finally:
                            attempt['ended_ns'] = time.monotonic_ns()
                except RuntimeError as error:
                    failure = prebroadcast_failure(error)
                    if failure is None or delay == 16:
                        raise
                    _, key = failure
                    row[key] = row.get(key, 0)+1
        submission = pool.submit(submit)
        submission.add_done_callback(target.submission_done)
        try:
            if evm:
                match = lambda event: evm_destination_notification(config, message_id, row['payload_hash'], event)
            else:
                match = lambda event: destination_acceptance(config, message_id, row['payload_hash'], expected, event)
            accepted, row['t_recv_ns'] = target.wait_destination(match)
            tx = accepted['transaction']
            row.update(target_message_id=message_id, target_transaction=tx, target_acceptance=accepted)
            row['submission'], row['profile'] = decode_submission(submission.result(), True)
            verify_delivery(config, transfer, committee, output/'evidence'/message_id, row, expected,
                            target.destination_event, source_evidence_lock)
        except Exception as error:
            failure = prebroadcast_failure(error)
            if isinstance(error, InterruptedError):
                status = 'cancelled_before_submission'
            elif failure:
                status, _ = failure
            else:
                status = 'delivery_unverified'
                halt.set()
            row.update(status=status, error=str(error))
            if submission.done() and submission.exception() is None:
                row['raw_submission_result'] = submission.result()
    return finish_sample(row, transfer)


def verify_delivery(config, transfer, committee, location, row, expected, event, source_evidence_lock):
    message_id = row['source_message_id']
    retry_rate_limit = config['source']['family'] == 'svm' or 'certification' in row
    if config['destination']['family'] == 'evm':
        audit_read(row, 'destination_receipt', evm_receipt_after_event,
                   config, message_id, row['payload_hash'], expected, event['result'],
                   retry_rate_limit=retry_rate_limit)
    collector = Collector(config, rpc, command)
    with source_evidence_lock:
        source = audit_read(row, 'source_transaction', stable_transaction, collector, 'source',
                            transfer['reference'], retry_rate_limit=retry_rate_limit)
    destination = audit_read(row, 'destination_transaction', stable_transaction, collector, 'destination',
                             row['target_transaction'], expected, retry_rate_limit=retry_rate_limit)
    row.pop('evidence_stage')
    if source['block_hash'] != transfer['block_hash'] or source.get('status', 1) != 1:
        raise ValueError('source evidence differs from the selected finalized transfer')
    if destination.get('certificate_decode_error') or not destination.get('certificate'):
        raise ValueError('destination certificate evidence unavailable')
    certificate = destination['certificate']
    if certificate['params']['input'].lower() != expected.lower():
        raise ValueError('destination certificate does not contain the expected transfer')
    signer_ids = set(certificate['signer_ids'])
    if (certificate['header']['epoch'] != committee['epoch'] or
            certificate['header']['config_hash'] != committee['config_hash'] or
            len(signer_ids) < committee['threshold'] or
            not signer_ids <= {member['signer_id'] for member in committee['members']}):
        raise ValueError('destination certificate does not match the audited committee')
    row['evidence'] = {
        'source': save_evidence(location, 'source', source),
        'target': save_evidence(location, 'target', destination),
        'target_event': save_evidence(location, 'target-event', event),
    }
    row['target_certificate'] = certificate
    row['status'] = 'verified'


def finish_sample(row, transfer):
    if row.get('timing_schema') == 5:
        return timing.finish(row)
    if row['status'] == 'verified':
        t_inc = transfer.get('selected_ns', transfer.get('t_inc_ns'))
        t_fin, t_recv = (row[k] for k in ('t_fin_ns', 't_recv_ns'))
        row.update(t2_ms=(t_recv-t_fin)/1e6, end_to_end_ms=(t_recv-t_inc)/1e6)
        stages = latency_decomposition(row)
        if stages is not None:
            row['decomposition_ms'] = stages
    return row


def append(path, row):
    with path.open('a') as stream:
        stream.write(json.dumps(row, separators=(',', ':'))+'\n')
        stream.flush()
        os.fsync(stream.fileno())


def head_height(src):
    if src['family'] == 'evm':
        return integer(rpc(src['rpc'], 'eth_blockNumber', []))
    return rpc(src['rpc'], 'getSlot', [dict(commitment='confirmed')])


def subscribe_source(config, plan):
    source = Subscriptions(config, None, plan=plan).start()
    try:
        return source, head_height(config['source'])
    except BaseException:
        source.close()
        raise


def select(src, event):
    for candidate in sorted(transfer_candidates(src, event['result']), key=rank):
        if src['family'] == 'evm':
            receipt = rpc(src['rpc'], 'eth_getTransactionReceipt', [candidate['reference']])
            if (not receipt or receipt.get('transactionHash') != candidate['reference'] or
                    receipt.get('blockHash') != candidate['block_hash'] or integer(receipt['status']) != 1):
                continue
        candidate.setdefault('t_inc_ns', event['received_ns'])
        return candidate
    return None


def source_subscription_plan(src):
    request = ('eth_subscribe', ['newHeads']) if src['family'] == 'evm' else ('slotSubscribe', [])
    kind = 'source_heads' if src['family'] == 'evm' else 'source_slots'
    return [('source', websocket_url(src), [(kind, *request)])]


def check_mainnet_config(config, read=rpc_once):
    src, dst = config['source'], config['destination']
    backend = config['sequence_backend']
    if src['name'] == dst['name']:
        raise ValueError('mainnet W1 requires two distinct chains')
    for role, chain in (('source', src), ('destination', dst)):
        name = chain['name']
        family = 'svm' if name == 'solana' else 'evm'
        expected = SOLANA_MAINNET_GENESIS if family == 'svm' else MAINNET_EVM_IDS.get(name)
        if not expected or chain['family'] != family or chain['identity'] != expected:
            raise ValueError(f'{role}: configured identity does not match the named mainnet')
        if not chain.get('ws') or not urlsplit(websocket_url(chain)).hostname:
            raise ValueError(f'{role}: set an explicit WebSocket RPC endpoint')
        http = urlsplit(chain['rpc'])
        if http.scheme not in ('http', 'https') or not http.hostname:
            raise ValueError(f'{role}: set an HTTP RPC endpoint')

    expected_role, sequenced = ('destination_evm', dst) if src['family'] == 'svm' else ('source_evm', src)
    if backend['role'] != expected_role or str(backend['chain_id']) != sequenced['identity']:
        raise ValueError(f'mainnet W1 requires {expected_role} sequencing for this direction')
    if dst['family'] == 'svm':
        if not all(dst.get(field) for field in ('program', 'account', 'seq_id')):
            raise ValueError('Solana destination requires the receiver program, oracle account and sequence ID')
    elif expected_role == 'source_evm' or dst.get('verifier'):
        if dst.get('sink') or not all(dst.get(field) for field in ('verifier', 'seq_id', 'signing_domain', 'oracle_key')):
            raise ValueError('EVM Receiver requires a complete independent route and no Sink')
    elif not dst.get('sink'):
        raise ValueError('destination-governed EVM destination requires its configured Sink')

    for role, chain in (('source', src), ('destination', dst)):
        actual = (str(integer(read(chain['rpc'], 'eth_chainId', []))) if chain['family'] == 'evm' else
                  read(chain['rpc'], 'getGenesisHash', []))
        if actual != chain['identity']:
            raise ValueError(f'{role}: RPC does not match the configured mainnet')
    if backend['rpc'] != sequenced['rpc'] and str(integer(read(backend['rpc'], 'eth_chainId', []))) != sequenced['identity']:
        raise ValueError('sequence backend RPC does not match the configured mainnet')


def check_w1_config(config):
    if config.get('network') == 'mainnet':
        check_mainnet_config(config)
        return
    if config.get('network') != 'local':
        check_config(config)
        return
    src, dst = config['source'], config['destination']
    chains = (src, dst)
    urls = [chain['rpc'] for chain in chains] + [websocket_url(chain) for chain in chains]
    urls += [config['endpoint'], *config['node_endpoints']]
    if any(urlsplit(url).hostname not in ('127.0.0.1', 'localhost', '::1') for url in urls):
        raise ValueError('local W1 requires loopback RPC and node endpoints')
    for chain in chains:
        if chain['family'] == 'evm':
            identity = str(integer(rpc(chain['rpc'], 'eth_chainId', [])))
        elif chain['family'] == 'svm':
            identity = rpc(chain['rpc'], 'getGenesisHash', [])
        else:
            raise ValueError('unsupported local W1 chain family')
        if identity != chain['identity']:
            raise ValueError('local W1 RPC does not match the configured chain identity')
    if src['identity'] == dst['identity'] or all(chain['family'] == 'svm' for chain in chains):
        raise ValueError('local W1 requires two distinct chains and an EVM sequencer')
    if any(chain['family'] == 'svm' for chain in chains):
        expected_role, chain = ('source_evm', src) if dst['family'] == 'svm' else ('destination_evm', dst)
        backend = config['sequence_backend']
        if backend['role'] != expected_role or str(backend['chain_id']) != chain['identity']:
            raise ValueError('local W1 Solana pair must sequence on its EVM chain')
