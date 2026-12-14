"""W1 timing v5: live finality observation, first proposer entry, Accepted observation.

No block timestamp or historical sampling time is substituted for finality.
Controller durations use one monotonic clock. Proposer timestamps stay in their
own clock domain; clock probes and causal bounds accompany any interpretation.
"""
import time


def stamp():
    return dict(monotonic_ns=time.monotonic_ns(), unix_ns=time.time_ns())


def clock_probe(config, command, native_call, decode):
    attempts = []
    for _ in range(3):
        start = stamp()
        raw = native_call(command, config['endpoint'], config['lyquid_contract'],
                          'w1_timing_clock()(bytes)', rpc_timeout=15, timeout=20)
        end = stamp()
        reply = decode(raw)
        if reply.get('timing_schema') != 5 or type(reply.get('unix_ms')) is not int:
            raise ValueError('timing v5 requires the upgraded NEAT Lyquid; no transactions sent')
        remote = reply['unix_ms'] * 1_000_000
        attempts.append(dict(request=start, response=end, node_id=reply['node_id'], node_unix_ms=reply['unix_ms'],
                             offset_lower_ns=start['monotonic_ns']-remote-1_000_000,
                             offset_upper_ns=end['monotonic_ns']-remote))
    return min(attempts, key=lambda a:a['offset_upper_ns']-a['offset_lower_ns'])


def live_finalized(source, count, api, timeout=3600, poll_seconds=1):
    """Stream only blocks crossing finalized after this observer's baseline.

    t_F is the first successful RPC observation covering the block, not an exact
    consensus transition timestamp. Save the observation gap and RPC duration.
    """
    if source['family'] == 'svm':
        yield from live_solana_finalized(source, count, api, timeout, poll_seconds)
        return
    if source['family'] != 'evm':
        raise ValueError('unsupported live source family')
    deadline = time.monotonic()+timeout
    def read():
        start = stamp()
        head = api.rpc(source['rpc'], 'eth_getBlockByNumber', ['finalized', False])
        end = stamp()
        if not head or not head.get('hash'):
            raise ValueError('finalized head unavailable')
        return head, start, end
    head, _, previous = read()
    cursor = api.integer(head['number'])
    emitted = 0
    while emitted < count:
        if time.monotonic() >= deadline:
            raise TimeoutError(f'live source sampling timed out after {emitted}/{count} messages')
        time.sleep(poll_seconds)
        head, query, observed = read()
        height = api.integer(head['number'])
        if height < cursor:
            raise ValueError('finalized head regressed')
        for position in range(cursor+1, height+1):
            block = api.rpc(source['rpc'], 'eth_getBlockByNumber', [hex(position), False])
            if not block or api.integer(block['number']) != position:
                raise ValueError('newly finalized block unavailable')
            if position == height and block['hash'] != head['hash']:
                raise ValueError('finalized head hash mismatch')
            for transfer in sorted(api.transfer_candidates(source, {'hash':block['hash']}), key=api.rank):
                if transfer['position'] != position or transfer['block_hash'] != block['hash']:
                    raise ValueError('candidate differs from finalized block')
                receipt = api.rpc(source['rpc'], 'eth_getTransactionReceipt', [transfer['reference']])
                if not receipt or api.integer(receipt['status']) != 1:
                    continue
                if receipt['blockHash'] != block['hash']:
                    raise ValueError('source receipt differs from finalized block')
                transfer.pop('t_inc_ns', None)
                transfer['finality'] = dict(observed=observed, query_started=query,
                    previous_observation=previous, finalized_head=head,
                    semantics='first_rpc_observation_of_finalized_block', poll_seconds=poll_seconds)
                yield transfer
                emitted += 1
                if emitted == count:
                    return
        cursor, previous = height, observed


def live_solana_finalized(source, count, api, timeout=3600, poll_seconds=1):
    """Observe newly finalized produced slots; skipped slots contain no messages."""
    deadline = time.monotonic()+timeout

    def read():
        start = stamp()
        slot = api.rpc(source['rpc'], 'getSlot', [{'commitment': 'finalized'}])
        end = stamp()
        if type(slot) is not int or slot < 0:
            raise ValueError('invalid finalized Solana slot')
        return slot, start, end

    cursor, _, previous = read()
    emitted = 0
    while emitted < count:
        if time.monotonic() >= deadline:
            raise TimeoutError(f'live source sampling timed out after {emitted}/{count} messages')
        time.sleep(poll_seconds)
        height, query, observed = read()
        if height < cursor:
            raise ValueError('finalized slot regressed')
        if height == cursor:
            previous = observed
            continue
        slots = api.rpc(source['rpc'], 'getBlocks', [cursor+1, height, {'commitment': 'finalized'}])
        if (not isinstance(slots, list) or
                any(type(slot) is not int or not cursor < slot <= height for slot in slots) or
                slots != sorted(set(slots)) or not slots or slots[-1] != height):
            raise ValueError('invalid finalized Solana block range')
        for slot in slots:
            for transfer in sorted(api.transfer_candidates(source, {'slot': slot}), key=api.rank):
                if transfer['position'] != slot:
                    raise ValueError('candidate differs from finalized Solana slot')
                transfer.pop('t_inc_ns', None)
                transfer['finality'] = dict(observed=observed, query_started=query,
                    previous_observation=previous, finalized_head={'slot': height},
                    semantics='first_rpc_observation_of_finalized_slot', poll_seconds=poll_seconds)
                yield transfer
                emitted += 1
                if emitted == count:
                    return
        cursor, previous = height, observed


def record_entry(row, attempt, reply):
    if reply.get('timing_schema') != 5 or type(reply.get('entered_ms')) is not int:
        raise ValueError('missing proposer entry timing v5')
    attempt['proposer_entered_unix_ms'] = reply['entered_ms']
    attempt['proposer_node_id'] = reply['node_id']
    # A later success must never stand in for an unobserved first attempt.
    if len(row['attest_attempts']) == 1:
        row['t_P'] = dict(unix_ms=reply['entered_ms'], node_id=reply['node_id'],
                          clock='proposer_system_time_ms', semantics='first_certification_function_entry',
                          controller_causal_lower_ns=attempt['started_ns'],
                          controller_causal_upper_ns=time.monotonic_ns())


T2_DEFINITION = 't_A_observed_minus_t_P_calibrated_midpoint'
CLOCK_ASSUMPTION = ('In-run proposer/controller clock offset stays within the envelope of the before/after '
                    'clock-probe intervals; intersect with first-call causal bounds and use interval midpoint.')


def finish(row):
    """Retain same-clock finality latency; primary T2 awaits both calibration probes."""
    row['t2_ms'] = None
    row['timing_schema'] = 5
    row['t2_definition'] = T2_DEFINITION
    row['proposer_timing_complete'] = False
    if row.get('status') != 'verified':
        return row
    f = row.get('t_F', {}).get('observed', {}).get('monotonic_ns')
    a = row.get('t_A', {}).get('monotonic_ns')
    if f is not None and a is not None:
        if a < f:
            raise ValueError('Accepted observation precedes finality observation')
        row['tF_to_tA_ms'] = (a-f)/1e6
    p = row.get('t_P')
    if p and a is not None and 'controller_causal_upper_ns' in p and 'controller_causal_lower_ns' in p:
        row['proposer_to_accepted_causal_bounds_ms'] = [
            max(0, (a-p['controller_causal_upper_ns'])/1e6),
            (a-p['controller_causal_lower_ns'])/1e6]
    return row


def calibrate(row, probes):
    """Never substitute a later proposer entry or an uncalibrated clock difference."""
    for key in ('t2_calibration_error', 't2_calibration_envelope_ms',
                't2_clock_independent_causal_bounds_ms', 'tF_to_tP_estimate_ms'):
        row.pop(key, None)
    row['t2_calibration_assumption'] = CLOCK_ASSUMPTION
    try:
        finish(row)
        if row.get('status') != 'verified':
            row['t2_calibration_error'] = 'not_verified'
            return row
        p, a = row['t_P'], row['t_A']['monotonic_ns']
        before, after = probes['before'], probes['after']
        if p['node_id'] != before['node_id'] or before['node_id'] != after['node_id']:
            raise ValueError('clock probe node differs from first proposer')
        offlo = min(before['offset_lower_ns'], after['offset_lower_ns'])
        offhi = max(before['offset_upper_ns'], after['offset_upper_ns'])
        raw = p['unix_ms']*1_000_000
        lo = max(raw+offlo, p['controller_causal_lower_ns'])
        hi = min(raw+1_000_000+offhi, p['controller_causal_upper_ns'], a)
        if lo > hi:
            raise ValueError('clock interval conflicts with first-call causality')
        low, high = (a-hi)/1e6, (a-lo)/1e6
        causal = [max(0, (a-p['controller_causal_upper_ns'])/1e6),
                  (a-p['controller_causal_lower_ns'])/1e6]
        if not 0 <= causal[0] <= low <= high <= causal[1]:
            raise ValueError('calibration lies outside causal bounds')
        row['t2_ms'] = (low+high)/2
        row['t2_calibration_envelope_ms'] = [low, high]
        row['t2_clock_independent_causal_bounds_ms'] = causal
        row['proposer_timing_complete'] = True
        if 'tF_to_tA_ms' in row:
            row['tF_to_tP_estimate_ms'] = row['tF_to_tA_ms']-row['t2_ms']
    except (KeyError, TypeError, ValueError) as error:
        row['t2_ms'] = None
        row['proposer_timing_complete'] = False
        row['t2_calibration_error'] = type(error).__name__+': '+str(error)
    return row


def calibration_summary(rows, percentile):
    def stats(values):
        return dict(samples=len(values), p50=percentile(values, .5), p95=percentile(values, .95))
    calibrated = [r for r in rows if r.get('status') == 'verified' and r.get('t2_ms') is not None]
    return dict(calibrated=len(calibrated), excluded=len(rows)-len(calibrated),
                assumption=CLOCK_ASSUMPTION,
                lower_ms=stats([r['t2_calibration_envelope_ms'][0] for r in calibrated]),
                upper_ms=stats([r['t2_calibration_envelope_ms'][1] for r in calibrated]),
                tF_to_tA_ms=stats([r['tF_to_tA_ms'] for r in rows if 'tF_to_tA_ms' in r]),
                maximum_half_width_ms=max(((r['t2_calibration_envelope_ms'][1]-
                    r['t2_calibration_envelope_ms'][0])/2 for r in calibrated), default=None))
