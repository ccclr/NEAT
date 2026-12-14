"""Read-only selection of 500 real, finalized native AVAX transfers for replay.

No signing material is loaded. Source transactions are verified against two
independent public RPC providers. Destination logs and local submission evidence
are exclusions, not inputs to latency measurement.
"""
import asyncio
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import aiohttp
sys.path.insert(0,'/home/ccclr0302/neat-fourchain/upgrades/reconfiguration-active-threshold-20261126')
import common as c

sys.path.insert(0, str(c.OUT/'measurement-runtime'))
import transfers as t
os.environ['PATH'] = '/home/ccclr0302/.foundry/bin:' + os.environ['PATH']

COUNT = 603
SOURCE = 'https://api.avax.network/ext/bc/C/rpc'
SOURCE_CHECK = 'https://avalanche-c-chain-rpc.publicnode.com'
BASE = 'https://mainnet.base.org'
BASE_CHECK = 'https://base-rpc.publicnode.com'
READ_METHODS = {'eth_chainId', 'eth_getBlockByNumber', 'eth_getBlockByHash',
                'eth_getTransactionReceipt', 'eth_getTransactionByHash',
                'eth_getTransactionCount', 'eth_call', 'eth_getLogs'}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2)+'\n')


class Reader:
    def __init__(self, session):
        self.session = session
        self.semaphore = asyncio.Semaphore(6)
        self.calls = {}
        self.retries = []
        self.rate_locks = {}
        self.next_request = {}

    async def pace(self, url):
        lock = self.rate_locks.setdefault(url, asyncio.Lock())
        async with lock:
            await asyncio.sleep(max(0, self.next_request.get(url, 0)-time.monotonic()))
            self.next_request[url] = time.monotonic() + (.5 if url == BASE else .1)

    async def preload(self,url,method,params_list):
        if not hasattr(self,'cache'): self.cache={}
        params_list=[params for params in params_list if (url,method,tuple(params)) not in self.cache]
        for off in range(0,len(params_list),10):
            params=params_list[off:off+10]
            body=[dict(jsonrpc='2.0',id=i,method=method,params=par) for i,par in enumerate(params)]
            for delay in [0.7, 2, 6, 15, 40, 80]:
                await asyncio.sleep(delay)
                try:
                    async with self.session.post(url,json=body) as res:
                        res.raise_for_status()
                        response=await res.json(content_type=None)
                    values={v['id']:v['result'] for v in response}
                    assert set(values)==set(range(len(params))) and all(values.values())
                    for i,par in enumerate(params):self.cache[url,method,tuple(par)]=values[i]
                    self.calls[method]=self.calls.get(method,0)+len(params)
                    break
                except (aiohttp.ClientError,TimeoutError,KeyError,TypeError,ValueError,AssertionError):
                    if delay==80: raise
    async def rpc(self, url, method, params):
        if hasattr(self,'cache') and method in ('eth_getBlockByNumber','eth_getTransactionByHash','eth_getTransactionReceipt') and (url,method,tuple(params)) in self.cache:
            return self.cache[url,method,tuple(params)]
        assert method in READ_METHODS, 'Selection permits read-only RPC methods only'
        for attempt, delay in enumerate([0, .5, 1, 2, 4]):
            if delay:
                await asyncio.sleep(delay)
            try:
                await self.pace(url)
                async with self.semaphore:
                    self.calls[method] = self.calls.get(method, 0)+1
                    async with self.session.post(url, json=dict(jsonrpc='2.0', id=1,
                            method=method, params=params)) as response:
                        response.raise_for_status()
                        reply = await response.json(content_type=None)
                if 'error' in reply:
                    raise ValueError(json.dumps(reply['error']))
                return reply['result']
            except (aiohttp.ClientError, TimeoutError, ValueError) as error:
                if isinstance(error, aiohttp.ClientResponseError) and error.status == 429:
                    self.next_request[url] = max(self.next_request.get(url, 0),
                                                 time.monotonic()+5*(attempt+1))
                self.retries.append(dict(at=now(), provider=url, method=method,
                    attempt=attempt, error_type=type(error).__name__, message=str(error)[:500]))
                if attempt == 4:
                    raise


def native_candidates(block):
    result = []
    height = int(block['number'], 16)
    for index, tx in enumerate(block['transactions']):
        assert int(tx['transactionIndex'], 16) == index
        assert tx['blockHash'] == block['hash'] and int(tx['blockNumber'], 16) == height
        if tx.get('chainId'):
            assert int(tx['chainId'], 16) == 43114
        if tx.get('input') == '0x' and tx.get('to') and int(tx['value'], 16) > 0:
            transfer = dict(reference=tx['hash'], index=index, position=height,
                block_hash=block['hash'], sender=tx['from'].lower(),
                recipient=tx['to'].lower(), amount=int(tx['value'], 16))
            result.append((transfer, tx))
    return sorted(result, key=lambda item: t.rank(item[0]))


def submission_exclusions():
    ids, inventory = set(), []
    files = list(c.RESULT.rglob('samples.jsonl'))
    evidence = c.RESULT/'evidence'
    if evidence.exists():
        files += list(evidence.rglob('intent.json'))+list(evidence.rglob('submitted.json'))
    for path in sorted(set(files)):
        raw = path.read_bytes()
        inventory.append(dict(path=str(path), sha256=hashlib.sha256(raw).hexdigest()))
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()] if path.suffix == '.jsonl' else [json.loads(raw)]
        for row in rows:
            if row.get('source_message_id'):
                ids.add(row['source_message_id'].lower())
            if path.name == 'submitted.json' and path.parent.name.startswith('0x'):
                ids.add(path.parent.name.lower())
    for path in c.RESULT.rglob('offers.jsonl'):
        for line in path.read_text().splitlines():
            row=json.loads(line);ids.add((row.get('message_id') or row['source_message_id']).lower())
    return ids, inventory


async def main():
    assert c.read(c.OUT/'formal-100s-retry3-epoch13/baseline-ready.json')['ready']
    cfg = c.read(c.OUT/'measurement-config.json')
    plan = c.read(c.OUT/'registration-plan.json')
    assert cfg['source']['identity'] == '43114' and cfg['destination']['identity'] == '8453'
    assert cfg['lyquid_contract'] == plan['companion'] and cfg['destination']['verifier'] == plan['receiver']
    output=Path.cwd()/'formal603'
    output.mkdir()
    global CURRENT_OUTPUT
    CURRENT_OUTPUT = output
    started = now()
    local_ids, local_inventory = submission_exclusions()
    save(output/'local-submission-exclusions.json', dict(message_ids=sorted(local_ids), files=local_inventory))
    rejected, selected, source_blocks = [], [], {}
    timeout = aiohttp.ClientTimeout(total=25)
    async with aiohttp.ClientSession(timeout=timeout, headers={
            'Content-Type': 'application/json', 'User-Agent': 'curl/8.5.0'}) as session:
        reader = Reader(session)
        identities = await asyncio.gather(*[reader.rpc(url, 'eth_chainId', [])
            for url in [SOURCE, SOURCE_CHECK, BASE, BASE_CHECK]])
        assert list(map(lambda x: int(x, 16), identities)) == [43114, 43114, 8453, 8453]
        source_heads = await asyncio.gather(*[reader.rpc(url, 'eth_getBlockByNumber', ['finalized', False])
                                             for url in [SOURCE, SOURCE_CHECK]])
        source_limit = min(int(h['number'], 16) for h in source_heads)
        source_pins = await asyncio.gather(*[reader.rpc(url, 'eth_getBlockByNumber', [hex(source_limit), False])
                                            for url in [SOURCE, SOURCE_CHECK]])
        assert source_pins[0]['hash'] == source_pins[1]['hash']
        save(output/'source-finalized-snapshot.json', dict(at=now(), providers=[SOURCE, SOURCE_CHECK],
             finalized_heads=source_heads, pinned_height=source_limit, pinned_headers=source_pins,
             semantics='Already finalized at selection; first finality transition time was not measured'))

        exclusions={s['message_id'] for s in json.loads(Path('../../faults-gcp-20261127/paired-faults-extra/candidate-snapshot.json').read_text())['samples']}
        import single_rr
        history = json.loads(Path('../regional-netem/accepted-before-sampling.json').read_text())
        assert history['receiver'] == single_rr.R['receiver']
        accepted = history['messages']
        exclusions.update(local_ids)
        exclusions.update(accepted)
        for previous in Path.cwd().parent.glob('*/formal603/candidates.jsonl'):
            exclusions.update(json.loads(line)['message_id'] for line in previous.read_text().splitlines())
        seen = set()

        async def verify_candidate(transfer, tx):
            reference = transfer['reference']
            primary_receipt, other_tx, other_receipt = await asyncio.gather(
                reader.rpc(SOURCE, 'eth_getTransactionReceipt', [reference]),
                reader.rpc(SOURCE_CHECK, 'eth_getTransactionByHash', [reference]),
                reader.rpc(SOURCE_CHECK, 'eth_getTransactionReceipt', [reference]))
            assert primary_receipt and other_tx and other_receipt
            if int(primary_receipt['status'], 16) != 1:
                rejected.append(dict(reference=reference, reason='source_transaction_reverted'))
                return None
            assert int(other_receipt['status'], 16) == 1
            for receipt in [primary_receipt, other_receipt]:
                assert receipt['transactionHash'].lower() == reference.lower()
                assert receipt['blockHash'] == transfer['block_hash']
                assert int(receipt['blockNumber'], 16) == transfer['position']
                assert int(receipt['transactionIndex'], 16) == transfer['index']
                assert receipt['from'].lower() == transfer['sender'] and receipt['to'].lower() == transfer['recipient']
            for key in ['hash', 'blockHash', 'blockNumber', 'transactionIndex', 'from', 'to', 'value', 'input']:
                assert str(other_tx[key]).lower() == str(tx[key]).lower(), 'Independent transaction mismatch: '+key
            message_id, payload = await asyncio.to_thread(t.encode, cfg['source'], transfer)
            message_id = message_id.lower()
            assert len(bytes.fromhex(payload[2:])) == 256
            if message_id in exclusions:
                rejected.append(dict(reference=reference, message_id=message_id, reason='previously_accepted_or_locally_attempted'))
                return None
            payload_hash = await asyncio.to_thread(c.cast, 'keccak', payload)
            input_data = await asyncio.to_thread(c.cast, 'abi-encode', 'f(bytes32,string,string,uint256,bytes)',
                message_id, '43114', reference, str(transfer['index']), payload)
            return dict(source_transfer=transfer, message_id=message_id, payload=payload,
                payload_hash=payload_hash, input_data=input_data, proof=dict(
                    primary_transaction=tx, primary_receipt=primary_receipt,
                    independent_transaction=other_tx, independent_receipt=other_receipt,
                    providers=[SOURCE, SOURCE_CHECK], verified_at=now()))

        scanned = 0
        oldest = source_limit
        all_heights=range(101620000,101630000)
        for off in range(0,len(all_heights),48):
            heights=all_heights[off:off+48]
            await reader.preload(SOURCE,'eth_getBlockByNumber',[[hex(n),True] for n in heights])
            blocks=[await reader.rpc(SOURCE,'eth_getBlockByNumber',[hex(n),True]) for n in heights]
            refs=[[tr['reference']] for block in blocks for tr,tx in native_candidates(block)]
            await asyncio.gather(reader.preload(SOURCE,'eth_getTransactionReceipt',refs),reader.preload(SOURCE_CHECK,'eth_getTransactionByHash',refs))
            await reader.preload(SOURCE_CHECK,'eth_getTransactionReceipt',refs)
            for height, block in zip(heights, blocks):
                assert block and int(block['number'], 16) == height and height <= source_limit
                scanned += 1
                oldest = height
                candidates = native_candidates(block)
                for offset in range(0, len(candidates), 12):
                    batch = candidates[offset:offset+12]
                    verified = await asyncio.gather(*[verify_candidate(*candidate) for candidate in batch])
                    for row in verified:
                        if row is None:
                            continue
                        assert row['message_id'] not in seen
                        seen.add(row['message_id'])
                        selected.append(row)
                        if len(selected) == COUNT:
                            break
                    if len(selected) == COUNT:
                        break
                if candidates:
                    source_blocks[height] = {**block, 'transactions': [tx['hash'] for tx in block['transactions']]}
                if len(selected) == COUNT:
                    break
            progress = dict(stage='selecting', selected=len(selected), requested=COUNT,
                            scanned_blocks=scanned, last_scanned_block=oldest)
            save(output/'progress.json', progress)
            print(json.dumps(progress), flush=True)
            if len(selected) == COUNT:
                break
        assert len(selected) == COUNT, 'Insufficient eligible transfers in the historical benchmark height set'
        selected.sort(key=lambda row: (row['source_transfer']['position'], t.rank(row['source_transfer'])))
        chosen_heights = sorted({row['source_transfer']['position'] for row in selected})
        await asyncio.gather(*[reader.preload(url,'eth_getBlockByNumber',[[hex(n),False] for n in chosen_heights]) for url in [SOURCE,SOURCE_CHECK]])
        for offset in range(0, len(chosen_heights), 24):
            async def check_block(height):
                primary, secondary = await asyncio.gather(*[reader.rpc(url, 'eth_getBlockByNumber', [hex(height), False])
                                                            for url in [SOURCE, SOURCE_CHECK]])
                assert primary['hash'] == secondary['hash'] == source_blocks[height]['hash']
                assert primary['transactions'] == secondary['transactions'] == source_blocks[height]['transactions']
                save(output/'source-blocks'/f'{height}.json', dict(primary=primary, independent=secondary))
            await asyncio.gather(*[check_block(n) for n in chosen_heights[offset:offset+24]])
        final_source_headers = await asyncio.gather(*[reader.rpc(url, 'eth_getBlockByNumber', [hex(source_limit), False])
                                                      for url in [SOURCE, SOURCE_CHECK]])
        assert all(h['hash'] == source_pins[0]['hash'] for h in final_source_headers)
        rows = []
        for index, selected_row in enumerate(selected, 1):
            proof = selected_row.pop('proof')
            proof_path = output/'source-proofs'/(selected_row['message_id']+'.json')
            save(proof_path, proof)
            rows.append(dict(ordinal=index, sampling_mode='historical_replay', **selected_row,
                source_proof=dict(relative_path=str(proof_path.relative_to(output)), sha256=c.digest(proof_path)),
                source_finality_snapshot=dict(height=source_limit, block_hash=source_pins[0]['hash'],
                    semantics='Historical transfer finalized before selection; not a live t_F observation')))
        (output/'candidates.jsonl').write_text(''.join(json.dumps(row, separators=(',', ':'))+'\n' for row in rows))
        assert len({r['message_id'] for r in rows})==COUNT
        print('new source samples verified',len(rows),flush=True)

asyncio.run(main())
