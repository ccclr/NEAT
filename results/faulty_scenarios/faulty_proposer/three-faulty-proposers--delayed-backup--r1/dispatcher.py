from multi import GlobalRoute
import asyncio,json,random,time
import aiohttp
from types import SimpleNamespace

def abi_bytes(value):
    data = bytes.fromhex(value.removeprefix('0x'))
    start = int.from_bytes(data[:32], 'big')
    length = int.from_bytes(data[start:start + 32], 'big')
    return data[start + 32:start + 32 + length]

class NodeRPC:

    def __init__(self, session, node):
        self.session, self.node = (session, node)
        self.pending = {}
        self.lock = asyncio.Lock()
        self.ws = None
        self.counter = 0

    async def reader(self, ws):
        try:
            async for frame in ws:
                if frame.type != aiohttp.WSMsgType.TEXT:
                    break
                value = json.loads(frame.data)
                future = self.pending.pop(value.get('id'), None)
                if future and (not future.done()):
                    if 'error' in value:
                        future.set_exception(RuntimeError(str(value['error'])))
                    else:
                        future.set_result(value['result'])
        finally:
            for future in list(self.pending.values()):
                if not future.done():
                    future.set_exception(ConnectionError('node websocket closed'))
            self.pending.clear()

    async def call(self, address, data, timeout, *, message_id=None):
        # Establish the deadline before waiting for the socket or its send lock.
        deadline_ms = time.time_ns() // 1_000_000 + int(timeout * 1000) if message_id else None
        async with asyncio.timeout(timeout):
            return await self._call(address, data, timeout, message_id, deadline_ms)

    async def _call(self, address, data, timeout, message_id, deadline_ms):
        async with self.lock:
            if self.ws is None or self.ws.closed:
                self.ws = await self.session.ws_connect(self.node)
                self.reader_task = asyncio.create_task(self.reader(self.ws))
            self.counter += 1
            key = self.counter
            future = asyncio.get_running_loop().create_future()
            self.pending[key] = future
            args = dict(to=address, data=data)
            params = [args, 'latest']
            method = 'eth_call'
            if message_id:
                args['neatTraceId'] = message_id
                params.append(deadline_ms)
                method = 'neat_certifyUntil'
            try:
                await self.ws.send_json(dict(jsonrpc='2.0', id=key, method=method, params=params))
            except BaseException:
                self.pending.pop(key, None)
                raise
        try:
            value = await asyncio.wait_for(future, timeout)
            return json.loads(abi_bytes(value))
        finally:
            self.pending.pop(key, None)

class Dispatcher:
    def __init__(self, session, route):
        self.names = sorted(route["endpoints"], key=lambda n:int(n[4:]))
        self.nodes = [NodeRPC(session,route["endpoints"][n]) for n in self.names]
        self.config = {"lyquid_contract":route["source_contract"]}
        self.switched = asyncio.Event()
        self.global_route = GlobalRoute([self.names.index(n) for n in route['proposer_order']])
        self.args = SimpleNamespace(failover_timeout=3,hedge_delay=1.5)

    async def attempt(self, fact, node, row, timeout):
        trace = dict(node=node, region=self.names[node], start_s=time.monotonic() - row['started_abs'])
        row['attempts'].append(trace)
        try:
            message = fact.get('message_id') or row.get('message')
            if not message:
                raise ValueError('certification attempt requires the message ID')
            trace['message'] = message
            reply = await self.nodes[node].call(self.config['lyquid_contract'], fact['calldata'], timeout, message_id=message)
            if reply.get('certification_error'):
                raise RuntimeError(reply['certification_error'])
            assert reply.get('ticket')
            trace.update(status='certified', inside_ms=reply['certified_ms'] - reply['entered_ms'])
            return (node, reply)
        except asyncio.CancelledError:
            trace['status'] = 'cancelled_wait_only'
            raise
        except Exception as error:
            # A transport error does not prove the remote call stopped. Allow its
            # original lease to expire before round-robin tries another proposer.
            if isinstance(error, (ConnectionError, OSError, aiohttp.ClientError)):
                await asyncio.sleep(max(0, row['started_abs'] + trace['start_s'] + timeout - time.monotonic()))
            trace.update(status='failed', error=type(error).__name__ + ': ' + str(error)[:200])
            return None
        finally:
            trace['end_s'] = time.monotonic() - row['started_abs']

    async def shared_failover(self, fact, row, deadline):
        primary, backup = self.names.index('node1'), self.names.index('node3')
        if not self.switched.is_set():
            primary_task = asyncio.create_task(self.attempt(fact, primary, row, self.args.failover_timeout))
            notice = asyncio.create_task(self.switched.wait())
            try:
                await asyncio.wait((primary_task, notice), return_when=asyncio.FIRST_COMPLETED)
                if primary_task.done():
                    result = primary_task.result()
                    if result:
                        return result
                    error = row['attempts'][-1].get('error', '').lower()
                    if not self.switched.is_set() and ('timeout' in error or 'expired' in error):
                        row['triggered_switch_at'] = time.monotonic()
                        self.switched.set()
                else:
                    row['rerouted_at'] = time.monotonic()
            finally:
                for task in (primary_task, notice):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(primary_task, notice, return_exceptions=True)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        # The primary detection timer does not limit the elected proposer.
        return await self.attempt(fact, backup, row, remaining)

    async def certify(self, fact, row, policy, timeout):
        deadline = time.monotonic() + timeout
        if policy in ('global_ordered','global_random'):
            return await self.global_route.certify(self.attempt,fact,row,deadline,self.args.failover_timeout)
        if policy == "shared_node3":
            return await self.shared_failover(fact, row, deadline)
        order = list(range(16))
        if policy == 'round_robin_skip_node2':
            order = [i for i, name in enumerate(self.names) if name != 'node2']
            if [self.names[i] for i in order[:2]] != ['node1', 'node3']:
                raise ValueError('route requires node1 and node3 as the first two proposers')
        if policy == 'random_permutation':
            other = list(range(1, 16))
            random.Random(f"{row['repeat']}:{row['request_index']}").shuffle(other)
            order = [0] + other
        if policy in ('fixed', 'single'):
            return await self.attempt(fact, 0, row, timeout)
        if policy != 'delayed_backup':
            for node in order:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                result = await self.attempt(fact, node, row, min(self.args.failover_timeout, remaining))
                if result:
                    return result
            return None
        tasks = []
        next_launch = time.monotonic()
        try:
            for node in order[:4]:
                await asyncio.sleep(max(0, next_launch - time.monotonic()))
                task = asyncio.create_task(self.attempt(fact, node, row, max(0.01, deadline - time.monotonic())))
                tasks.append(task)
                next_launch += self.args.hedge_delay
                stop = min(next_launch, deadline)
                while time.monotonic() < stop:
                    pending = [t for t in tasks if not t.done()]
                    if not pending:
                        break
                    done, _ = await asyncio.wait(pending, timeout=max(0, stop - time.monotonic()), return_when=asyncio.FIRST_COMPLETED)
                    for item in done:
                        result = item.result()
                        if result:
                            return result
                for item in tasks:
                    if item.done() and (not item.cancelled()) and item.result():
                        return item.result()
            pending = [t for t in tasks if not t.done()]
            while pending and time.monotonic() < deadline:
                done, _ = await asyncio.wait(pending, timeout=max(0, deadline - time.monotonic()), return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    break
                for item in done:
                    if item.result():
                        return item.result()
                pending = [t for t in pending if not t.done()]
            return None
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

