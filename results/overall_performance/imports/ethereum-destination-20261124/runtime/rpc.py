"""HTTP requests, WebSocket subscriptions and node calls for NEAT experiments."""
import asyncio
import atexit
import functools
import json
import os
from pathlib import Path
import queue
import ssl
import subprocess
import threading
import time
import urllib.request
from urllib.parse import urlsplit, urlunsplit


def command(*args, timeout=120):
    try:
        result = subprocess.run(args, check=True, text=True, capture_output=True, timeout=timeout,
                                env={**os.environ, "NO_DNA": "1"})
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        # Never persist an exception containing the private-key command argument.
        message = str(getattr(error, "stderr", None) or "command failed or timed out")
        for index, arg in enumerate(args[:-1]):
            if arg == "--private-key":
                message = message.replace(args[index + 1], "[redacted]")
        raise RuntimeError(f"{Path(args[0]).name}: {message}") from None
    return result.stdout.strip()


def rpc(url, method, params, *, headers=None):
    # One shared, read-only source cache for the controller and all Ethereum peers.
    if url == 'http://10.128.0.3:15690/':
        headers = {**(headers or {}), 'x-neat-source-chain': '1'}
    elif headers is None and url.startswith('https://'):
        from deployment_rpc import rpc as checked_read
        return checked_read(url, method, params)
    request = urllib.request.Request(url, json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode(),
                                     {"Content-Type": "application/json", "User-Agent": "lyquor-neat-benchmark/1.0",
                                      **(headers or {})})
    with urllib.request.urlopen(request, timeout=8) as response:
        value = json.load(response)
    if "error" in value:
        raise ValueError(f"{method}: {value['error']}")
    return value["result"]


def integer(value):
    return int(value, 0) if isinstance(value, str) else int(value)


class SharedNodeCalls:
    """One loop and one multiplexed WebSocket per node endpoint, across caller threads."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.connections = {}
        self.next_id = 0
        self.closed = False
        self.thread = threading.Thread(target=self.loop.run_forever, name='neat-node-rpc', daemon=True)
        self.thread.start()

    async def _connect(self, url, state):
        import aiohttp

        async with state['lock']:
            if state.get('ws') is not None and not state['ws'].closed:
                return state['ws']
            if state.get('session') is not None:
                await state['session'].close()
            cafile = os.environ.get('SSL_CERT_FILE')
            context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
            session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context))
            state['session'] = session
            try:
                ws = await session.ws_connect(url)
            except BaseException:
                await session.close()
                raise
            state['ws'] = ws
            state['reader'] = asyncio.create_task(self._read(state, ws))
            return ws

    @staticmethod
    def _fail_pending(state, ws, reason):
        for request_id, (future, connection, trace) in list(state['pending'].items()):
            if connection is ws:
                state['pending'].pop(request_id)
                if not future.done():
                    future.set_exception(RuntimeError(reason))

    async def _read(self, state, ws):
        import aiohttp

        try:
            async for frame in ws:
                if frame.type != aiohttp.WSMsgType.TEXT:
                    raise RuntimeError('node WebSocket returned a non-text RPC response')
                reply = json.loads(frame.data)
                if not isinstance(reply, dict):
                    raise ValueError('node WebSocket returned an invalid RPC response')
                pending = state['pending'].pop(reply.get('id'), None)
                if pending is None:
                    continue  # Late timed-out replies and notifications cannot satisfy another request.
                future, connection, trace = pending
                if connection is not ws or future.done():
                    continue
                if trace is not None:
                    trace['ws_received_ns'] = time.monotonic_ns()
                if 'error' in reply:
                    error = reply['error']
                    if isinstance(error, dict):
                        message = f'eth_call rejected ({error.get("code")}): {error.get("message")}'
                    else:
                        message = 'node returned an invalid eth_call error response'
                    future.set_exception(RuntimeError(message))
                else:
                    future.set_result(reply.get('result'))
        except asyncio.CancelledError:
            raise
        except Exception:
            # Do not include endpoint URLs, which can contain private credentials.
            pass
        finally:
            if state.get('ws') is ws:
                state['ws'] = None
            self._fail_pending(state, ws, 'node WebSocket disconnected; eth_call outcome may be unknown; not replayed')
            await ws.close()

    async def _request(self, url, params, timeout, trace):
        state = self.connections.setdefault(url, dict(lock=asyncio.Lock(), pending={}))
        self.next_id += 1
        request_id = self.next_id
        try:
            async with asyncio.timeout(timeout):
                ws = await self._connect(url, state)
                if trace is not None:
                    trace['ws_connected_ns'] = time.monotonic_ns()
                    trace['shared_websocket'] = True
                future = self.loop.create_future()
                state['pending'][request_id] = (future, ws, trace)
                try:
                    await ws.send_json(dict(jsonrpc='2.0', id=request_id, method='eth_call', params=params))
                except BaseException:
                    # The request may have reached the node. Fail rather than reconnect/replay it.
                    state['pending'].pop(request_id, None)
                    future.cancel()
                    if state.get('ws') is ws:
                        state['ws'] = None
                    self._fail_pending(state, ws, 'node WebSocket send failed; outcome may be unknown; not replayed')
                    await ws.close()
                    raise
                if trace is not None:
                    trace['ws_sent_ns'] = time.monotonic_ns()
                return await future
        finally:
            item = state['pending'].pop(request_id, None)
            if item is not None and not item[0].done():
                item[0].cancel()

    def call(self, url, params, timeout, trace=None):
        if self.closed:
            raise RuntimeError('node RPC transport is closed')
        if trace is not None:
            trace['rpc_started_ns'] = time.monotonic_ns()
        future = asyncio.run_coroutine_threadsafe(self._request(url, params, timeout, trace), self.loop)
        try:
            return future.result(timeout=timeout+2)
        except TimeoutError:
            future.cancel()
            raise TimeoutError('node eth_call timed out; outcome may be unknown; not replayed') from None
        finally:
            if trace is not None:
                trace['rpc_returned_ns'] = time.monotonic_ns()

    async def _close(self):
        for state in self.connections.values():
            ws = state.get('ws')
            if ws is not None:
                self._fail_pending(state, ws, 'node RPC transport closed; pending calls not replayed')
                await ws.close()
            reader = state.get('reader')
            if reader is not None:
                await asyncio.gather(reader, return_exceptions=True)
            if state.get('session') is not None:
                await state['session'].close()

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            asyncio.run_coroutine_threadsafe(self._close(), self.loop).result(timeout=5)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=5)
            if not self.thread.is_alive():
                self.loop.close()


_shared_node_calls = None
_shared_node_calls_lock = threading.Lock()


def shared_websocket_call(url, params, timeout, trace=None):
    global _shared_node_calls
    with _shared_node_calls_lock:
        if _shared_node_calls is None:
            _shared_node_calls = SharedNodeCalls()
            atexit.register(_shared_node_calls.close)
    return _shared_node_calls.call(url, params, timeout, trace)


@functools.lru_cache(maxsize=16)
def w1_selector(command, signature):
    return bytes.fromhex(command('cast', 'sig', signature).removeprefix('0x'))


def w1_calldata(command, signature, args):
    """Encode the small, fixed W1 API without launching a process per message."""
    call = signature.split(')')[0] + ')'
    methods = {
        'certify_w1_timed(bytes)': ('bytes',),
        'certify_w1_timed_for(uint64,bytes)': ('uint64', 'bytes'),
        'submit_w1_certificate(bytes32)': ('bytes32',),
        'w1_timing_clock()': (),
    }
    types = methods.get(call)
    if types is None:
        return None
    if len(types) != len(args):
        raise ValueError('invalid W1 argument count')
    head, tail = bytearray(), bytearray()
    for kind, value in zip(types, args):
        if kind == 'uint64':
            number = int(value, 0) if isinstance(value, str) else int(value)
            if not 0 <= number < 2**64:
                raise ValueError('W1 chain ID exceeds uint64')
            head.extend(number.to_bytes(32, 'big'))
        else:
            raw = bytes.fromhex(str(value).removeprefix('0x'))
            if kind == 'bytes32':
                if len(raw) != 32:
                    raise ValueError('invalid W1 bytes32 argument')
                head.extend(raw)
            else:
                head.extend((32*len(types) + len(tail)).to_bytes(32, 'big'))
                tail.extend(len(raw).to_bytes(32, 'big'))
                tail.extend(raw)
                tail.extend(bytes(-len(raw) % 32))
    return '0x' + (w1_selector(command, call) + head + tail).hex()


def w1_bytes_result(result):
    raw = bytes.fromhex(result.removeprefix('0x'))
    if len(raw) < 64 or int.from_bytes(raw[:32], 'big') != 32:
        raise ValueError('invalid W1 bytes return offset')
    length = int.from_bytes(raw[32:64], 'big')
    if 64 + (length + 31)//32*32 != len(raw):
        raise ValueError('invalid W1 bytes return length')
    return '0x' + raw[64:64+length].hex()


def native_call(command, url, address, signature, *args, rpc_timeout=90, timeout=120, trace=None):
    if trace is not None:
        trace['encoding_started_ns'] = time.monotonic_ns()
    data = w1_calldata(command, signature, args)
    accelerated = data is not None
    if data is None:
        data = command('cast', 'calldata', signature, *map(str, args), timeout=timeout)
    tx = dict(to=address, data=data)
    if trace is not None:
        trace['calldata_ready_ns'] = time.monotonic_ns()
        tx['neatTraceId'] = trace['request_id']
    params = [tx, 'latest']
    if urlsplit(url).scheme in ('ws', 'wss') and (trace is None or trace['transport'] != 'cast'):
        result = shared_websocket_call(url, params, rpc_timeout, trace)
    else:
        params_json = json.dumps(params)
        if trace is not None:
            trace['rpc_started_ns'] = time.monotonic_ns()
        try:
            encoded = command('cast', 'rpc', '--rpc-timeout', str(rpc_timeout), '--rpc-url', url,
                              '--raw', 'eth_call', params_json, timeout=timeout)
        finally:
            if trace is not None:
                trace['rpc_returned_ns'] = time.monotonic_ns()
        result = json.loads(encoded)
    if not isinstance(result, str) or not result.startswith('0x'):
        raise ValueError('node eth_call returned invalid hex data')
    if ' returns ' in signature or ')(' in signature:
        if accelerated and signature.endswith('(bytes)'):
            result = w1_bytes_result(result)
        else:
            result = command('cast', 'abi-decode', signature, result, timeout=timeout)
    if trace is not None:
        trace['abi_decoded_ns'] = time.monotonic_ns()
    return result


async def traced_websocket_call(url, params, timeout, trace):
    import aiohttp

    cafile = os.environ.get('SSL_CERT_FILE')
    context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    request = dict(jsonrpc='2.0', id=trace['request_id'], method='eth_call', params=params)
    trace['rpc_started_ns'] = time.monotonic_ns()
    try:
        async with (asyncio.timeout(timeout),
                    aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context)) as session,
                    session.ws_connect(url) as ws):
            trace['ws_connected_ns'] = time.monotonic_ns()
            await ws.send_json(request)
            trace['ws_sent_ns'] = time.monotonic_ns()
            frame = await ws.receive()
            trace['ws_received_ns'] = time.monotonic_ns()
            if frame.type != aiohttp.WSMsgType.TEXT:
                raise RuntimeError('node WebSocket closed before returning an eth_call response')
            reply = json.loads(frame.data)
            if not isinstance(reply, dict) or reply.get('id') != request['id']:
                raise ValueError('node WebSocket returned a mismatched eth_call response')
            if 'error' in reply:
                rpc_error = reply['error']
                raise RuntimeError(f'eth_call rejected ({rpc_error["code"]}): {rpc_error["message"]}')
            return reply.get('result')
    finally:
        trace['rpc_returned_ns'] = time.monotonic_ns()


def websocket_url(chain):
    value = chain.get('ws')
    if value:
        if urlsplit(value).scheme not in ('ws', 'wss'):
            raise ValueError('subscription endpoint must use ws or wss')
        return value
    parts = urlsplit(chain['rpc'])
    if parts.scheme not in ('http', 'https'):
        raise ValueError('set an explicit ws endpoint for subscriptions')
    netloc = parts.netloc
    if chain['family'] == 'svm' and parts.hostname in ('localhost', '127.0.0.1') and parts.port == 8899:
        netloc = netloc.rsplit(':', 1)[0] + ':8900'
    # Standard public Solana/Anvil URLs share HTTP/WS paths. Other providers
    # (including Avalanche /rpc vs /ws) must set the explicit ws field.
    return urlunsplit(('wss' if parts.scheme == 'https' else 'ws', netloc, parts.path, parts.query, ''))


def evm_acceptance_address(destination):
    return destination.get('sink') or destination['verifier']


def subscription_plan(config, message_id):
    source, dest = config['source'], config['destination']
    if source['family'] == 'evm':
        src = [('source_heads', 'eth_subscribe', ['newHeads']),
               ('source_logs', 'eth_subscribe', ['logs', dict(address=source['contract'],
                                                              topics=[config['message_topic'], message_id])])]
    else:
        src = [('source_logs', 'logsSubscribe', [dict(mentions=[source['authority']]), dict(commitment='finalized')])]
    if dest['family'] == 'evm':
        dst = [('destination_logs', 'eth_subscribe', ['logs', dict(address=evm_acceptance_address(dest),
                                                                  topics=[config['accepted_topic'], message_id])])]
    else:
        dst = [('destination_logs', 'logsSubscribe', [dict(mentions=[dest['account']]), dict(commitment='confirmed')])]
    return [('source', websocket_url(source), src), ('destination', websocket_url(dest), dst)]


class SubscriptionInterrupted(RuntimeError):
    """An acknowledged subscription stopped delivering notifications."""


class Subscriptions:
    """One source and one destination connection, established before broadcasting.

    The asyncio thread timestamps and delivers notifications. Supplementary
    validation must not change those timestamps. Queue overflow,
    disconnects and subscription rejections stop the sample instead of hiding gaps.
    """
    def __init__(self, config, message_id, *, plan=None):
        self.plan = subscription_plan(config, message_id) if plan is None else plan
        self.timeout = float(config['timeout'])
        self.events = queue.Queue(maxsize=1024)
        self.tasks = []
        self.websockets = []
        self.session = None
        self.loop = None
        self.thread = None
        self.overflow = False
        self.source_event = None
        self.destination_event = None

    def _put(self, event):
        try:
            self.events.put_nowait(event)
        except queue.Full:
            self.overflow = True

    async def _receive(self, ws):
        import aiohttp
        message = await ws.receive()
        if message.type != aiohttp.WSMsgType.TEXT:
            raise RuntimeError('subscription connection closed or returned non-text data')
        value = json.loads(message.data)
        if not isinstance(value, dict):
            raise ValueError('invalid subscription response')
        return value

    def _notification(self, role, value, kinds):
        params = value.get('params', {})
        subscription = params.get('subscription')
        if value.get('method') not in ('eth_subscription', 'logsNotification', 'slotNotification') or subscription not in kinds:
            raise ValueError('unexpected subscription notification')
        self._put(dict(role=role, kind=kinds[subscription], received_ns=time.monotonic_ns(), received_unix_ns=time.time_ns(), result=params['result']))

    async def _read(self, role, ws, kinds):
        try:
            while True:
                self._notification(role, await self._receive(ws), kinds)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            self._put(dict(role='subscription_error', error=SubscriptionInterrupted(
                f'{role} subscription interrupted ({type(error).__name__}); sample cannot continue')))

    async def _open(self):
        try:
            import aiohttp
        except ImportError:
            raise RuntimeError('install benchmarks/neat/requirements.txt before measuring') from None
        cafile = os.environ.get('SSL_CERT_FILE')
        context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        self.session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context),
                                            timeout=aiohttp.ClientTimeout(total=None, sock_connect=10))
        for role, url, requests in self.plan:
            try:
                ws = await self.session.ws_connect(url, heartbeat=20, max_msg_size=32*1024*1024)
            except Exception as error:
                raise RuntimeError(f"{role} subscription setup failed ({type(error).__name__})") from None
            self.websockets.append(ws)
            kinds = {}
            for request_id, (kind, method, params) in enumerate(requests, 1):
                await ws.send_json(dict(jsonrpc='2.0', id=request_id, method=method, params=params))
                while True:
                    value = await self._receive(ws)
                    if value.get('id') == request_id:
                        if 'error' in value:
                            raise RuntimeError(f'{role} subscription rejected (code {value["error"].get("code")})')
                        subscription = value.get('result')
                        if type(subscription) not in (str, int):
                            raise ValueError('invalid subscription ID')
                        kinds[subscription] = kind
                        break
                    self._notification(role, value, kinds)
            self.tasks.append(asyncio.create_task(self._read(role, ws, kinds)))

    def start(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, name='neat-subscriptions', daemon=True)
        self.thread.start()
        setup = asyncio.run_coroutine_threadsafe(self._open(), self.loop)
        try:
            setup.result(timeout=min(self.timeout, 20))
        except TimeoutError:
            setup.cancel()
            self.close()
            raise TimeoutError("subscription handshake deadline exceeded; no source message sent") from None
        except Exception:
            setup.cancel()
            self.close()
            raise
        return self

    async def _close(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        try:
            # Handshake timeouts may leave a socket without a reader task.
            # Explicit close also releases aiohttp's detached WS connections.
            await asyncio.gather(*(asyncio.wait_for(ws.close(), 2) for ws in self.websockets),
                                 return_exceptions=True)
        finally:
            if self.session is not None:
                await self.session.close()

    def close(self):
        if self.loop is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(self._close(), self.loop).result(timeout=5)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                raise RuntimeError('subscription thread did not stop')
            self.loop.close()
            self.loop = None

    def submission_done(self, future):
        error = future.exception()
        if error is not None:
            self._put(dict(role='submission_error', error=error))

    def next_event(self, deadline):
        if self.overflow:
            raise RuntimeError('subscription queue overflow; sample cannot continue')
        remaining = deadline-time.monotonic()
        if remaining <= 0:
            raise TimeoutError("subscription observation deadline exceeded; delivery outcome may be unknown")
        try:
            event = self.events.get(timeout=remaining)
        except queue.Empty:
            raise TimeoutError('subscription observation deadline exceeded; delivery outcome may be unknown') from None
        if event['role'] in ('subscription_error', 'submission_error'):
            raise event['error']
        return event

    def wait_source(self, probe, reference):
        deadline = time.monotonic() + self.timeout
        # Both subscriptions were acknowledged before the source was sent;
        # notifications received while broadcasting are retained in the queue.
        while True:
            event = self.next_event(deadline)
            if event['role'] != 'source':
                # A unique message cannot be accepted before attest is invoked.
                continue
            result = event['result']
            if event['kind'] == 'source_logs':
                if 'value' in result:  # Solana logsNotification
                    if result['value'].get('signature') != reference:
                        continue
                    if result['value'].get('err') is not None:
                        raise ValueError('Solana source transaction failed')
                elif result.get('removed') or result.get('transactionHash', '').lower() != reference.lower():
                    continue
            self.source_event = event
            ready = probe()
            if ready is not None:
                return ready
            if 'value' in result:
                raise RuntimeError('finalized source notification has no verifiable transaction; stop without polling')

    def wait_destination(self, validate):
        deadline = time.monotonic() + self.timeout
        while True:
            event = self.next_event(deadline)
            if event['role'] != 'destination':
                continue
            accepted = validate(event['result'])
            if accepted is not None:
                self.destination_event = event
                return accepted, event['received_ns']

    def wait_evm_source(self, reference, validate_log, confirmations):
        """Use the message log and a contiguous subscribed header chain only.

        Missing headers are not replaced by a timer or an HTTP lookup. A removed
        message or a replacement header invalidates the affected observation.
        The caller verifies the receipt and canonical block after observation.
        """
        deadline = time.monotonic() + self.timeout
        headers = {}
        ready = None
        while True:
            event = self.next_event(deadline)
            if event['role'] != 'source':
                continue
            value = event['result']
            if event['kind'] == 'source_logs':
                if value.get('transactionHash', '').lower() != reference.lower():
                    continue
                if value.get('removed'):
                    ready = None
                    continue
                ready = validate_log(value)
            else:
                number = int(value['number'], 16)
                if number in headers and headers[number]['hash'] != value['hash']:
                    headers = {n: h for n, h in headers.items() if n < number}
                headers[number] = value
            if ready is None:
                continue
            number, block_hash = ready['block_number'], ready['block_hash']
            if number in headers and headers[number]['hash'] != block_hash:
                continue
            for height in range(number + 1, number + confirmations):
                head = headers.get(height)
                if head is None or head['parentHash'] != block_hash:
                    break
                block_hash = head['hash']
            else:
                self.source_event = event
                return ready, event['received_ns']
