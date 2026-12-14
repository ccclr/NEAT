import asyncio
import json
import os
import ssl
import pathlib
import sys
import threading
import time

from aiohttp import ClientError

from rpc import Subscriptions
import transfers


class SolanaDualEvents(transfers.SolanaW1Events):
    def __init__(self, config, halt):
        destination = config['destination']
        endpoints = destination['timing_ws_endpoints']
        if len(endpoints) != 2 or len(set(endpoints.values())) != 2:
            raise ValueError('need two distinct destination WebSocket endpoints')
        request = ('destination_logs', 'logsSubscribe',
                   [dict(mentions=[destination['account']]), dict(commitment='confirmed')])
        Subscriptions.__init__(self, config, None,
                               plan=[(role, url, [request]) for role, url in endpoints.items()])
        self.halt = halt
        self.lock = threading.Lock()
        self.waiters = {}
        self.error = None
        self.failed = set()
        self.channels = {}
        self.signature_queries = {}
        self.signature_subscriptions = {}
        self.to_confirm = set()
        self.observed = set()
        self.next_id = 1
        self.http_rpc = destination['rpc']
        self.journal = pathlib.Path(destination['timing_ws_journal']).open('x', buffering=1)

    def _put(self, event):
        if event['role'] != 'subscription_error':
            value = event['result']['value']
            self.observed.add(value['signature'])
            self.journal.write(json.dumps(event, separators=(',', ':'))+'\n')
        return super()._put(event)

    def endpoint_failed(self, role, close_code, error):
        self.failed.add(role)
        self.journal.write(json.dumps(dict(role=role, kind='disconnect', close_code=close_code,
                                           received_ns=time.monotonic_ns(), error=type(error).__name__))+'\n')

    async def _open(self):
        import aiohttp

        cafile = os.environ.get('SSL_CERT_FILE')
        context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        self.session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context),
                                            headers={'User-Agent':'curl/8.5.0'},
                                            timeout=aiohttp.ClientTimeout(total=None, sock_connect=8))

        async def subscribe(role, url, request):
            kind, method, params = request
            for attempt in range(2):
                ws = None
                try:
                    async with asyncio.timeout(7):
                        ws = await self.session.ws_connect(url, heartbeat=20)
                        await ws.send_json(dict(jsonrpc='2.0', id=1, method=method, params=params))
                        ack = await self._receive(ws)
                        subscription = ack.get('result')
                        if ack.get('id') != 1 or type(subscription) not in (str, int):
                            raise RuntimeError(f'Solana {role} rejected logsSubscribe')
                    self.channels[role] = ws
                    self.websockets.append(ws)
                    self.tasks.append(asyncio.create_task(self._read(role, ws, {subscription: kind})))
                    return
                except (aiohttp.ClientError, TimeoutError, RuntimeError):
                    if ws is not None:
                        await ws.close()
                    if attempt:
                        raise

        results = await asyncio.gather(*(subscribe(role, url, requests[0])
                                         for role, url, requests in self.plan), return_exceptions=True)
        for result in results:
            if isinstance(result, Exception):
                raise result

        self.tasks.append(asyncio.create_task(self._poll_confirmation()))

    async def _watch_signature(self, signature):
        self.to_confirm.add(signature)
        for role, ws in self.channels.items():
            if role in self.failed or ws.closed:
                continue
            self.next_id += 1
            request_id = self.next_id
            self.signature_queries[role,request_id] = signature
            try:
                await ws.send_json(dict(jsonrpc='2.0',id=request_id,method='signatureSubscribe',
                                        params=[signature,{'commitment':'confirmed'}]))
            except (OSError,RuntimeError):
                self.signature_queries.pop((role,request_id),None)

    def acceptance(self, waiter, config, row, expected=None):
        asyncio.run_coroutine_threadsafe(self._watch_signature(row['submission']),self.loop)
        return super().acceptance(waiter,config,row,expected)

    async def _poll_confirmation(self):
        while True:
            await asyncio.sleep(.35)
            pending=sorted(self.to_confirm-self.observed)
            if not pending:
                continue
            body=dict(jsonrpc='2.0',id=1,method='getSignatureStatuses',params=[pending,{'searchTransactionHistory':True}])
            try:
                async with asyncio.timeout(4):
                    async with self.session.post(self.http_rpc,json=body) as response:
                        response.raise_for_status()
                        values=(await response.json())['result']['value']
                        observed_at=(time.monotonic_ns(),time.time_ns())
            except (ClientError,OSError,ValueError,KeyError,TimeoutError):
                continue
            if len(values)!=len(pending):
                continue
            ready=[(signature,state) for signature,state in zip(pending,values) if state and
                   state['confirmationStatus'] in ('confirmed','finalized')]
            if not ready:
                continue
            # Preserve direct WebSocket observation when it arrives within one poll interval.
            await asyncio.sleep(.35)
            for signature,state in ready:
                if signature not in self.observed:
                    self._put(dict(role='destination_http_backup',kind='destination_confirmed_rpc',
                                   received_ns=observed_at[0],received_unix_ns=observed_at[1],
                                   result={'context':{'slot':state['slot']},
                                           'value':{'signature':signature,'err':state['err']}}))

    def _handle(self, role, value, kinds):
        if 'id' in value:
            key=(role,value['id'])
            signature=self.signature_queries.pop(key,None)
            subscription=value.get('result')
            if signature and type(subscription) in (str,int):
                self.signature_subscriptions[role,subscription]=signature
            return
        if value.get('method')!='signatureNotification':
            self._notification(role,value,kinds)
            return
        params=value['params']
        signature=self.signature_subscriptions.pop((role,params['subscription']),None)
        result=params['result']
        data=result['value']
        if signature and isinstance(data,dict) and 'err' in data:
            self._put(dict(role=role,kind='destination_signature',received_ns=time.monotonic_ns(),
                           received_unix_ns=time.time_ns(),result={'context':result['context'],
                           'value':{'signature':signature,'err':data['err']}}))

    async def _read(self, role, ws, kinds):
        try:
            while True:
                self._handle(role, await self._receive(ws), kinds)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            self.endpoint_failed(role, ws.close_code, error)

    def close(self):
        try:
            super().close()
        finally:
            self.journal.close()


if __name__ == '__main__':
    import runner_supplement as runner
    transfers.SolanaW1Events = SolanaDualEvents
    raise SystemExit(runner.main())

