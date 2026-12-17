#!/usr/bin/env python3
"""Extend an existing BSC relay with finalized Solana source reads over HTTP."""
import argparse
import asyncio
from collections import OrderedDict
import importlib.util
import json
from pathlib import Path

from aiohttp import web

GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'


class FinalizedReads:
    def __init__(self, read, capacity=4096):
        self.read, self.capacity = read, capacity
        self.cache = OrderedDict()
        self.pending = {}

    async def call(self, method, params):
        if method == 'getGenesisHash' and params == []:
            pass
        elif (method == 'getTransaction' and isinstance(params, list) and len(params) == 2
              and isinstance(params[0], str) and isinstance(params[1], dict)
              and params[1].get('commitment') == 'finalized'):
            pass
        else:
            raise ValueError('Only genesis and finalized transaction reads are allowed')
        key = json.dumps([method, params], sort_keys=True, separators=(',', ':'))
        if key in self.cache:
            self.cache.move_to_end(key)
            return self.cache[key]
        if key not in self.pending:
            self.pending[key] = asyncio.create_task(self.load(key, method, params))
        return await asyncio.shield(self.pending[key])

    async def load(self, key, method, params):
        try:
            result = await self.read(method, params)
            if method == 'getGenesisHash' and result != GENESIS:
                raise ValueError('Solana RPC genesis does not match mainnet')
            if result is not None:
                self.cache[key] = result
                if len(self.cache) > self.capacity:
                    self.cache.popitem(last=False)
            return result
        finally:
            self.pending.pop(key, None)


def install(relay, upstream):
    original_http = relay.http
    reads = None

    async def http(request):
        nonlocal reads
        identity = request.headers.get('x-neat-source-chain')
        if identity in (None, '56'):
            return await original_http(request)
        if identity != GENESIS:
            raise web.HTTPBadRequest(text='Unknown source identity')
        payload = await request.json()
        if not isinstance(payload, dict):
            raise web.HTTPBadRequest(text='Expected one source read')
        if reads is None:
            session = request.app['session']
            async def read(method, params):
                async with session.post(upstream, json=dict(
                        jsonrpc='2.0', id=1, method=method, params=params), timeout=7) as response:
                    response.raise_for_status()
                    result = await response.json(content_type=None)
                if not isinstance(result, dict) or 'error' in result or 'result' not in result:
                    raise ValueError('Solana source RPC read failed')
                return result['result']
            reads = FinalizedReads(read)
        reply = dict(jsonrpc='2.0', id=payload.get('id'))
        try:
            reply['result'] = await reads.call(payload.get('method'), payload.get('params', []))
        except Exception:
            reply['error'] = dict(code=-32000, message='Finalized Solana source read unavailable or invalid')
        return web.json_response(reply)

    relay.http = http


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evm-relay', type=Path, required=True)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--host', required=True)
    parser.add_argument('--port', type=int, default=15490)
    parser.add_argument('--solana-rpc', default='https://solana-rpc.publicnode.com')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('evm_relay', args.evm_relay)
    relay = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relay)
    install(relay, args.solana_rpc)
    plan = json.loads(args.plan.read_text())
    allowed = {node['host'] for node in plan['nodes']} | {args.host, '127.0.0.1', '::1'}
    web.run_app(relay.create_app(allowed), host=args.host, port=args.port, access_log=None, print=None)


if __name__ == '__main__':
    main()
