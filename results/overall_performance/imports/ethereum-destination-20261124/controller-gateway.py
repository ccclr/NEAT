"""Private source-read router and Ethereum receiver RPC; no autonomous submissions."""
import asyncio
import json
import os
from pathlib import Path
import time
import secrets
from urllib.parse import urlsplit
from aiohttp import ClientSession,ClientTimeout,TCPConnector,web,WSMsgType
from blockhistory_priority_fee import BlockHistoryPriorityFee

ROOT=Path('/home/ccclr0302/neat-fourchain')
OUT=ROOT/'upgrades/ethereum-destination-20261122'
GENESIS='5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
ALLOWED={n['host'] for n in json.loads((ROOT/'plans.json').read_text())['nodes']}|{'10.128.0.3','127.0.0.1'}
PROVIDERS=['https://eth.drpc.org','https://ethereum-rpc.publicnode.com']
READS={'eth_chainId','eth_getBlockByNumber','eth_getBlockByHash','eth_getTransactionCount','eth_call',
    'eth_estimateGas','eth_gasPrice','eth_maxPriorityFeePerGas','eth_getTransactionReceipt','eth_getTransactionByHash',
    'eth_getCode','eth_getLogs','eth_feeHistory','net_version','eth_blockNumber','web3_clientVersion','eth_getStorageAt','eth_getBalance'}
SOURCE_METHODS={'eth_chainId','eth_getTransactionByHash','eth_getTransactionReceipt','eth_getBlockByNumber',
    'eth_getBlockByHash','getGenesisHash','getTransaction'}
SUBS={}
PRIORITY_FEE_FLOOR_WEI=int(os.environ.get('NEAT_ETH_PRIORITY_FEE_FLOOR_WEI','0'))
assert 0<=PRIORITY_FEE_FLOOR_WEI<=1_000_000_000
PRIORITY_FEE_MODE=os.environ.get('NEAT_ETH_PRIORITY_FEE_MODE','floor')
assert PRIORITY_FEE_MODE in ('floor','fixed','block_history')

def normalize_fee_quote(method,value):
    if method=='eth_maxPriorityFeePerGas' and PRIORITY_FEE_FLOOR_WEI:
        return hex(PRIORITY_FEE_FLOOR_WEI if PRIORITY_FEE_MODE=='fixed' else max(int(value,16),PRIORITY_FEE_FLOOR_WEI))
    return value

async def request(app,url,method,params,headers=None):
    async with app['session'].post(url,json=dict(jsonrpc='2.0',id=1,method=method,params=params),headers=headers) as response:
        response.raise_for_status();reply=await response.json(content_type=None)
    if 'result' not in reply:raise ValueError(str(reply.get('error'))[:700])
    return reply['result']

async def read(app,method,params):
    if method=='eth_maxPriorityFeePerGas' and PRIORITY_FEE_MODE=='block_history':
        head=await read(app,'eth_getBlockByNumber',['latest',False])
        quote=await app['priority_fee_estimator'].quote(head)
        return hex(quote['priority_fee_wei'])
    key=json.dumps([method,params],sort_keys=True)
    cacheable=method in {'eth_chainId','eth_gasPrice','eth_maxPriorityFeePerGas','eth_feeHistory','eth_getBlockByNumber','eth_blockNumber'}
    cached=app['cache'].get(key)
    if cacheable and cached and time.monotonic()-cached[0]<1:return cached[1]
    if cacheable and key in app['pending']:return await asyncio.shield(app['pending'][key])
    async def fetch():
        error=None
        async with app['slots']:
            for url in app['providers']:
                try:
                    value=normalize_fee_quote(method,await request(app,url,method,params))
                    if cacheable:
                        if len(app['cache'])>256:app['cache'].clear()
                        app['cache'][key]=(time.monotonic(),value)
                    return value
                except Exception as e:error=e
        raise RuntimeError(f'Ethereum read {method} unavailable ({type(error).__name__})')
    if not cacheable:return await fetch()
    task=asyncio.create_task(fetch());app['pending'][key]=task
    try:return await asyncio.shield(task)
    finally:app['pending'].pop(key,None)

async def send(app,params):
    assert len(params)==1 and isinstance(params[0],str) and params[0].startswith('0x')
    arrived=time.time(); entered=time.monotonic()
    # Compute and persist the public signed-transaction hash before contacting a provider.
    process=await asyncio.create_subprocess_exec('/home/ccclr0302/.foundry/bin/cast','keccak',params[0],stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
    stdout,stderr=await process.communicate();assert process.returncode==0
    txhash=stdout.decode().strip().lower();assert len(txhash)==66
    existing=app['sending'].get(txhash)
    if existing is None:
        existing=asyncio.create_task(send_unique(app,params,txhash,arrived,entered,time.monotonic()))
        app['sending'][txhash]=existing
        def finished(task):
            app['sending'].pop(txhash,None)
            if not task.cancelled():task.exception()
        existing.add_done_callback(finished)
    return await asyncio.shield(existing)

async def send_unique(app,params,txhash,arrived,entered,hashed):
    folder=OUT/'broadcasts';folder.mkdir(exist_ok=True)
    intent=folder/(txhash+'.intent.json');submitted=folder/(txhash+'.submitted.json')
    async with app['broadcast_slots']:
        admitted=time.monotonic(); granted=time.time()
        if intent.exists():
            previous=json.loads(intent.read_bytes())
            assert previous['hash']==txhash
            if not previous.get('outbox_replay'):
                if submitted.exists():return txhash
                observed=await read(app,'eth_getTransactionByHash',[txhash])
                if observed and observed['hash'].lower()==txhash:return txhash
                raise RuntimeError('Reconcile pre-cutover broadcast '+txhash)
            observed=await read(app,'eth_getTransactionByHash',[txhash])
            if observed and observed['hash'].lower()==txhash:return txhash
            # The caller supplied the identical signed bytes (their hash is the journal key).
            with (folder/(txhash+'.replay.jsonl')).open('a') as f:
                f.write(json.dumps(dict(hash=txhash,at=time.time()))+'\n')
        else:
            with intent.open('x') as f:
                json.dump(dict(hash=txhash,at=time.time(),arrival=arrived,admitted=granted,hash_ms=(hashed-entered)*1000,queue_ms=(admitted-hashed)*1000,provider=app['providers'][0],outbox_replay=True),f)
        sending=time.monotonic()
        try:
            result=await request(app,app['providers'][0],'eth_sendRawTransaction',params)
            assert result.lower()==txhash
            submitted.write_text(json.dumps(dict(hash=txhash,at=time.time(),rpc_ms=(time.monotonic()-sending)*1000))+'\n')
            return txhash
        except Exception as e:
            (folder/(txhash+'.error.json')).write_text(json.dumps(dict(hash=txhash,error=type(e).__name__,at=time.time(),outcome='unknown; no replay'))+'\n')
            raise

async def dispatch(app,packet):
    result=dict(jsonrpc='2.0',id=packet.get('id'));method=packet.get('method');params=packet.get('params',[])
    try:
        if method in READS:result['result']=await read(app,method,params)
        elif method=='eth_sendRawTransaction':result['result']=await send(app,params)
        else:raise ValueError('Unsupported Ethereum method')
    except Exception as e:
        result['error']=dict(code=-32000,message=str(e)[:800])
        print(json.dumps(dict(method=method,error=type(e).__name__)),flush=True)
    return result

def allowed(request):
    if request.remote not in ALLOWED:raise web.HTTPForbidden()

async def target_http(req):
    allowed(req);packet=await req.json()
    result=await asyncio.gather(*(dispatch(req.app,p) for p in packet)) if isinstance(packet,list) else await dispatch(req.app,packet)
    return web.json_response(result)

async def source(req):
    allowed(req);identity=req.headers.get('x-neat-source-chain');packet=await req.json()
    if not isinstance(packet,dict) or packet.get('method') not in SOURCE_METHODS:raise web.HTTPBadRequest()
    routes={'1':'http://10.128.0.3:15690/',GENESIS:'http://10.128.0.3:15590/'}
    if identity not in routes:raise web.HTTPBadRequest(text='Unknown message source')
    result=await request(req.app,routes[identity],packet['method'],packet.get('params',[]),{'x-neat-source-chain':identity})
    return web.json_response(dict(jsonrpc='2.0',id=packet.get('id'),result=result))

async def websocket(req):
    allowed(req);ws=web.WebSocketResponse(heartbeat=25);await ws.prepare(req)
    async def one(packet):
        method=packet.get('method');params=packet.get('params',[])
        if method=='eth_subscribe' and params==['newHeads']:
            sub='0x'+secrets.token_hex(16);SUBS[ws]=sub
            return dict(jsonrpc='2.0',id=packet.get('id'),result=sub)
        if method=='eth_unsubscribe':return dict(jsonrpc='2.0',id=packet.get('id'),result=SUBS.pop(ws,None) is not None)
        return await dispatch(req.app,packet)
    pending = set()
    async def reply(packet):
        value = await asyncio.gather(*(one(p) for p in packet)) if isinstance(packet,list) else await one(packet)
        await ws.send_json(value)
    def completed(task):
        pending.discard(task)
        if not task.cancelled():
            error = task.exception()
            if error is not None and not ws.closed:
                print(json.dumps(dict(event='websocket_response_error',error=type(error).__name__)),flush=True)
    try:
        async for frame in ws:
            if frame.type!=WSMsgType.TEXT:continue
            packet=json.loads(frame.data)
            task = asyncio.create_task(reply(packet))
            pending.add(task)
            task.add_done_callback(completed)
    finally:
        # Finish admitted broadcasts and persist their outcomes even if this client disconnects.
        await asyncio.gather(*pending,return_exceptions=True)
        SUBS.pop(ws,None)
    return ws

async def poll(app):
    previous=None
    while True:
        try:
            head=await read(app,'eth_getBlockByNumber',['latest',False])
            if head and head['hash']!=previous:
                app['head']=head['number'];previous=head['hash']
                if PRIORITY_FEE_MODE=='block_history':
                    task=asyncio.create_task(refresh_priority_fee(app,head))
                    app['fee_tasks'].add(task)
                    task.add_done_callback(app['fee_tasks'].discard)
                for ws,sub in list(SUBS.items()):
                    try:await ws.send_json(dict(jsonrpc='2.0',method='eth_subscription',params=dict(subscription=sub,result=head)))
                    except Exception:SUBS.pop(ws,None)
        except Exception as e:print(json.dumps(dict(event='head_read_error',error=type(e).__name__)),flush=True)
        await asyncio.sleep(2)

async def refresh_priority_fee(app,head):
    try:
        await app['priority_fee_estimator'].quote(head)
    except Exception as error:
        print(json.dumps(dict(event='priority_fee_refresh_error',error=type(error).__name__,message=str(error)[:200])),flush=True)

async def fetch_fee_block(app,block_hash):
    error=None
    async with app['slots']:
        for url in app['providers']:
            try:
                block=await request(app,url,'eth_getBlockByHash',[block_hash,True])
                if not block or block.get('hash','').lower()!=block_hash:
                    raise ValueError('Fee-history block is unavailable or has the wrong hash')
                return block
            except Exception as exc:error=exc
    raise RuntimeError(f'Ethereum fee-history block unavailable ({type(error).__name__})')

async def context(app):
    app['session']=ClientSession(headers={'User-Agent':'curl/8.5.0'},connector=TCPConnector(limit=128),timeout=ClientTimeout(total=15))
    app['slots']=asyncio.Semaphore(6);app['broadcast_slots']=asyncio.Semaphore(100);app['sending']={};app['cache']={};app['pending']={};app['providers']=[]
    for url in PROVIDERS:
        try:
            assert int(await request(app,url,'eth_chainId',[]),16)==1;app['providers'].append(url)
        except Exception:continue
    assert app['providers'],'No identity-checked Ethereum provider'
    assert int(await request(app,'http://10.128.0.3:15690/','eth_chainId',[],{'x-neat-source-chain':'1'}),16)==1
    assert await request(app,'http://10.128.0.3:15590/','getGenesisHash',[],{'x-neat-source-chain':GENESIS})==GENESIS
    app['fee_tasks']=set()
    if PRIORITY_FEE_MODE=='block_history':
        app['priority_fee_estimator']=BlockHistoryPriorityFee(
            lambda block_hash:fetch_fee_block(app,block_hash),
            PRIORITY_FEE_FLOOR_WEI,
            emit=lambda quote:print(json.dumps(quote),flush=True),
        )
        head=await read(app,'eth_getBlockByNumber',['latest',False])
        await app['priority_fee_estimator'].quote(head)
    print(json.dumps(dict(ready=True,chain_id=1,sources=['1',GENESIS],providers=app['providers'],broadcast_retry=False,identical_raw_replay=True,broadcast_limit=100,priority_fee_floor_wei=PRIORITY_FEE_FLOOR_WEI,priority_fee_mode=PRIORITY_FEE_MODE)),flush=True)
    task=asyncio.create_task(poll(app))
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task,*app['fee_tasks'],return_exceptions=True)
        await app['session'].close()

async def health(req):
    allowed(req);return web.json_response(dict(ready=True,chain_id=1,head=req.app.get('head'),subscribers=len(SUBS),broadcast_provider_host=urlsplit(req.app['providers'][0]).hostname,read_provider_hosts=[urlsplit(url).hostname for url in req.app['providers']],broadcast_retry=False,identical_raw_replay=True,broadcast_limit=100,priority_fee_floor_wei=PRIORITY_FEE_FLOOR_WEI,priority_fee_mode=PRIORITY_FEE_MODE,priority_fee_quote=req.app['priority_fee_estimator'].last_quote if PRIORITY_FEE_MODE=='block_history' else None))

if __name__=='__main__':
    app=web.Application(client_max_size=2**20);app.cleanup_ctx.append(context)
    app.router.add_post('/',source);app.router.add_post('/ethereum',target_http)
    app.router.add_get('/ethereum/ws',websocket);app.router.add_get('/health',health)
    web.run_app(app,host='10.128.0.3',port=15790,access_log=None)
