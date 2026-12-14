import asyncio, concurrent.futures, json, subprocess, sys, time
from pathlib import Path
import aiohttp
from dispatcher import Dispatcher
D=Path(__file__).resolve().parent
P=D.parent.parent/'reconfiguration-active-threshold-20261126'
sys.path.insert(0,str(P))
import common as c, epochs
R=c.read(D/'route.json')
policy_file=D/'proposer-policy.json'
POLICY=c.read(policy_file)['policy'] if policy_file.exists() else 'round_robin'
assert POLICY in ('fixed','global_ordered','global_random','delayed_backup')
BACKUP=None
OUT=D/'result'
UNIT='lyquor-neat-avalanche-mainnet.service'
SSH=['ssh','-o','BatchMode=yes','-o','ConnectTimeout=4','10.128.0.5']
TOPIC=c.cast('keccak','Accepted(bytes32,bytes32)')
SUB=c.cast('sig','submit_w1_certificate(bytes32)')
def rpc(m,a): return c.rpc(8453,m,a)
def height(): return int(rpc('eth_blockNumber',[]),16)
def logs(a,b):
 return rpc('eth_getLogs',[dict(address=R['receiver'],topics=[TOPIC],fromBlock=hex(a),toBlock=hex(b))])
def check(ep):
 raw=epochs.native_call(epochs.command,ep,R['source_contract'],'get_audit_state_for(uint64)(bytes)','8453',rpc_timeout=8,timeout=12)
 q=json.loads(bytes.fromhex(raw[2:]))['current']
 assert (q['config_hash'],q['epoch'],q['threshold'])==(R['config_hash'],1,11)
def ready():
 with concurrent.futures.ThreadPoolExecutor(16) as ex:list(ex.map(check,R['endpoints'].values()))
 assert len(R['endpoints'])==16
 assert rpc('eth_call',[dict(to=R['receiver'],data=c.cast('calldata','getConfigHash(bytes32)',R['key'])),'latest'])==R['config_hash']
def save(name,x): (OUT/name).write_text(json.dumps(x))
def history(samples):
 h=height(); ts=min(int(c.rpc(43114,'eth_getBlockByNumber',[hex(n),False])['timestamp'],16) for n in [min(s['source_transfer']['position'] for s in samples)])-60
 lo,hi=0,h
 while lo<hi:
  n=(lo+hi)//2
  if int(rpc('eth_getBlockByNumber',[hex(n),False])['timestamp'],16)<ts:lo=n+1
  else:hi=n
 with concurrent.futures.ThreadPoolExecutor(4) as ex:
  seen={e['topics'][1].lower() for group in ex.map(lambda n:logs(n,min(n+4999,h)),range(lo,h+1,5000)) for e in group}
 return seen,h,lo
async def run(idx,samples):
 await asyncio.to_thread(ready)
 startblock=await asyncio.to_thread(height)
 result=[]; seen={}; fault={}; endwatch=asyncio.Event()
 stream=(OUT/f'events-{idx}.jsonl').open('x',buffering=1)
 def emit(kind,**kw):stream.write(json.dumps(dict(event=kind,t=time.monotonic(),**kw))+'\n')
 async def observe():
  n=startblock
  while True:
   try:
    h=await asyncio.to_thread(height)
    if h>=n:
     for e in await asyncio.to_thread(logs,n,h):
      m=e['topics'][1].lower()
      if m not in seen:seen[m]=time.monotonic();emit('accepted_observed',message=m,tx=e['transactionHash'])
     n=h+1
    if endwatch.is_set():return
   except Exception as e:emit('observation_error',error=str(e)[:200])
   await asyncio.sleep(.2)
 async with aiohttp.ClientSession() as sess:
  disp=Dispatcher(sess,R)
  async def one(i,s):
   row=dict(request_index=i,repeat=idx,started_abs=time.monotonic(),message=s['message_id'],attempts=[]);result.append(row)
   emit('injected',i=i,message=row['message'])
   try:
    res=await disp.certify(s,row,POLICY,12)
    if res is None:return
    j,cert=res;row.update(winner=disp.names[j],cert_seen=time.monotonic(),node_cert=cert)
    emit('submit_intent',message=row['message'],node=disp.names[j])
    reply=await disp.nodes[j].call(R['source_contract'],SUB+cert['ticket'][2:],30)
    row.update(submit=reply)
   except Exception as e:row['error']=repr(e)
   finally:emit('request_done',row=row)
  watch=asyncio.create_task(observe())
  try:
   for i,s in enumerate(samples[:3]):await one(i-3,s)
   if POLICY=='shared_node3':assert not disp.switched.is_set(), 'switch occurred in warmup'
   assert all('submit' in row for row in result),'warmup submit failed'
   deadline=time.monotonic()+45
   while not all(row['message'] in seen for row in result):
    assert time.monotonic()<deadline,'warmup observation timeout'
    await asyncio.sleep(.2)
   assert not disp.global_route.switches, 'unexpected switch during warmup'
   # Interactive SSH avoids connection setup in the timed window. Watchdog thaws on controller loss.
   from urllib.parse import urlparse
   from contextlib import AsyncExitStack
   names=('node1','node2','node3')
   ssh={n:SSH[:-1]+[urlparse(R['endpoints'][n]).hostname] for n in names}
   async with AsyncExitStack() as cleanup:
    shells={}
    async def restore(n):
     p=shells[n]
     p.stdin.close()
     await p.wait()
     await asyncio.to_thread(subprocess.run,ssh[n]+[f'sudo -n systemctl thaw {UNIT} && systemctl is-active --quiet {UNIT}'],check=True)
    async def cmd(n,line):
     p=shells[n]
     p.stdin.write((line+'\n').encode());await p.stdin.drain()
     return (await asyncio.wait_for(p.stdout.readline(),10)).decode().strip()
    async def calibrate(n):
     assert await cmd(n,f'systemctl is-active --quiet {UNIT} && echo READY')=='READY'
     pairs=[]
     for _ in range(5):
      a=time.monotonic();w=float(await cmd(n,'date +%s.%N'));b=time.monotonic();pairs.append((b-a,(a+b)/2-w))
     return min(pairs)
    for n in names:
     shells[n]=await asyncio.create_subprocess_exec(*ssh[n],'bash -s',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE)
     cleanup.push_async_callback(restore,n)
    clocks=dict(zip(names,await asyncio.gather(*(calibrate(n) for n in names))))
    for n in names:
     assert await cmd(n,f'sudo -n systemd-run --quiet --on-active=40s /bin/systemctl thaw {UNIT} && echo ARMED')=='ARMED'
    start=time.monotonic();fault.update(start=start,nodes={n:dict(clock_rtt_s=clocks[n][0]) for n in names})
    async def at(sec):await asyncio.sleep(max(0,start+sec-time.monotonic()))
    async def transition(n,action):
     stamp=float(await cmd(n,f'sudo -n systemctl {action} {UNIT} && date +%s.%N'))+clocks[n][1]
     fault['nodes'][n][action]=stamp
     if n=='node1':fault[action]=stamp
     emit(action,node=n,observed=stamp)
    async def freeze():
     await at(4);await asyncio.gather(*(transition(n,'freeze') for n in names))
     await at(11);await asyncio.gather(*(transition(n,'thaw') for n in names))
    async def request(i,s):
     await at(i*.2);await one(i,s)
    await asyncio.gather(freeze(),*(request(i,s) for i,s in enumerate(samples[3:])))
   fault['switches']=[dict(v,old=disp.names[v['old']],new=disp.names[v['new']]) for v in disp.global_route.switches]
   limit=time.monotonic()+45
   while time.monotonic()<limit and any(x['message'] not in seen for x in result):await asyncio.sleep(.2)
  finally:
   endwatch.set();await asyncio.wait_for(watch,30);stream.close();save(f'raw-{idx}.json',dict(fault=fault,rows=result,observed=seen))
 await asyncio.sleep(4)
 h=await asyncio.to_thread(height);events=await asyncio.to_thread(logs,startblock,h)
 for row in result:
  matches=[e for e in events if e['topics'][1].lower()==row['message']]
  row.update(accepted_count=len(matches),accepted_t=seen.get(row['message']),events=matches)
  if matches:assert all(e['data'].lower()==next(s['payload_hash'] for s in samples if s['message_id']==row['message']).lower() for e in matches)
 post=[(x['started_abs']+a['start_s'],x) for x in result for a in x['attempts'] if a['region']==BACKUP and fault['freeze']<=x['started_abs']+a['start_s']<fault['thaw']]
 first=min(post,key=lambda item:item[0]) if post else None
 metrics=None
 if first:
  t,x=first;metrics=dict(message=x['message'],switch_s=t-fault['freeze'],winner=x.get('winner'),cert_s=x['cert_seen']-fault['freeze'] if x.get('winner')==BACKUP else None,accepted_s=x['accepted_t']-fault['freeze'] if x['accepted_t'] else None)
 audit=dict(policy=POLICY,backup=BACKUP,fault=fault,metrics=metrics,first_block=startblock,through=h,rows=result)
 save(f'audit-{idx}.json',audit);print('ROUND',idx,metrics,'exactly once',sum(x['accepted_count']==1 for x in result if x['request_index']>=0),flush=True)
async def main():
 OUT.mkdir(exist_ok=False);ready()
 pool=[json.loads(l) for l in (P/'pools/capacity-active500-epoch25-lookup/candidates.jsonl').read_text().splitlines()]
 seen,h,lo=history(pool);samples=[]
 seen.update(c.read(D.parent/'single-rr-live-v1/plan.json')['messages'])
 for s in pool:
  if s['message_id'] in seen:continue
  seen.add(s['message_id']);s['calldata']=c.cast('calldata','certify_w1_timed_for(uint64,bytes)',8453,s['input_data']);samples.append(s)
  if len(samples)==186:break
 assert len(samples)==186
 save('plan.json',dict(history_from=lo,checked_through=h,messages=[s['message_id'] for s in samples]))
 for idx in range(2):await run(idx+1,samples[idx*93:(idx+1)*93])
 await asyncio.to_thread(ready)
if __name__=='__main__':asyncio.run(main())
