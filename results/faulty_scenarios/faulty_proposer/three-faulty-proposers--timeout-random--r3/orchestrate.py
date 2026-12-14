import asyncio,concurrent.futures,json,time,subprocess
from single_rr import *
from verify_single_rr import main as audit
def audit_nodes():
 def read(pair):
  n,e=pair
  try:check(e);return n,'ready'
  except Exception as err:return n,repr(err)[:320]
 for i in range(4):
  with concurrent.futures.ThreadPoolExecutor(16) as ex:status=dict(ex.map(read,R['endpoints'].items()))
  print('committee',json.dumps(status),flush=True)
  if all(v=='ready' for v in status.values()):ready();return
  time.sleep(4)
 raise RuntimeError(status)
async def execute():
 audit_nodes()
 pool=list(map(json.loads,(P/'pools/capacity-active500-epoch25-lookup/candidates.jsonl').read_text().splitlines()))
 if BACKUP=='node3':
  pool.extend(map(json.loads,(P/'pools/capacity-active500-epoch22-archive/candidates.jsonl').read_text().splitlines()))
 if not OUT.exists():
  seen,h,lo=history(pool);seen.update(c.read(D.parent/'single-rr-live-v1/plan.json')['messages'])
  if BACKUP=='node3':
   seen.update(c.read(D.parent/'lease-candidate/single-rr-lease-v1/plan.json')['messages'])
  ids=[]
  for s in pool:
   if s['message_id'] not in seen:ids.append(s['message_id']);seen.add(s['message_id'])
   if len(ids)==186:break
  assert len(ids)==186
  OUT.mkdir();save('plan.json',dict(history_from=lo,checked_through=h,messages=ids))
 plan=c.read(OUT/'plan.json');byid={s['message_id']:s for s in pool}
 for k in [1,2]:
  if (OUT/f'audit-{k}.json').exists():continue
  assert not (OUT/f'events-{k}.jsonl').exists(),'round already started'
  samples=[byid[m] for m in plan['messages'][(k-1)*93:k*93]];ids={s['message_id'] for s in samples}
  h=height()
  for b in range(plan['checked_through'],h+1,4000):
   assert not any(e['topics'][1].lower() in ids for e in logs(b,min(b+3999,h)))
  for s in samples:s['calldata']=c.cast('calldata','certify_w1_timed_for(uint64,bytes)',8453,s['input_data'])
  wall=int(time.time());save(f'wall-{k}.json',dict(start=wall))
  await run(k,samples)
  save(f'wall-{k}.json',dict(start=wall,end=int(time.time())))
 audit();audit_nodes()
if __name__=='__main__':asyncio.run(execute())
