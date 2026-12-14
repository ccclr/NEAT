import asyncio,sys
from single_rr import *
from orchestrate import audit_nodes
from verify_single_rr import receipt

async def execute():
 audit_nodes()
 samples=c.read(OUT/'selected.json');plan=c.read(OUT/'plan.json');ids=set(plan['messages']);assert len(ids)==len(samples)==93
 h=height()
 for n in range(plan['checked_through'],h+1,4000):assert not any(e['topics'][1].lower() in ids for e in logs(n,min(n+3999,h)))
 for s in samples:s['calldata']=c.cast('calldata','certify_w1_timed_for(uint64,bytes)',8453,s['input_data'])
 await run(1,samples)
 a=c.read(OUT/'audit-1.json');f=a['fault']['freeze'];end=height()-2;ev=[]
 for n in range(plan['checked_through'],end+1,4000):ev.extend(logs(n,min(n+3999,end)))
 rows=[]
 for x in a['rows']:
  events=[e for e in ev if e['topics'][1].lower()==x['message']]
  match=next(s for s in samples if s['message_id']==x['message'])
  assert all(e['data'].lower()==match['payload_hash'].lower() for e in events)
  n3=next((t for t in x['attempts'] if t['region']==BACKUP),None)
  attempts=[t['region'] for t in x['attempts']]
  assert attempts in (['node1'],['node1',BACKUP],[BACKUP])
  if events:assert len(events)==1 and events[0]['transactionHash']==x['submit']['submission']
  cert=x.get('cert_seen');accepted=x.get('accepted_t')
  rows.append(dict(index=x['request_index'],message=x['message'],winner=x.get('winner'),backup_attempt_from_fault_s=x['started_abs']+n3['start_s']-f if n3 else None,cert_from_fault_s=cert-f if cert else None,cert_to_accepted_s=accepted-cert if accepted and cert else None,accepted_from_fault_s=accepted-f if accepted else None,count=len(events),receipts=[receipt(e) for e in events]))
 save('final-check.json',dict(through=end,rows=rows));audit_nodes()
if __name__=='__main__':
 if sys.argv[1]=='run':asyncio.run(execute())
