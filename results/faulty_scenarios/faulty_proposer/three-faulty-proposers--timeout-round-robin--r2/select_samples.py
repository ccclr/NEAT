from single_rr import *
pool=[]
for p in sorted((P/'pools').glob('*/candidates.jsonl')):
 pool.extend(map(json.loads,p.read_text().splitlines()))
h=height();lo=0;hi=h
while lo<hi:
 m=(lo+hi)//2
 if rpc('eth_getCode',[R['receiver'],hex(m)])=='0x':lo=m+1
 else:hi=m
def scan(n):
 for i in range(5):
  try:return logs(n,min(h,n+3999))
  except RuntimeError:
   if i==4:raise
   time.sleep(i+1)
with concurrent.futures.ThreadPoolExecutor(3) as ex:
 seen={e['topics'][1].lower() for group in ex.map(scan,range(lo,h+1,4000)) for e in group}
groups=[]
for s in pool:
 mid=s['message_id'].lower()
 if mid in seen:continue
 seen.add(mid);groups.append(s)
 if len(groups)==93:break
Path('candidate-snapshot.json').write_text(json.dumps(dict(history_from=lo,checked_through=h,fault_nodes=['node1','node2','node3'],samples=groups)))
print('selected',len(groups),'history',lo,h)
