import concurrent.futures
from single_rr import *
def receipt(ev):
 tx=ev['transactionHash']
 rc=rpc('eth_getTransactionReceipt',[tx])
 assert rc['status']=='0x1' and rc['blockHash']==ev['blockHash']
 assert any(e['address'].lower()==R['receiver'].lower() and e['topics']==ev['topics'] and e['logIndex']==ev['logIndex'] for e in rc['logs'])
 return dict(tx=tx,block=rc['blockNumber'],block_hash=rc['blockHash'],payer=rc['from'])
def main():
 audits=[c.read(OUT/f'audit-{i}.json') for i in (1,2)]
 h=height()-2;n=c.read(OUT/'plan.json')['checked_through'];evs=[]
 for b in range(n,h+1,4000):evs.extend(logs(b,min(b+3999,h)))
 rows=[]
 for idx,a in enumerate(audits,1):
  f=a['fault']
  for x in a['rows']:
   m=x['message'];ev=[e for e in evs if e['topics'][1].lower()==m]
   assert ev==x['events'] or {(e['transactionHash'],e['logIndex'],e['blockHash']) for e in ev}=={(e['transactionHash'],e['logIndex'],e['blockHash']) for e in x['events']}
   if ev:assert x['submit']['submission']==ev[0]['transactionHash']
   rows.append(dict(round=idx,index=x['request_index'],message=m,count=len(ev),events=ev))
 with concurrent.futures.ThreadPoolExecutor(4) as ex:
  for x,rs in zip(rows,ex.map(lambda x:[receipt(e) for e in x['events']],rows)):x['receipts']=rs
 save('final-check.json',dict(through=h,rows=rows))
if __name__=='__main__':main()
