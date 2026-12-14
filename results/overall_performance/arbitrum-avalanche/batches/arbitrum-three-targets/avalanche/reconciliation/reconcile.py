from pathlib import Path
import json,sys,os,datetime,concurrent.futures
H=Path.home();P=H/'neat-fourchain';R=P/'results/timing-v5-20261115/arbitrum-three-targets/avalanche';sys.path.insert(0,str(H/'lyquor/benchmarks/neat'));from rpc import rpc,command
os.environ['PATH']=str(H/'.foundry/bin')+':'+os.environ['PATH'];os.umask(0o077)
rows=[json.loads(l)for l in (R/'samples.jsonl').read_text().splitlines()];bad=[r for r in rows if r['status']=='delivery_unverified'];cfg='https://avalanche-c-chain-rpc.publicnode.com';before=json.load(open(R/'committee-before.json'))['destination_oracle'];start=int(before['block']['number'],16);head=rpc(cfg,'eth_getBlockByNumber',['latest',False]);end=int(head['number'],16);topic=command('cast','keccak','Accepted(bytes32,bytes32)');logs=[]
for lo in range(start,end+1,500):
 logs+=rpc(cfg,'eth_getLogs',[{'address':before['contract'],'fromBlock':hex(lo),'toBlock':hex(min(end,lo+499)),'topics':[topic,[r['source_message_id']for r in bad]]}])
out=[]
for r in bad:
 matches=[l for l in logs if l['topics'][1].lower()==r['source_message_id'].lower()];accepted=[]
 for l in matches:
  rec=rpc(cfg,'eth_getTransactionReceipt',[l['transactionHash']]);block=rpc(cfg,'eth_getBlockByNumber',[l['blockNumber'],False]);accepted.append({'log':l,'receipt_status':rec['status'],'canonical':block['hash']==l['blockHash'],'payload_matches':l['data'].lower()==r['payload_hash'].lower(),'block_timestamp':int(block['timestamp'],16)})
 out.append({'source_message_id':r['source_message_id'],'payload_hash':r['payload_hash'],'original_status':r['status'],'accepted':accepted,'confirmed_delivered':any(a['canonical']and a['receipt_status']=='0x1'and a['payload_matches']for a in accepted)})
evidence={'observed_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'receiver':before['contract'],'from_block':start,'through_block':end,'through_block_hash':head['hash'],'query_method':'eth_getLogs indexed source_message_id, payload_hash and receipt+canonical block verification','broadcast_performed':False,'messages':out}
p=R/'reconciliation';p.mkdir(exist_ok=True);f=p/'delivery-unverified-reconciliation.json';f.write_text(json.dumps(evidence,indent=2)+'\n');print(json.dumps({'evidence':str(f),'from':start,'to':end,'accepted':sum(r['confirmed_delivered']for r in out),'unverified':len(out),'messages':[{'id':r['source_message_id'],'delivered':r['confirmed_delivered']}for r in out]}))
