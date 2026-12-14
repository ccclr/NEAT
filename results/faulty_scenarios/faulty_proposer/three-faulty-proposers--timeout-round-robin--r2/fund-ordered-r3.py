import json,os,time,sys
from pathlib import Path
from urllib.request import Request,urlopen
from eth_account import Account
from eth_utils import to_checksum_address
os.umask(0o077)
plan=json.load(sys.stdin)
assert plan['payer']=='0xf28f8a9ab84499424324fb8e43f04ca8f8d533d8' and plan['items']==[{'node': 'node2', 'address': '0xdc68a1e46997b79ca137cebe57e1bf19afdbfb33', 'amount': 12380746144085, 'target': 111310111388790}]
def rpc(method,args):
 req=Request('https://mainnet.base.org',data=json.dumps(dict(jsonrpc='2.0',id=1,method=method,params=args)).encode(),headers={'Content-Type':'application/json','User-Agent':'curl/8.5'})
 with urlopen(req,timeout=15) as res: reply=json.load(res)
 if 'result' not in reply:raise RuntimeError((method,reply.get('error')))
 return reply['result']
assert int(rpc('eth_chainId',[]),16)==8453
signer=Account.from_key(Path('/var/lib/lyquor-perf/neat-dist16.0eJJDA/submitter.key').read_text().strip())
assert signer.address.lower()==plan['payer']
ledger=Path('/var/lib/lyquor-perf/funding-natural-three-ordered-third-20261128');ledger.mkdir(exist_ok=True)
for i,item in enumerate(plan['items']):
 addr=to_checksum_address(item['address']);nonce=plan['nonce']+i;path=ledger/(item['node']+'.json')
 if path.exists():
  record=json.loads(path.read_text());assert (record['address'],record['amount'],record['nonce'])==(addr,item['amount'],nonce)
 else:
  assert all(int(rpc('eth_getTransactionCount',[signer.address,t]),16)==nonce for t in ['pending','latest'])
  assert rpc('eth_getCode',[addr,'latest'])=='0x'
  assert int(rpc('eth_getBalance',[addr,'latest']),16)+item['amount']==item['target']
  price=int(rpc('eth_gasPrice',[]),16);assert price<=22000000
  tx=dict(chainId=8453,to=addr,nonce=nonce,gas=21000,gasPrice=price,value=item['amount'])
  signed=signer.sign_transaction(tx);raw=getattr(signed,'raw_transaction',None)
  if raw is None:raw=signed.rawTransaction
  record=dict(address=addr,nonce=nonce,amount=item['amount'],hash='0x'+bytes(signed.hash).hex(),raw='0x'+bytes(raw).hex())
  with path.open('x') as f:json.dump(record,f);f.flush();os.fsync(f.fileno())
 txid=record['hash']
 if rpc('eth_getTransactionByHash',[txid]) is None:
  assert rpc('eth_sendRawTransaction',[record['raw']]).lower()==txid
 for j in range(40):
  rc=rpc('eth_getTransactionReceipt',[txid])
  if rc:break
  time.sleep(1)
 assert rc and rc['status']=='0x1' and rc['to'].lower()==addr.lower() and rc['from'].lower()==plan['payer']
 print(item['node'],txid,flush=True)
