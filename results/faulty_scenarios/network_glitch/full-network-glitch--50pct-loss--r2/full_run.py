import asyncio,json,time
from pathlib import Path
import single_rr as original
from full_loss import fleet,arm,finish

d=Path.cwd()
original.OUT=d
async def inject(one,samples,fault):
    wall=int(time.time())+25
    start=time.monotonic()+wall-time.time()
    fault.update(start=start,wall=wall,windows=[[40,44],[60,64],[80,84]])
    try:
        armed=await asyncio.to_thread(fleet,lambda n:arm(n,wall))
        assert max(armed.values())<wall
        async def release(i,s):
            await asyncio.sleep(max(0,start+i*.2-time.monotonic()))
            await one(i,s)
        await asyncio.gather(*(release(i,s) for i,s in enumerate(samples[3:])))
    finally:
        stats=await asyncio.to_thread(fleet,lambda n:finish(n,wall))
        (d/'counters.json').write_text(json.dumps(stats))

# Use the same certification, submit and Accepted observer as the fixed-proposer benchmark.
import inspect
source=inspect.getsource(original.run)
a=source.index('   # Interactive SSH');b=source.index('   limit=time.monotonic()',a)
source=source[:a]+'   await inject(one,samples,fault)\n'+source[b:]
a=source.index(' post=[');b=source.index(' audit=dict',a)
source=source[:a]+' metrics=None\n'+source[b:]
original.inject=inject
exec(compile(source,'network-fixed-run','exec'),original.__dict__)
def main():
    original.ready()
    r=original.R;c=original.c;rpc=original.rpc
    rc=original.rpc("eth_getTransactionReceipt",[c.read(original.D/"result/final-check.json")["rows"][-1]["receipts"][0]["tx"]])
    budget=603*(int(rc["gasUsed"],16)*int(rpc("eth_gasPrice",[]),16)+int(rc["l1Fee"],16))*11//10
    balance=int(rpc("eth_getBalance",[rc["from"],"latest"]),16)
    print("balance/budget",balance,budget,flush=True)
    assert balance>=budget
    slot=int(c.cast('index','bytes32',r['key'],1),16)
    def storage(off):
        return rpc('eth_getStorageAt',[r['receiver'],hex(slot+off),'latest'])
    assert storage(5).lower()==r['config_hash'].lower()
    packed=int(storage(6),16)
    epoch=(packed>>32)&0xffffffff;used=(packed>>64)&0xffffffff
    assert epoch==1 and used+603<1000000
    print('epoch and used',epoch,used,flush=True)
    samples=[json.loads(l) for l in (d/'formal603/candidates.jsonl').read_text().splitlines()]
    assert len(samples)==len({s['message_id'] for s in samples})==603
    seen,h,lo=original.history(samples)
    assert not seen.intersection(s['message_id'] for s in samples)
    for s in samples:s['calldata']=c.cast('calldata','certify_w1_timed_for(uint64,bytes)',8453,s['input_data'])
    asyncio.run(original.run(1,samples))
    original.ready()
if __name__=='__main__':main()
