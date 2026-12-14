import datetime,json,subprocess,sys,time
from pathlib import Path
mode,start,local,*peers=sys.argv[1:];start=int(start)
assert mode in ('5','10','50','100') and len(peers)==len(set(peers)) and len(peers) in (5,6,10,11,15) and local not in peers
def cmd(*args,inp=None):
    return subprocess.run(args,input=inp,text=True,check=True,capture_output=True).stdout
def sleep_until(t):time.sleep(max(0,t-time.time()))
def tcp():
    s=Path('/proc/net/snmp').read_text().splitlines()
    i=next(i for i,l in enumerate(s) if l.startswith('Tcp:'))
    return int(s[i+1].split()[s[i].split().index('RetransSegs')])
def utc(t):return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')
dev=cmd('ip','route','get',peers[0]).split(' dev ')[1].split()[0]
assert dev=='ens4'
def report(**kw):print(json.dumps(dict(wall=time.time(),**kw)),flush=True)
chain='NEAT_AB50';ifb='neatab50'
made=[]; specs=[]
try:
    cmd('ip','link','add',ifb,'type','ifb');made.append(ifb)
    cmd('ip','link','set',ifb,'up')
    cmd('tc','qdisc','add','dev',ifb,'root','netem','loss','random','0%')
    cmd('tc','qdisc','add','dev',dev,'clsact');made.append('clsact')
    lines=[]
    for ip in peers:
        for field in ('src_port','dst_port'):
            lines.append(f'filter add dev {dev} egress protocol ip pref 100 flower dst_ip {ip}/32 ip_proto tcp {field} 15380 action mirred egress redirect dev {ifb}')
    cmd('tc','-batch','-',inp='\n'.join(lines)+'\n')
    report(event='armed',peers=peers,qdisc=cmd('tc','qdisc','show','dev',dev))
    for t in [40,60,80]:
        sleep_until(start+t);before=tcp()
        cmd('tc','qdisc','change','dev',ifb,'root','netem','loss','random',mode+'%')
        report(event='on',pulse=t,retrans=before,counters=cmd('tc','-s','qdisc','show','dev',ifb))
        sleep_until(start+t+4)
        cmd('tc','qdisc','change','dev',ifb,'root','netem','loss','random','0%')
        report(event='off',pulse=t,retrans=tcp(),counters=cmd('tc','-s','qdisc','show','dev',ifb))
    sleep_until(start+133)
finally:
    if 'clsact' in made:cmd('tc','qdisc','del','dev',dev,'clsact')
    if ifb in made:cmd('ip','link','del',ifb)
    report(event='clean')
