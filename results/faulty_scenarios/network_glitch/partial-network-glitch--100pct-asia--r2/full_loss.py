import concurrent.futures
import json
import subprocess
import time
from pathlib import Path

wd=Path.cwd()
plan=json.loads((wd.parent/'network-plan.json').read_text())
hosts=plan['endpoints']
regional_config=wd/'regional.json'
host_script='/home/ccclr0302/neat-formal-netem.py'
if regional_config.exists():
    from regional_topology import targets
    config=json.loads(regional_config.read_text())
    loss=str(config['loss'])
    peers_by_node=targets(plan,config['region'],config['loss'])
    host_script='/home/ccclr0302/neat-regional-netem.py'
else:
    peers_by_node={n:[ip for other,ip in hosts.items() if other!=n] for n in hosts}
    loss=wd.name.split('-')[0].removeprefix('netem')
assert loss in ('5','10','50','100')
def fleet(fn):
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        return dict(zip(hosts,ex.map(fn,hosts)))
def ssh(n,cmd):
    return subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=5',hosts[n],cmd],capture_output=True,text=True,check=True,timeout=16).stdout
def name(start):return f'neat-formal-{loss}-{start}'
def logfile(start):return '/tmp/'+name(start)+'.jsonl'
def arm(n,start):
    ip=hosts[n]; peers=' '.join(peers_by_node[n])
    before=time.time()
    remote=float(ssh(n,'date +%s.%N'))
    assert before-.1<=remote<=time.time()+.1
    job=f'exec python3 {host_script} {loss} {start} {ip} {peers} > {logfile(start)} 2>&1'
    ssh(n,f'sudo systemd-run --quiet --unit={name(start)} /bin/sh -c '+repr(job))
    for _ in range(4):
        data=ssh(n,f'cat {logfile(start)}')
        if '"armed"' in data:return time.time()
        time.sleep(.3)
    raise RuntimeError((n,data))
def finish(n,start):
    time.sleep(max(0,start+134-time.time()))
    events=list(map(json.loads,ssh(n,f'cat {logfile(start)}').splitlines()))
    assert [r['event'] for r in events]==['armed','on','off','on','off','on','off','clean']
    if regional_config.exists():
        assert events[0]['peers']==peers_by_node[n]
    return events
