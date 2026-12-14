from single_rr import *
from urllib.parse import urlparse
def verify(item):
 name,ep=item
 cmd='hostname && systemctl is-active '+UNIT+' && sudo -n sha256sum /proc/$(systemctl show '+UNIT+' -p MainPID --value)/exe'
 for _ in range(20):
  v=subprocess.run(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=4',urlparse(ep).hostname,cmd],capture_output=True,text=True)
  if v.returncode==0:
   val=v.stdout.splitlines()
   assert val[:2]==[name,'active'] and val[2].split()[0]=='e07baadf458b4f0722560894c249cfa102e0ec326f29a3465211735db74f929d'
   return name,val[2].split()[0]
  time.sleep(3)
 raise RuntimeError(name)
with concurrent.futures.ThreadPoolExecutor(16) as ex:versions=dict(ex.map(verify,R['endpoints'].items()))
assert len(versions)==16 and POLICY in ('shared_node3','fixed','global_ordered','global_random','delayed_backup') and not (OUT/'events-1.jsonl').exists()
save('running-versions.json',versions);print('versions verified',len(versions))
