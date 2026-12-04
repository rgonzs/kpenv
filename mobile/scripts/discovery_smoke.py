#!/usr/bin/env python3
"""macOS: verify a disposable CLI worker advertises and withdraws via Bonjour."""
import argparse,os,json,subprocess,tempfile,threading,queue,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--bind',required=True);args=p.parse_args()
cli=str(ROOT/'target/debug/kpenv')
with tempfile.TemporaryDirectory(prefix='kpenv-discovery-') as tmp:
 env={k:v for k,v in os.environ.items() if not k.startswith('KPENV_')};env['KPENV_CONFIG']=str(Path(tmp)/'config')
 subprocess.run([str(ROOT/'target/debug/examples/create_mobile_test_vaults'),tmp],check=True,capture_output=True)
 subprocess.run([cli,'mobile','list'],env=env,check=True,capture_output=True)
 state_path=Path(tmp)/'mobile/identity.json';state=json.loads(state_path.read_text());device='c'*64
 state['peers'][device]={'label':'Disposable test'};state_path.write_text(json.dumps(state))
 config=Path(tmp)/'config';config.write_text(config.read_text().replace('[mobile]','[mobile]\nbind_address = "'+args.bind+'"'))
 subprocess.run([cli,'mobile','register','--db','personal','--device',device],env=env,check=True,capture_output=True)
 browser=subprocess.Popen(['/usr/bin/dns-sd','-B','_kpenv-unlock._tcp','local.'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
 events=queue.Queue()
 def lines():
  for line in browser.stdout:
   text=line.decode(errors='replace').strip()
   if 'Add' in text or 'Rmv' in text:events.put(text)
 threading.Thread(target=lines,daemon=True).start()
 worker=subprocess.Popen([cli,'read','--db','personal','--mobile-timeout','12','kp://Entry'],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 try:
  endpoint=None
  while endpoint is None:
   line=worker.stderr.readline().decode().strip()
   if line.startswith('{'):endpoint=json.loads(line)
   elif not line and worker.poll() is not None:raise RuntimeError('Worker did not start')
  end=time.monotonic()+10;matched=None
  while time.monotonic()<end and matched is None:
   event=events.get(timeout=max(.1,end-time.monotonic()))
   if 'Add' not in event:continue
   name=event.split()[-1]
   if not name.startswith('kpenv-'):continue
   resolver=subprocess.Popen(['/usr/bin/dns-sd','-L',name,'_kpenv-unlock._tcp','local.'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
   resolved=queue.Queue()
   def resolve_lines(proc=resolver,q=resolved):
    for line in proc.stdout:q.put(line.decode(errors='replace').strip())
   threading.Thread(target=resolve_lines,daemon=True).start()
   try:
    lookup_end=time.monotonic()+3
    while time.monotonic()<lookup_end:
     line=resolved.get(timeout=max(.1,lookup_end-time.monotonic()))
     if 'pc='+endpoint['pc_spki_sha256'] in line:
      matched=name
      assert all(key+'=' in line for key in ['v','pc','sid','target','expires'])
      assert 'vault' not in line and 'password' not in line
      break
   except queue.Empty:pass
   finally:resolver.terminate();resolver.wait(timeout=5)
  assert matched,'Bonjour did not resolve this worker advertisement'
  print('PASS: native Bonjour discovered the real worker and its bounded public TXT schema',flush=True)
  output,errors=worker.communicate(timeout=15)
  assert worker.returncode!=0 and not output and b'no terminal available' in errors
  removed=False;end=time.monotonic()+5
  while time.monotonic()<end:
   try:event=events.get(timeout=max(.1,end-time.monotonic()))
   except queue.Empty:break
   if 'Rmv' in event and event.split()[-1]==matched:removed=True;break
  assert removed,'Advertisement was not withdrawn at timeout'
  print('PASS: advertisement withdrawn when worker expired; no persistent daemon',flush=True)
 finally:
  browser.terminate();browser.wait(timeout=5)
  if worker.poll() is None:worker.kill();worker.wait(timeout=5)
