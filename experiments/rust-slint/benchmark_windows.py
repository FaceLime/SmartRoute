"""Compare only two owned mock UI processes, no VPN or user settings.
All numbers are runner-specific. RSS sums may count shared pages more than once;
private bytes on Windows measure committed private memory, not resident memory.
"""
import argparse, json, os, queue, statistics, subprocess, sys, threading, time
from pathlib import Path
try:
    import psutil
except ImportError as exc:
    raise SystemExit('Install pinned psutil in the isolated benchmark venv') from exc

def process_snapshot(root):
    try:
        members=[root]+root.children(recursive=True)
    except (psutil.NoSuchProcess,psutil.AccessDenied):
        return {}
    result={}
    for p in members:
        try:
            with p.oneshot():
                ident=(p.pid,p.create_time())
                info=p.memory_info();cpu=p.cpu_times()
                result[ident]={'rss':info.rss,'private':getattr(info,'private',None),'cpu':cpu.user+cpu.system}
        except (psutil.NoSuchProcess,psutil.AccessDenied,psutil.ZombieProcess):pass
    return result

def measure(command):
    start=time.monotonic(); child=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace')
    q=queue.Queue(); owned=psutil.Process(child.pid)
    def read():
        for line in child.stdout:
            if 'SMARTROUTE_UI_READY' in line:q.put('ready')
        q.put('exit')
    threading.Thread(target=read,daemon=True).start()
    try:
        try:marker=q.get(timeout=25)
        except queue.Empty:return {'status':'unavailable','reason':'ui_ready_timeout'}
        if marker!='ready' or child.poll() is not None:return {'status':'unavailable','reason':'window_not_confirmed'}
        ready_ms=round((time.monotonic()-start)*1000)
        time.sleep(2)
        samples=[];previous=process_snapshot(owned);previous_time=time.monotonic()
        for _ in range(5):
            time.sleep(1)
            snap=process_snapshot(owned);now=time.monotonic();elapsed=now-previous_time
            if not snap or child.poll() is not None:return {'status':'unavailable','reason':'window_closed_during_sample'}
            shared=set(snap)&set(previous)
            cpu=sum(max(0,snap[k]['cpu']-previous[k]['cpu']) for k in shared)
            private=[x['private'] for x in snap.values()]
            samples.append({'processes':len(snap),'rss_mib':sum(x['rss'] for x in snap.values())/1048576,'private_mib':sum(private)/1048576 if all(x is not None for x in private) else None,'cpu_one_core_percent':100*cpu/elapsed})
            previous=snap;previous_time=now
        result={'status':'ok','ready_ms':ready_ms,'samples':samples}
        for k in ('processes','rss_mib','private_mib','cpu_one_core_percent'):
            values=[s[k] for s in samples if s[k] is not None];result['median_'+k]=round(statistics.median(values),2) if values else None
        return result
    finally:
        try:child.wait(timeout=25)
        except subprocess.TimeoutExpired:
            # This is the explicitly owned offline demo process only; never
            # stop, enumerate or alter a running installed SmartRoute instance.
            if owned.is_running() and child.poll() is None:child.terminate()
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:child.kill();child.wait()
        if child.stdout is not None:child.stdout.close()

def main():
    p=argparse.ArgumentParser();p.add_argument('--prototype',required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--runs',type=int,default=3);args=p.parse_args()
    if os.name!='nt':raise SystemExit('Windows benchmark only')
    runs=max(1,min(3,args.runs));exe=Path(args.prototype).resolve(strict=True);fixture=Path(__file__).with_name('webview_fixture.py')
    out={'schema':1,'scope':'isolated synthetic UI only (not real SmartRoute, not network throughput)','logical_cpus':os.cpu_count(),'runs':[]}
    for i in range(runs):
        pair={}
        order=[('slint',[str(exe),'--benchmark']),('webview2',[sys.executable,str(fixture)])]
        if i%2:order.reverse()
        for name,cmd in order:
            try:pair[name]=measure(cmd)
            except (OSError,psutil.Error):pair[name]={'status':'unavailable','reason':'process_measurement_unavailable'}
        out['runs'].append(pair)
    for name in ('slint','webview2'):
        valid=[x[name] for x in out['runs'] if x.get(name,{}).get('status')=='ok']
        out[name]={'valid_runs':len(valid)}
        for k in ('ready_ms','median_processes','median_rss_mib','median_private_mib','median_cpu_one_core_percent'):
            values=[x[k] for x in valid if x[k] is not None];out[name][k]=round(statistics.median(values),2) if values else None
    args.output.write_text(json.dumps(out,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in out.items() if k!='runs'},ensure_ascii=False),flush=True)

if __name__=='__main__':main()
