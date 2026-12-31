"""Entry-point smoke: actual local HTTP backend and verified test Mihomo."""
import http.client,json,os,re,subprocess,sys,tempfile,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
 with tempfile.TemporaryDirectory() as d:
  p=subprocess.Popen([sys.executable,str(ROOT/"app.py"),"--dev","--data",d,"--core",os.environ["SMARTROUTE_TEST_CORE"],"--no-browser"],stdout=subprocess.PIPE,text=True)
  try:
   url=re.search(r"http://127\.0\.0\.1:\d+/",p.stdout.readline()).group()
   op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
   html=op.open(url).read().decode()
   token=re.search(r'name="smart-token" content="([^"]+)"',html).group(1)
   assert 'SmartRoute' in html and '__TOKEN__' not in html
   assert 'function render' in op.open(url+"app.js").read().decode()
   for headers in ({},{"Host":"evil.example","X-SmartRoute-Token":token},{"Origin":"https://evil.example","X-SmartRoute-Token":token}):
    try:
     op.open(urllib.request.Request(url+"api/state",headers=headers));raise AssertionError("request should be denied")
    except urllib.error.HTTPError as e:assert e.code==403
   def req(path,body=None):
    r=op.open(urllib.request.Request(url+path,data=json.dumps(body).encode() if body else None,headers={"X-SmartRoute-Token":token,"Content-Type":"application/json"}),timeout=10)
    return json.load(r)
   def wait(pred):
    for _ in range(100):
     s=req("api/state")
     if pred(s):return s
     time.sleep(.15)
    raise AssertionError(str(s.get("result")))
   secret='private-test-credential'
   req("api/action",{"action":"import","name":"Fixture","text":json.dumps({"proxies":[{"name":"Local fixture","type":"http","server":"127.0.0.1","port":19899,"username":"u","password":secret}]})})
   s=wait(lambda s:not s["task"] and len(s["subs"])==1)
   assert secret not in json.dumps(s)
   node=next(iter(s["nodes"]))
   req("api/action",{"action":"start"})
   s=wait(lambda s:s["running"] and not s["task"])
   req("api/action",{"action":"pin","group":"community","node":node})
   rows={r["id"]:r for r in req("api/state")["groups"]}
   assert rows["community"]["current"]==node and rows["store"]["current"]=="DIRECT" and rows["opencode"]["current"]=="REJECT"
   req("api/action",{"action":"stop"});wait(lambda s:not s["running"])
   req("api/action",{"action":"exit"});p.wait(timeout=10)
  finally:
   if p.poll() is None:p.terminate();p.wait(timeout=5)
 print("HTTP entry-point smoke: PASS")
if __name__=="__main__":main()
