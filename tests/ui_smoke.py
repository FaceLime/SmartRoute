"""Optional UI smoke; Linux cloud test with verified official core. No external traffic."""
import json, os, re, subprocess, sys, tempfile, time
from pathlib import Path
from playwright.sync_api import sync_playwright
ROOT=Path(__file__).resolve().parents[1]
def run():
    with tempfile.TemporaryDirectory() as d:
        p=subprocess.Popen([sys.executable,str(ROOT/"app.py"),"--dev","--data",d,"--core",os.environ["SMARTROUTE_TEST_CORE"],"--no-browser"],stdout=subprocess.PIPE,text=True)
        try:
            line=p.stdout.readline();url=re.search(r"http://127\.0\.0\.1:\d+/",line).group()
            with sync_playwright() as pw:
                b=pw.chromium.launch(executable_path=os.environ.get("SMARTROUTE_CHROMIUM") or None,headless=True,args=json.loads(os.environ.get("SMARTROUTE_CHROMIUM_ARGS",'["--no-sandbox"]')))
                page=b.new_page(viewport={"width":1440,"height":920});errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
                page.goto(url);page.locator("#nav [data-page=overview]").wait_for()
                assert page.request.get(url+"api/state").status==403
                assert page.request.get(url+"api/state",headers={"Host":"evil.example"}).status==403
                page.locator("#nav [data-page=subscriptions]").click()
                page.locator("input[name=name]").fill("Тестовая подписка")
                page.locator("#subtext").fill(json.dumps({"proxies":[{"name":"Local fixture","type":"http","server":"127.0.0.1","port":19899}]}))
                page.get_by_role("button",name="Импортировать").click()
                page.get_by_text("Тестовая подписка",exact=True).wait_for(timeout=15000)
                page.locator("#nav [data-page=overview]").click()
                page.locator("[data-action=start]").first.click()
                page.get_by_text("● Тестовое ядро работает",exact=True).wait_for(timeout=20000)
                page.locator("#nav [data-page=routing]").click()
                page.locator("#pin-community").select_option(label="Local fixture")
                page.locator("[data-action=pin][data-group=community]").click()
                page.wait_for_timeout(1200)
                data=page.evaluate("async () => (await fetch('/api/state',{headers:{'X-SmartRoute-Token':document.querySelector('meta[name=smart-token]').content}})).json()")
                groups={g["id"]:g for g in data["groups"]}
                assert groups["community"]["current"].startswith("N-"),groups["community"]
                assert groups["store"]["current"]=="DIRECT"
                assert groups["opencode"]["current"]=="REJECT"
                page.locator("#nav [data-page=overview]").click();page.screenshot(path="/tmp/smartroute-ui.png",full_page=True)
                page.locator("[data-action=stop]").first.click()
                page.get_by_text("○ Ядро остановлено",exact=True).wait_for()
                assert not errors,errors
                page.on("dialog",lambda d:d.accept());page.locator("#exit").click()
                b.close()
            p.wait(timeout=10)
        finally:
            if p.poll() is None:p.terminate();p.wait(timeout=5)
if __name__=="__main__":run();print("UI smoke: pass")
