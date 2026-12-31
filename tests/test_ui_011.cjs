/* Optional real-browser UI regression. Requires Node + Playwright/Chromium.
 * Set SMARTROUTE_TEST_CORE to a verified executable for this OS. For a supplied
 * headless binary set SMARTROUTE_CHROMIUM (and optional JSON SMARTROUTE_CHROMIUM_ARGS).
 * All fixtures are local, synthetic data; no real subscription or network check.
 */
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process');
const {chromium}=require('playwright');
const project=path.resolve(__dirname,'..');
const core=process.env.SMARTROUTE_TEST_CORE;
if(!core){console.error('Set SMARTROUTE_TEST_CORE to verified Mihomo executable');process.exit(2)}
async function main(){
 const data=fs.mkdtempSync(path.join(os.tmpdir(),'srui-'));let server,browser;
 try {
  server=cp.spawn(process.env.PYTHON||'python',[path.join(project,'app.py'),'--dev','--data',data,'--core',core,'--no-browser','--port','19882'],{stdio:['ignore','pipe','pipe']});
  const url=await new Promise((resolve,reject)=>{let buf='';server.stdout.on('data',d=>{buf+=d;const found=buf.match(/http:\/\/127\.0\.0\.1:\d+\//);if(found)resolve(found[0])});server.stderr.on('data',d=>console.log('service stderr',d.toString()));server.once('exit',c=>reject(new Error('service exit '+c)));setTimeout(()=>reject(new Error('service timeout')),15000).unref()});
  let opts={headless:true};if(process.env.SMARTROUTE_CHROMIUM)opts.executablePath=process.env.SMARTROUTE_CHROMIUM;if(process.env.SMARTROUTE_CHROMIUM_ARGS)opts.args=JSON.parse(process.env.SMARTROUTE_CHROMIUM_ARGS);
  browser=await chromium.launch(opts);let page=await browser.newPage({viewport:{width:1280,height:820},acceptDownloads:true});const errors=[];page.on('pageerror',e=>errors.push(String(e)));await page.goto(url);await page.locator('#nav [data-page=servers]').waitFor();
  const nav=async id=>page.locator('#nav [data-page='+id+']').click();
  const api=async(body)=>page.evaluate(async d=>{let token=document.querySelector('meta[name=smart-token]').content;return await(await fetch(d?'/api/action':'/api/state',{method:d?'POST':'GET',headers:{'X-SmartRoute-Token':token,...(d?{'Content-Type':'application/json'}:{})},...(d?{body:JSON.stringify(d)}:{})})).json()},body);
  async function waitFor(pred,timeout=20000){let end=Date.now()+timeout;while(Date.now()<end){let s=await api(null);if(pred(s))return s;await page.waitForTimeout(100)}throw new Error('state timed out')}
  await nav('subscriptions');
  let valid=Array.from({length:12},(_,i)=>({name:'Test '+i,type:'http',server:'127.0.0.1',port:21000+i}));let broken=Array.from({length:50},(_,i)=>({name:'Fixture invalid '+i,type:'unsupported',server:'127.0.0.1',port:22000+i}));
  await page.locator('#subForm input[name=name]').fill('Report <fixture>');await page.locator('#subtext').fill(JSON.stringify({proxies:[...valid,...broken]}));await page.locator('[data-action=import]').click();await waitFor(s=>s.subs.length===1&&!s.task);await page.getByText('12 из 62 узлов',{exact:true}).waitFor();assert(await page.getByText('Отклонено 50',{exact:true}).count());assert(await page.getByText('Причины отклонения',{exact:true}).count());
  // Add a 62-node fixture through the real HTTP entry point, then verify scrolling.
  let fixture={proxies:Array.from({length:62},(_,i)=>({name:'QA server '+(i+1),type:'http',server:'127.0.0.1',port:23000+i}))};assert((await api({action:'import',name:'Scroll fixture',text:JSON.stringify(fixture)})).ok);await waitFor(s=>Object.keys(s.nodes).length===74&&!s.task);await page.waitForTimeout(2600);await nav('servers');
  let scroll=page.locator('[data-scroll-key=server-table]');await scroll.waitFor();await scroll.evaluate(el=>{el.scrollTop=500;window._scrollNode=el});await page.waitForTimeout(3000);assert.equal(await scroll.evaluate(el=>el.scrollTop),500);assert(await scroll.evaluate(el=>el===window._scrollNode),'stable poll must not replace unchanged DOM');
  let st=await api(null),node=Object.keys(st.nodes)[0];assert((await api({action:'exclude',node,excluded:true})).ok);await page.getByText('Исключён',{exact:true}).waitFor();assert.equal(await scroll.evaluate(el=>el.scrollTop),500,'scroll position restored even when table data changes');
  await page.locator('#server-search').fill('QA server 32');assert.equal(await scroll.locator('tbody tr').count(),1);await page.locator('#server-search').fill('');assert.equal(await scroll.locator('tbody tr').count(),74);
  await nav('routing');let pol=page.locator('[data-scroll-key=policy-table]');await pol.evaluate(el=>el.scrollTop=500);await page.waitForTimeout(3000);assert.equal(await pol.evaluate(el=>el.scrollTop),500);
  let mode=page.locator('#mode-opencode');await mode.selectOption('region');let region=page.locator('#region-opencode');await region.fill('Test region');await region.focus();await page.waitForTimeout(2800);assert.equal(await region.inputValue(),'Test region');assert(await region.evaluate(el=>document.activeElement===el));await page.locator('[data-action=policy][data-group=opencode]').click();await waitFor(s=>s.groups.find(g=>g.id==='opencode').group.region==='Test region');
  await nav('logs');await page.locator('[data-action=show_diag]').click();let diag=page.locator('#diag-text');await diag.waitFor();let report=JSON.parse(await diag.inputValue());assert.equal(report.schema,1);assert(!JSON.stringify(report).includes('Report <fixture>'),'safe diagnostics excludes private names');
  let download=page.waitForEvent('download');await page.locator('[data-action=download_diag]').click();let dl=await download;assert.match(dl.suggestedFilename(),/^SmartRoute-diagnostics-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}-\d{3}\.json$/);assert(JSON.parse(fs.readFileSync(await dl.path(),'utf8')).schema===1);
  await nav('monitor');await page.locator('#monitor-checked').check();assert.equal(await page.locator('[data-scroll-key=matrix] thead th').count(),3,'only DIRECT remains before measurements');
  await nav('overview');assert.equal(await page.locator('.workflow .step').count(),5);assert(await page.locator('.workflow').getByText('Дополнительное ядро Xray').isVisible());if(process.env.SMARTROUTE_SCREENSHOT)await page.screenshot({path:process.env.SMARTROUTE_SCREENSHOT});await page.locator('#theme').click();assert(await page.locator('html').evaluate(el=>el.classList.contains('light')));assert.deepEqual(errors,[]);
  console.log('UI PASS: 62-node report, unchanged and changed-data scroll, search, policy focus/draft, sanitized JSON download, monitor filter, theme; zero page errors.');
 }finally{if(browser)await browser.close();if(server&&server.exitCode===null){server.kill();await new Promise(r=>server.once('exit',r)).catch(()=>{})}fs.rmSync(data,{recursive:true,force:true})}
}
main().catch(e=>{console.error(e);process.exit(1)})
