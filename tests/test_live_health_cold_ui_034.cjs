/* Local synthetic browser: actual status vs startup review; safe cold consent. */
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process');
const {chromium}=require('playwright'),project=path.resolve(__dirname,'..');
async function main(){
 const data=fs.mkdtempSync(path.join(os.tmpdir(),'sr-cold-health-'));let browser,server;const calls=[],errors=[];
 try{
  server=cp.spawn(process.env.PYTHON||'python',[path.join(project,'app.py'),'--dev','--data',data,'--core','/bin/false','--no-browser','--port','19876'],{stdio:['ignore','pipe','pipe']});
  const url=await new Promise((ok,no)=>{let buf='';server.stdout.on('data',d=>{buf+=d;const found=buf.match(/http:\/\/127\.0\.0\.1:\d+\//);if(found)ok(found[0])});server.stderr.on('data',d=>console.log(String(d)));server.once('exit',c=>no(Error('service exit '+c)));setTimeout(()=>no(Error('service timeout')),15000).unref()});
  const options={headless:true};if(process.env.SMARTROUTE_CHROMIUM)options.executablePath=process.env.SMARTROUTE_CHROMIUM;if(process.env.SMARTROUTE_CHROMIUM_ARGS)options.args=JSON.parse(process.env.SMARTROUTE_CHROMIUM_ARGS);
  browser=await chromium.launch(options);const page=await browser.newPage({viewport:{width:1280,height:820}});page.on('pageerror',e=>errors.push(String(e)));await page.goto(url);await page.locator('#nav [data-page=overview]').waitFor();
  const mock=await page.evaluate(async()=>{let t=document.querySelector('meta[name=smart-token]').content;return await(await fetch('/api/state',{headers:{'X-SmartRoute-Token':t}})).json()});
  Object.assign(mock,{running:false,pending:true,core_installed:true,checking:false,task:'',stopping:false});mock.elevation={available:true,admin:true};mock.xray={...mock.xray,installed:false,running:false,configured_count:47};mock.tun_preferences={dns:'cloudflare',hybrid:false};
  mock.nodes={'N-fixture':{label:'Example',type:'vless',excluded:false}};mock.subs=[{id:'fixture',name:'Fixture',count:1,included_count:1,expiry:null}];
  const checks={admin:true,network:true,proxy_clear:true,routes_ready:true,conflicts_clear:true};
  mock.tun={...mock.tun,supported:true,active:false,status:'idle',cleanup:'not_run',connect_phase:'idle',connect_attempt:0,connect_cold_review:false,connect_warning:false,checks};
  await page.route('**/api/state',rt=>rt.fulfill({status:200,json:mock}));
  await page.route('**/api/ui-ready',rt=>rt.fulfill({status:200,json:{ok:true}}));
  await page.route('**/api/action',rt=>{
   const b=rt.request().postDataJSON();calls.push(b);
   if(b.action==='tun_connect')Object.assign(mock.tun,{status:'warning',connect_phase:'warning',connect_attempt:1,connect_warning:true,connect_cold_review:true,connect_dns:b.dns,connect_hybrid:b.hybrid,connect_allow_local_adapter_changes:b.allow_local_adapter_changes,hybrid_requested:false,route_override_available:true,unverified_groups:['4pda'],checks:{...checks,routes_ready:false}});
   if(b.action==='tun_start'){
    mock.running=true;mock.pending=false;
    Object.assign(mock.tun,{active:true,status:'active',connect_warning:false,connect_cold_review:false,connect_phase:'active',route_override_available:false,route_override_active:true,connect_routes:{total:19,done:19,ok:16,failed:3,skipped:0},checks});
    for(const g of mock.groups){g.current=g.id==='ru'?'DIRECT':'N-fixture';g.applied_group={mode:g.id==='ru'?'direct':'vpn'};g.route_status=g.id==='ru'?'unverified':'healthy';g.cells={};}
    for(const [id,code,status,service,reason] of [['4pda',403,'limited','restricted','http_access_or_rate_limit'],['steam_chat',404,'service_error','unexpected_response','unexpected_http_status'],['discord_media',403,'limited','restricted','http_access_or_rate_limit']]){const g=mock.groups.find(x=>x.id===id);g.route_status=status;g.route_reachability='responded';g.service_status=service;g.cells={'N-fixture':{last:{http_code:code,status:status==='service_error'?'fail':'uncertain',reason,reachability:'responded',service_status:service,t:Date.now()/1000,delay:100}}};}
   }
   return rt.fulfill({status:200,json:{ok:true}});
  });
  await page.reload();const connect=page.locator('.hero-tun-control [data-action=tun_connect]');await connect.waitFor();assert(await connect.isEnabled(),'plain TUN with Xray excluded must not require Xray installed');
  const dialog=page.locator('#confirm-dialog');await connect.click();await dialog.waitFor({state:'visible'});
  assert.equal(mock.running,false,'cold review must not start an isolated core');
  await page.locator('#confirm-ok').click();await page.getByText('TUN работает · 1 групп требуют внимания',{exact:true}).waitFor();
  assert.deepEqual(calls.map(x=>x.action),['tun_connect','tun_start']);assert.equal(calls[1].connect_attempt,1);assert.equal(calls[1].allow_unverified_routes,true);
  await page.getByText('HTTP-ответы с ограничением · 2',{exact:true}).waitFor();assert(await page.getByText(/4PDA: сервис ответил, ограничив запрос \(HTTP 403\)/).isVisible());
  assert(await page.getByText(/Steam · чат: HTTP 404 · ошибка сервиса/).isVisible());
  assert(await page.getByText('● TUN / DNS · есть замечания',{exact:true}).isVisible());
  for(const g of mock.groups)if(g.id!=='ru'){g.route_status='healthy';g.route_reachability='responded';g.service_status='expected_response';g.cells={};}
  await page.evaluate(()=>refresh(true));await page.getByText('● TUN / DNS включены',{exact:true}).waitFor();
  assert.equal(await page.getByText(/TUN работает · .* групп требуют внимания/).count(),0);
  assert.equal(mock.tun.route_override_active,true,'historical route guard remains set');
  await page.locator('[data-action=tun_details]').click();
  await page.getByText('Запущено с разрешением на непроверенные маршруты',{exact:true}).waitFor();
  assert.deepEqual(errors,[]);console.log('LIVE HEALTH / COLD UI PASS: no isolated prerequisite, exact reviewed start, separate HTTP restrictions and service error shown, historical consent retained after successful checks.');
 }finally{if(browser)await browser.close();if(server&&server.exitCode===null){server.kill();await new Promise(r=>server.once('exit',r))}fs.rmSync(data,{recursive:true,force:true})}
}
main().catch(e=>{console.error(e);process.exit(1)});
