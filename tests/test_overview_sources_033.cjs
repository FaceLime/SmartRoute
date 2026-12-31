/* Local synthetic UI: real single-URI import, source count and expiry variants. */
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process');
const {chromium}=require('playwright'),project=path.resolve(__dirname,'..');
async function main(){
 const data=fs.mkdtempSync(path.join(os.tmpdir(),'sr-sources-'));let browser,server;const errors=[];
 try{
  server=cp.spawn(process.env.PYTHON||'python',[path.join(project,'app.py'),'--dev','--data',data,'--core','/bin/false','--no-browser','--port','19877'],{stdio:['ignore','pipe','pipe']});
  const url=await new Promise((ok,no)=>{let buf='';server.stdout.on('data',d=>{buf+=d;const found=buf.match(/http:\/\/127\.0\.0\.1:\d+\//);if(found)ok(found[0])});server.stderr.on('data',d=>console.log(String(d)));server.once('exit',c=>no(Error('service exit '+c)));setTimeout(()=>no(Error('service timeout')),15000).unref()});
  const options={headless:true};if(process.env.SMARTROUTE_CHROMIUM)options.executablePath=process.env.SMARTROUTE_CHROMIUM;if(process.env.SMARTROUTE_CHROMIUM_ARGS)options.args=JSON.parse(process.env.SMARTROUTE_CHROMIUM_ARGS);
  browser=await chromium.launch(options);const page=await browser.newPage({viewport:{width:1280,height:820}});page.on('pageerror',e=>errors.push(String(e)));await page.goto(url);
  const notice=page.locator('#overview-subscription-notice');
  await notice.getByText('Добавьте подписку или сервер',{exact:true}).waitFor();await notice.getByRole('button',{name:'Добавить подписку / сервер'}).click();await page.locator('#subForm').waitFor();
  await page.locator('#subForm [name=name]').fill('Synthetic server');
  await page.locator('#subtext').fill('ss://YWVzLTEyOC1nY206Zml4dHVyZQ@example.invalid:443');
  await page.locator('#subForm [data-action=import]').click();
  await page.waitForFunction(()=>state?.subs?.length===1 && !state.task);
  await page.locator('#nav [data-page=overview]').click();
  await notice.waitFor({state:'hidden'});
  const mock=await page.evaluate(async()=>{let t=document.querySelector('meta[name=smart-token]').content;return await(await fetch('/api/state',{headers:{'X-SmartRoute-Token':t}})).json()});
  const node=Object.keys(mock.nodes)[0],sub=mock.subs[0],now=Math.floor(Date.now()/1000);
  assert.equal(sub.included_count,1);
  await page.route('**/api/state',rt=>rt.fulfill({status:200,json:mock}));
  async function change(setup,heading){
   setup();await page.evaluate(()=>refresh(true));if(heading)await notice.getByText(heading,{exact:true}).waitFor();else await notice.waitFor({state:'hidden'});
  }
  await change(()=>{mock.subs=[{...sub,expiry:now-10}];},'Срок действия подписок истёк');
  await change(()=>{mock.subs=[{...sub,expiry:null,included_count:0}];mock.nodes[node].excluded=true;},'Все VPN-узлы исключены');
  await notice.getByRole('button',{name:'Выбрать сервер'}).click();await page.getByText('Серверы подписок',{exact:true}).waitFor();
  await page.locator('#nav [data-page=overview]').click();
  await change(()=>{mock.nodes[node].excluded=false;mock.subs=[{...sub,expiry:now-10},{...sub,id:'test-current',expiry:null,included_count:0}];},'Нет включённых узлов в действующих подписках');
  await change(()=>{mock.subs[1].included_count=1;},null);
  await change(()=>{mock.nodes={};mock.subs=[{...sub,count:0,included_count:0}];},'Нет совместимых VPN-узлов');
  await change(()=>{mock.subs=[];mock.running=true;mock.pending=true;},'Добавьте подписку или сервер');
  assert(await notice.getByText('Текущее подключение не изменяется.',{exact:false}).isVisible());
  await page.setViewportSize({width:640,height:700});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  assert.deepEqual(errors,[]);console.log('OVERVIEW SOURCES PASS: real manual server import, no source, expired, disabled, mixed source, empty, active draft; no external traffic.');
 }finally{if(browser)await browser.close();if(server&&server.exitCode===null){server.kill();await new Promise(r=>server.once('exit',r))}fs.rmSync(data,{recursive:true,force:true})}
}
main().catch(e=>{console.error(e);process.exit(1)});
