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
  // Mock only the local state/action endpoints to exercise all Xray workflow
  // states and report colors, independent of OS support or real core downloads.
  const mock=await api(null),calls=[],dialogs=[];page.on('dialog',d=>{dialogs.push(d.message());d.dismiss()});
  mock.running=false;mock.pending=false;mock.core_installed=true;mock.task='';mock.checking=false;mock.stopping=false;
  mock.xray={...mock.xray,supported:true,installed:false,running:false,configured_count:0,active_count:0};
  await page.route('**/api/state',rt=>rt.fulfill({status:200,json:mock}));
  // Delay mock completion slightly so a dialog-close/request-capture race
  // cannot accidentally pass on a fast local browser.
  await page.route('**/api/action',async rt=>{await new Promise(resolve=>setTimeout(resolve,75));calls.push(rt.request().postDataJSON());return rt.fulfill({status:200,json:{ok:true}})});
  const workflow=page.locator('.workflow'),xrayStep=workflow.locator('.step').nth(2),modal=page.locator('#confirm-dialog');
  const isActionRequest=r=>r.url().endsWith('/api/action')&&r.method()==='POST';
  // Closing a dialog is synchronous, but its async click handler may dispatch
  // the request on a later tick. Arm the response waiter before confirmation.
  const actionResponse=()=>page.waitForResponse(r=>isActionRequest(r.request()),{timeout:10000});
  async function cancelAndAssertNoAction(expected){
   const unexpected=page.waitForRequest(isActionRequest,{timeout:1000}).then(()=>true,e=>{if(e.name==='TimeoutError')return false;throw e});
   await page.locator('#confirm-cancel').click();await modal.waitFor({state:'hidden'});
   assert.equal(await unexpected,false,'cancelling confirmation must not issue an action request');assert.deepEqual(calls,expected);
  }
  await xrayStep.getByText('Не требуется для текущих узлов',{exact:true}).waitFor();assert(await xrayStep.evaluate(el=>el.classList.contains('done')));assert.equal(await xrayStep.locator('[data-action=download_xray]').count(),0);
  mock.xray.configured_count=47;
  await xrayStep.getByText('Не установлено · требуется для 47 узлов',{exact:true}).waitFor();assert(!await xrayStep.evaluate(el=>el.classList.contains('done')));
  const xrayDownload=xrayStep.locator('[data-action=download_xray]');assert(await xrayDownload.isEnabled());assert.equal(await workflow.locator('[data-action=start]').count(),0);
  await xrayDownload.click();await modal.waitFor({state:'visible'});await cancelAndAssertNoAction([]);
  await xrayDownload.click();await modal.waitFor({state:'visible'});await Promise.all([actionResponse(),page.locator('#confirm-ok').click()]);await modal.waitFor({state:'hidden'});assert.deepEqual(calls,[{action:'download_xray'}]);
  mock.xray.installed=true;await xrayStep.getByText('Установлено, будет запущено вместе с Mihomo',{exact:true}).waitFor();assert(await xrayStep.evaluate(el=>el.classList.contains('done')));assert.equal(await xrayDownload.count(),0);assert(await workflow.locator('[data-action=start]').isEnabled());
  mock.xray.running=true;mock.xray.active_count=47;mock.running=true;await xrayStep.getByText('Работает · 47 узлов',{exact:true}).waitFor();assert(await xrayStep.evaluate(el=>el.classList.contains('done')));
  mock.xray.running=false;mock.xray.active_count=0;mock.xray.configured_count=0;mock.running=false;await xrayStep.getByText('Установлено, сейчас не требуется',{exact:true}).waitFor();assert(await xrayStep.evaluate(el=>el.classList.contains('done')));assert.deepEqual(calls,[{action:'download_xray'}]);
  mock.subs=[{id:'colors-fixture',name:'Synthetic counts',updated:Date.now()/1000,count:61,remote:false,report:{format:'Base64 URI',accepted:61,rejected:1,duplicates:3,total:65,unsupported:1,invalid:0,insecure:0,reasons:{'неподдерживаемый тип':1},unsupported_fields:{synthetic:1},semantic_counts:{fm_tcp_mask:42,fm_quic:5,heartbeat_nonzero:2},mask_types:{tcp_fragment:42,quic_params:5},backends:{mihomo:14,xray:47}}}];
  await nav('subscriptions');await page.getByText('Synthetic counts',{exact:true}).waitFor();await page.getByText('Статистика специальных параметров',{exact:true}).waitFor();
  const reportColors=()=>page.evaluate(()=>{let out={};for(const box of document.querySelectorAll('.report-reasons'))out[box.querySelector(':scope > b').textContent]=[...box.querySelectorAll('li b')].map(e=>getComputedStyle(e).color);let probe=document.createElement('span');probe.className='status-fail';document.body.append(probe);out.red=getComputedStyle(probe).color;probe.style.color='var(--text)';out.neutral=getComputedStyle(probe).color;probe.remove();return out});
  for(let theme=0;theme<2;theme++){
   const colors=await reportColors();assert.notEqual(colors.red,colors.neutral);
   for(const name of ['Причины отклонения','Неподдержанные параметры (только имена)'])assert(colors[name].length&&colors[name].every(c=>c===colors.red),name+' must stay error red');
   for(const name of ['Статистика специальных параметров','Типы активных масок (без значений)'])assert(colors[name].length&&colors[name].every(c=>c===colors.neutral),name+' must use normal text color');
   if(theme===0)await page.locator('#theme').click();
  }
  mock.subs[0].report={...mock.subs[0].report,rejected:0,total:64,reasons:{},unsupported_fields:{},unsupported:0};await page.getByText('100% совместимых записей',{exact:true}).waitFor();assert.equal(await page.locator('.report-reasons:not(.report-info)').count(),0);assert(await page.getByText('Отклонено 0',{exact:true}).evaluate(el=>!el.classList.contains('bad')));assert.deepEqual(errors,[]);assert.deepEqual(dialogs,[]);
  // TUN readiness must bind the address check to the chosen hybrid mode
  // and DNS. All requests below are intercepted by the mocked action endpoint.
  mock.running=true;mock.pending=false;mock.xray={...mock.xray,installed:true,running:true,configured_count:47,active_count:47};
  const readyChecks={admin:true,network:true,proxy_clear:true,conflicts_clear:true,routes_ready:true};
  mock.tun={...mock.tun,supported:true,active:false,status:'ready',cleanup:'not_run',checks:{...readyChecks},hard_conflicts:[],soft_conflicts:[],blocked_groups:[],degraded_groups:[],reasons:[],hybrid_requested:false,hybrid_active:false,binding_reason:'ready_ipv4_only',binding_family:'ipv4_only',xray_schema_count:47,xray_eligible_count:47,xray_excluded_count:0,xray_address_dns:null,xray_address_status:'not_checked',xray_resolved_count:null};
  await nav('overview');const tunStart=page.locator('[data-action=tun_start]'),hybrid=page.locator('#tun-hybrid'),dnsChoice=page.locator('#tun-dns'),preflight=page.locator('[data-action=tun_preflight]');
  await page.getByText('Без гибридного режима 47 Xray-узлов исключаются из TUN.',{exact:false}).waitFor();assert(await tunStart.isEnabled());assert.equal(await page.getByText('Адреса Xray (DoH)',{exact:true}).count(),0);
  await hybrid.check();assert(await tunStart.isDisabled());await page.getByText('Выбор режима или DNS не проверен: повторите проверку готовности.',{exact:true}).waitFor();assert.deepEqual(calls,[{action:'download_xray'}]);
  const addressRow=page.locator('.tun-check').filter({hasText:'Адреса Xray (DoH)'}),routeRow=page.locator('.tun-check').filter({hasText:'Маршруты подготовлены'});
  mock.tun={...mock.tun,hybrid_requested:true,xray_address_dns:'cloudflare',xray_address_status:'not_checked',checks:{...readyChecks,addresses_ready:null}};
  await page.getByText('Адреса ещё не проверены',{exact:true}).waitFor();await addressRow.getByText('Не проверено',{exact:true}).waitFor();assert(await tunStart.isDisabled());assert.equal(await addressRow.locator('.chip.good').count(),0);assert(!(await page.locator('.tun-layout').textContent()).includes('Допущено к TUN: 47'));
  mock.tun={...mock.tun,xray_resolved_count:0,checks:{...readyChecks,addresses_ready:true}};await page.getByText('Подтверждённые IP-адреса: 0 из 47.',{exact:true}).waitFor();assert(await tunStart.isDisabled(),'contradictory not_checked + addresses_ready must never enable TUN');assert.equal(await addressRow.locator('.chip.good').count(),0);
  mock.tun={...mock.tun,status:'blocked',xray_address_status:'failed',xray_resolved_count:0,xray_address_failures:{timeout:5,dns_no_address:2,'secret.invalid':1},checks:{...readyChecks,routes_ready:false,addresses_ready:false},blocked_groups:['opencode'],reasons:['Синтетическая проверка адресов не пройдена.']};
  await page.getByText('Адреса не подтверждены',{exact:true}).waitFor();await addressRow.getByText('Не готово',{exact:true}).waitFor();assert.equal(await addressRow.locator('.chip.good').count(),0);assert.equal(await routeRow.locator('.chip.good').count(),0);assert(await tunStart.isDisabled());await page.getByText('Группы без подтверждённого маршрута: OpenCode',{exact:false}).waitFor();await page.getByText('Истекло время ожидания DoH: 5',{exact:true}).waitFor();await page.getByText('Нет адреса нужного типа: 2',{exact:true}).waitFor();assert(!(await page.locator('.tun-layout').textContent()).includes('secret.invalid'));
  mock.tun={...mock.tun,status:'ready',xray_address_status:'partial',xray_resolved_count:46,xray_address_failures:{timeout:1},checks:{...readyChecks,addresses_ready:true},blocked_groups:[],reasons:[]};
  await page.getByText('Часть адресов подтверждена',{exact:true}).waitFor();await page.getByText('Подтверждённые IP-адреса: 46 из 47.',{exact:true}).waitFor();assert(await addressRow.locator('.chip.good').isVisible());assert(await tunStart.isEnabled());
  mock.tun={...mock.tun,xray_address_status:'ready',xray_resolved_count:47,xray_address_failures:{}};await page.getByText('Адреса подтверждены',{exact:true}).waitFor();assert(await tunStart.isEnabled());
  await dnsChoice.selectOption('quad9');await page.getByText('Выбор режима или DNS не проверен: повторите проверку готовности.',{exact:true}).waitFor();assert(await tunStart.isDisabled());assert.equal(await addressRow.locator('.chip.good').count(),0);assert.deepEqual(calls,[{action:'download_xray'}]);
  await Promise.all([actionResponse(),preflight.click()]);assert.deepEqual(calls,[{action:'download_xray'},{action:'tun_preflight',hybrid:true,dns:'quad9'}]);
  mock.tun={...mock.tun,xray_address_dns:'quad9'};await page.getByText('Адреса подтверждены',{exact:true}).waitFor();assert(await tunStart.isEnabled());await tunStart.click();await modal.waitFor({state:'visible'});await cancelAndAssertNoAction([{action:'download_xray'},{action:'tun_preflight',hybrid:true,dns:'quad9'}]);assert.deepEqual(errors,[]);assert.deepEqual(dialogs,[]);
  // A verified rollback is not a successful TUN start. Show only static
  // localized diagnostics and distinguish actual isolated-core restoration.
  mock.tun={...mock.tun,status:'stopped',cleanup:'verified',start_phase:'failed',start_error:{phase:'adapter_observation',reason:'ipv4_dns_missing',observation:{binding_reason:'ready_ipv4_only'},isolated_restored:true}};
  await page.getByText('Последний запуск не подтверждён',{exact:true}).waitFor();await page.getByText('Проверка адаптера, маршрутов и DNS',{exact:true}).waitFor();await page.getByText('Не подтверждён DNS на адаптере IPv4',{exact:true}).waitFor();await page.getByText('Предыдущий изолированный контур восстановлен.',{exact:true}).waitFor();assert(await tunStart.isDisabled());
  mock.running=false;mock.tun.start_error={...mock.tun.start_error,isolated_restored:false};await page.getByText('Сеть восстановлена; изолированный контур не запущен.',{exact:true}).waitFor();assert.equal(await page.getByText('Предыдущий изолированный контур восстановлен.',{exact:true}).count(),0);
  mock.tun.start_error={phase:'synthetic-secret-phase.invalid',reason:'synthetic-secret-reason.invalid',core_reason:'synthetic-secret-core.invalid',bridge_reason:'synthetic-secret-bridge.invalid',observation:{binding_reason:'synthetic-secret-binding.invalid'},isolated_restored:false};await page.getByText('Не удалось подтвердить запуск',{exact:true}).waitFor();assert(!(await page.locator('.tun-layout').textContent()).includes('synthetic-secret'));
  mock.running=true;mock.tun={...mock.tun,status:'ready',cleanup:'not_run',start_phase:'not_started',start_error:null};await page.getByText('Последний запуск не подтверждён',{exact:true}).waitFor({state:'detached'});assert(await tunStart.isEnabled());assert.deepEqual(calls,[{action:'download_xray'},{action:'tun_preflight',hybrid:true,dns:'quad9'}]);assert.deepEqual(errors,[]);assert.deepEqual(dialogs,[]);
  // One-session route warnings are independent from Windows-conflict
  // consent. Never exercise real TUN; the same mocked POST route is active.
  const overrideStart=page.locator('[data-action=tun_start_override]');
  const startPayload=(allow_conflicts,allow_unverified_routes,hybrid=false)=>({action:'tun_start',confirm:true,dns:'quad9',hybrid,allow_conflicts,allow_unverified_routes});
  const softFixture={kind:'process',name:'synthetic-vpn-fixture',pid:555,started:'638999999999999999',can_close:false};
  const initialCalls=()=>calls.slice();
  async function confirmMockStart(button,expected){const previous=initialCalls();await button.click();await modal.waitFor({state:'visible'});await Promise.all([actionResponse(),page.locator('#confirm-ok').click()]);await modal.waitFor({state:'hidden'});assert.deepEqual(calls,[...previous,expected]);}
  await hybrid.uncheck();mock.tun={...mock.tun,status:'ready',hybrid_requested:false,hybrid_active:false,checks:{...readyChecks},conflict_override_available:false,route_override_available:false,can_override:false,route_override_active:false,unverified_groups:[],rejected_groups:[],soft_conflicts:[],hard_conflicts:[],blocked_groups:[],degraded_groups:[],reasons:[]};
  await page.waitForFunction(()=>!document.querySelector('[data-action=tun_start]').disabled);assert.equal(await overrideStart.count(),0);await confirmMockStart(tunStart,startPayload(false,false));
  // Soft-only: ordinary action is disabled; only the separate warning button
  // carries the Windows conflict authorization.
  mock.tun={...mock.tun,status:'warning',checks:{...readyChecks,conflicts_clear:false},conflict_override_available:true,route_override_available:false,can_override:true,soft_conflicts:[softFixture]};
  await overrideStart.waitFor();assert(await overrideStart.isEnabled());assert(await tunStart.isDisabled());let previous=initialCalls();await overrideStart.click();await modal.waitFor({state:'visible'});assert((await modal.textContent()).includes('synthetic-vpn-fixture'));assert(!(await modal.textContent()).includes('Будут заблокированы (REJECT)'));await cancelAndAssertNoAction(previous);await confirmMockStart(overrideStart,startPayload(true,false));
  // Route-only consent names the untested protected and REJECT groups; it
  // must never claim that a group automatically falls back to DIRECT.
  mock.tun={...mock.tun,status:'warning',checks:{...readyChecks,routes_ready:false},conflict_override_available:false,route_override_available:true,can_override:false,soft_conflicts:[],unverified_groups:['opencode'],rejected_groups:['github'],policy_guarded_groups:['default'],blocked_groups:['opencode','github']};
  await page.getByText('Не проверены · 1',{exact:true}).waitFor();await page.getByText('REJECT · 1',{exact:true}).waitFor();await page.getByText('DIRECT запрещён до конца сеанса · 1',{exact:true}).waitFor();assert(await tunStart.isDisabled());assert(await overrideStart.isEnabled());assert.equal(await routeRow.locator('.chip.good').count(),0);
  previous=initialCalls();await overrideStart.click();await modal.waitFor({state:'visible'});let question=await modal.textContent();assert(question.includes('только на этот сеанс'));assert(question.includes('OpenCode'));assert(question.includes('GitHub'));assert(question.includes('автоматически DIRECT не включится'));assert(question.includes('DIRECT запрещён до конца сеанса'));await cancelAndAssertNoAction(previous);await confirmMockStart(overrideStart,startPayload(false,true));
  // Combined review must not survive replacement of a warning group or soft
  // identity while the dialog is open, even when counts remain identical.
  mock.tun={...mock.tun,checks:{...readyChecks,routes_ready:false,conflicts_clear:false},conflict_override_available:true,route_override_available:true,can_override:true,soft_conflicts:[softFixture]};
  await page.getByText('synthetic-vpn-fixture · PID 555',{exact:false}).waitFor();previous=initialCalls();await overrideStart.click();await modal.waitFor({state:'visible'});assert((await modal.textContent()).includes('Windows'));mock.tun.rejected_groups=['openai'];mock.tun.blocked_groups=['opencode','openai'];mock.tun.soft_conflicts=[{...softFixture,pid:556}];
  await page.waitForFunction(()=>state.tun.rejected_groups?.[0]==='openai'&&state.tun.soft_conflicts?.[0]?.pid===556);
  async function staleConsentMustNotPost(previous){const unexpected=page.waitForRequest(isActionRequest,{timeout:1000}).then(()=>true,e=>{if(e.name==='TimeoutError')return false;throw e});await page.locator('#confirm-ok').click();await modal.waitFor({state:'hidden'});await page.getByText('Условия запуска изменились. Проверьте готовность и подтвердите новые предупреждения.',{exact:true}).waitFor();assert.equal(await unexpected,false);assert.deepEqual(calls,previous);}
  await staleConsentMustNotPost(previous);
  // Same warning groups, different selected/current node: still a new review.
  await overrideStart.click();await modal.waitFor({state:'visible'});const opencode=mock.groups.find(g=>g.id==='opencode'),differentNode=Object.keys(mock.nodes).find(id=>id!==opencode.current);assert(differentNode);opencode.current=differentNode;await page.waitForFunction(id=>state.groups.find(g=>g.id==='opencode')?.current===id,differentNode);await staleConsentMustNotPost(previous);
  await confirmMockStart(overrideStart,startPayload(true,true));
  // A stale warning flag never overrides a hard Windows conflict, failed
  // addresses/adapter observation, or a stopped/uncertain failed session.
  mock.tun={...mock.tun,hard_conflicts:[{kind:'system_proxy'}],checks:{...readyChecks,proxy_clear:false,routes_ready:false,conflicts_clear:false}};
  await page.getByText('Блокирующие конфликты',{exact:true}).waitFor();assert(await tunStart.isDisabled());assert(!(await overrideStart.count())||await overrideStart.isDisabled());
  mock.tun={...mock.tun,status:'stopped',cleanup:'verified',hard_conflicts:[],start_phase:'failed',start_error:{phase:'adapter_observation',reason:'ipv4_dns_missing',isolated_restored:true}};await page.getByText('Не подтверждён DNS на адаптере IPv4',{exact:true}).waitFor();assert(await tunStart.isDisabled());assert.equal(await overrideStart.count(),0);
  // Own IPv4 forwarding is expected only with proven adapter identity and
  // complete evidence. External forwarding and other hard causes remain red.
  mock.tun.start_error={phase:'adapter_observation',reason:'network_conflict',isolated_restored:true,observation:{own_identity_confirmed:true,forwarding_evidence_valid:true,own_forwarding:true,outside_forwarding:true,hard_conflict_counts:{forwarding:1,'private.synthetic':3},hard_conflict_reason_counts:{dns:2,'secret.invalid':1}}};
  await page.getByText('IPv4-пересылка собственного TUN штатно включена.',{exact:true}).waitFor();await page.getByText('Пересылка на другом интерфейсе Windows: 1',{exact:true}).waitFor();await page.getByText('Рабочий DNS на другом виртуальном интерфейсе: 2',{exact:true}).waitFor();assert(!(await page.locator('.tun-layout').textContent()).includes('private.synthetic'));assert(!(await page.locator('.tun-layout').textContent()).includes('secret.invalid'));assert(await tunStart.isDisabled());assert.equal(await overrideStart.count(),0);
  mock.tun.start_error.observation.forwarding_evidence_valid=false;await page.getByText('IPv4-пересылка собственного TUN штатно включена.',{exact:true}).waitFor({state:'detached'});assert(await tunStart.isDisabled());
  mock.tun={...mock.tun,status:'warning',cleanup:'not_run',start_phase:'not_started',start_error:null,checks:{...readyChecks,routes_ready:false,conflicts_clear:true,addresses_ready:false},hybrid_requested:true,xray_address_dns:'quad9',xray_address_status:'failed',xray_resolved_count:0,conflict_override_available:false,route_override_available:true,can_override:false,soft_conflicts:[]};await hybrid.check();await page.getByText('Адреса не подтверждены',{exact:true}).waitFor();assert(await tunStart.isDisabled());assert(!(await overrideStart.count())||await overrideStart.isDisabled());
  mock.tun={...mock.tun,status:'active',active:true,hybrid_active:false,route_override_active:true,unverified_groups:['opencode'],rejected_groups:['github']};mock.groups.find(g=>g.id==='opencode').route_status='healthy';mock.groups.find(g=>g.id==='github').current='REJECT';await page.getByText('Системный режим активен с предупреждениями',{exact:true}).waitFor();await page.getByText('Запущено с разрешением на непроверенные маршруты',{exact:true}).waitFor();await page.getByText('Текущее состояние этих групп',{exact:true}).waitFor();await page.locator('.tun-live-row').filter({hasText:'GitHub'}).getByText('REJECT · сейчас заблокирован',{exact:true}).waitFor();assert(await page.locator('.tun-live-row').filter({hasText:'OpenCode'}).locator('.chip.good').isVisible());assert(await page.locator('[data-action=tun_stop]').isEnabled());assert.equal(await tunStart.count(),0);assert.equal(await overrideStart.count(),0);
  assert.deepEqual(errors,[]);assert.deepEqual(dialogs,[]);
  console.log('UI PASS: previous regressions, DNS-bound hybrid TUN readiness and rollback, strict/soft/route/combined session warnings, exact scoped consent and hard-block protection; zero page errors.');
 }finally{if(browser)await browser.close();if(server&&server.exitCode===null){server.kill();await new Promise(r=>server.once('exit',r)).catch(()=>{})}fs.rmSync(data,{recursive:true,force:true})}
}
main().catch(e=>{console.error(e);process.exit(1)})
