// Run with: python scripts/browser_check.py --mode full
// The launcher owns the fresh synthetic app, PEM fixtures, and bounded cleanup.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

(async () => {
  const browserEnv={...process.env};
  if(process.env.SWITCHLAB_BROWSER_LIBRARY_PATH)browserEnv.LD_LIBRARY_PATH=process.env.SWITCHLAB_BROWSER_LIBRARY_PATH;
  if(process.env.SWITCHLAB_BROWSER_FONTCONFIG)browserEnv.FONTCONFIG_FILE=process.env.SWITCHLAB_BROWSER_FONTCONFIG;
  const browser = await chromium.launch({headless:true,ignoreDefaultArgs:['--hide-scrollbars'],channel:process.env.SWITCHLAB_BROWSER_CHANNEL||undefined,env:browserEnv});
  try {
  const page = await browser.newPage({viewport:{width:1440,height:1100}});
  page.setDefaultTimeout(10000);
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  let apiRequestCount=0;
  const api429s=[];
  page.on('response',r=>{
    const p=new URL(r.url()).pathname;
    if(p.startsWith('/api/')){
      apiRequestCount++;
      if(r.status()===429&&!p.startsWith('/api/v1/auth/'))api429s.push(`${r.request().method()} ${p}`);
    }
  });
  const state=()=>page.evaluate(async()=> (await fetch('/api/v1/state')).json());
  const screenshots=process.env.SWITCHLAB_TEST_SCREENSHOTS||'0';
  async function screenshot(name,fullPage=true){if(screenshots==='0')return;fs.mkdirSync(screenshots,{recursive:true});await page.screenshot({path:path.join(screenshots,name),fullPage});}
  assert.ok(process.env.SWITCHLAB_TEST_RADIUS_CA_FILE,'Supply a disposable CA certificate for the RADIUS configuration flow');
  const radiusCA=fs.readFileSync(process.env.SWITCHLAB_TEST_RADIUS_CA_FILE,'utf8');
  assert.ok(process.env.SWITCHLAB_TEST_RADIUS_KEY_FILE,'Supply the matching disposable encrypted client key');
  assert.ok(['full','ui'].includes(process.env.SWITCHLAB_TEST_COVERAGE),'Use the synthetic browser launcher');
  assert.ok(process.env.SWITCHLAB_TEST_URL,'Synthetic fixture URL is required');
  assert.ok(process.env.SWITCHLAB_TEST_COVERAGE==='ui'||process.env.SWITCHLAB_TEST_EVENT_FIXTURE,'Full coverage requires the BER history fixture');
  const fixtureURL=process.env.SWITCHLAB_TEST_URL;
  const fixtureOrigin=new URL(fixtureURL).origin;
  await page.route('**/*',route=>new URL(route.request().url()).origin===fixtureOrigin?route.continue():route.abort());
  await page.goto(fixtureURL);
  assert.equal(await page.title(),'Switch Lab');
  assert.equal(await page.locator('[name=setup_token]').count(),0);
  assert.equal(await page.getByLabel('Administrator password').getAttribute('minlength'),null);
  assert.equal(await page.getByLabel('Administrator password').getAttribute('maxlength'),'1024');
  const setupPw=page.getByLabel('Administrator password');
  const setupToggle=page.locator('#login-password .secret-toggle');
  await setupPw.fill(process.env.SWITCHLAB_TEST_PASSWORD);
  assert.equal(await setupPw.getAttribute('type'),'password');
  await setupToggle.click();
  assert.equal(await setupPw.getAttribute('type'),'text');
  assert.equal(await setupToggle.getAttribute('aria-pressed'),'true');
  assert.equal(await setupToggle.getAttribute('aria-label'),'Hide secret');
  await setupToggle.click();
  assert.equal(await setupPw.getAttribute('type'),'password');
  assert.equal(await setupToggle.getAttribute('aria-pressed'),'false');
  assert.equal(await setupToggle.getAttribute('aria-label'),'Show secret');
  await page.getByRole('button',{name:'Create administrator'}).click();
  await page.getByRole('heading',{name:'Switch overview',exact:true}).waitFor();
  const simulation=page.locator('#simulation');
  const simulationSummary=simulation.locator('summary');
  const mutations=[];
  page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/v1/')&&!['GET','HEAD'].includes(r.method()))mutations.push(r);});
  const isOpen=()=>simulation.evaluate(el=>el.open);
  const openSimulation=async()=>{if(!await isOpen())await simulationSummary.click();};
  const sameSimulation=(a,b)=>{
    for(const key of ['simulation_ms','configuration_revision','paused','fdb','ports','endpoints','attachments','counters'])assert.deepEqual(a[key],b[key],key);
  };
  async function clockRefresh(){
    await new Promise((resolve,reject)=>{
      let sawTopo=false,sawState=false,sawEvents=false;
      const timer=setTimeout(()=>{cleanup();reject(new Error('Timed out waiting for periodic refresh'));},10000);
      const onFinished=req=>{
        if(req.method()!=='GET')return;
        const p=new URL(req.url()).pathname;
        if(p==='/api/v1/topology'){sawTopo=true;sawState=false;sawEvents=false;}
        else if(sawTopo&&p==='/api/v1/state')sawState=true;
        else if(sawTopo&&p==='/api/v1/events')sawEvents=true;
        if(sawTopo&&sawState&&sawEvents){cleanup();resolve();}
      };
      const cleanup=()=>{clearTimeout(timer);page.off('requestfinished',onFinished);};
      page.on('requestfinished',onFinished);
    });
    await page.evaluate(()=>new Promise(resolve=>setTimeout(()=>requestAnimationFrame(resolve),25)));
  }
  assert.equal(await isOpen(),false);
  assert.equal(await simulationSummary.textContent(),'Simulation');
  assert.equal(await page.locator('.page-heading .clock').count(),0);
  assert.equal(await page.getByRole('button',{name:'Pause',exact:true}).isVisible(),false);
  // Native keyboard disclosure is presentation only; background time still advances.
  const running=await state();
  await simulationSummary.focus();await page.keyboard.press('Enter');
  assert.equal(await isOpen(),true);
  await clockRefresh();
  assert.equal(await isOpen(),true);
  assert.equal(await simulationSummary.evaluate(el=>el===document.activeElement),true);
  assert.ok((await state()).simulation_ms>running.simulation_ms);
  await page.keyboard.press('Escape');
  assert.equal(await isOpen(),false);
  assert.equal(await simulationSummary.evaluate(el=>el===document.activeElement),true);
  assert.equal(mutations.length,0);
  await openSimulation();
  // Both manual controls retain the existing running-clock rejection and send nothing.
  for(const name of ['+1s','Advance simulation']){
    await page.getByRole('button',{name,exact:true}).click();
    await page.locator('#toast.error').filter({hasText:'Pause the clock before manual advancement.'}).waitFor();
  }
  assert.equal(mutations.length,0);assert.equal(await page.locator('dialog[open]').count(),0);
  await page.getByRole('button',{name:'Pause',exact:true}).click();
  await page.getByRole('button',{name:'Resume',exact:true}).waitFor();
  assert.equal(await isOpen(),true);
  assert.equal(await page.locator('#simulation-toggle').evaluate(el=>el===document.activeElement),true);
  await clockRefresh();
  assert.equal(await page.locator('#simulation-toggle').evaluate(el=>el===document.activeElement),true);
  const paused=await state(),mutationCount=mutations.length;
  // Close, reopen and navigation preserve paused state and never issue a write.
  await page.getByRole('heading',{name:'Switch overview',exact:true}).click();
  assert.equal(await isOpen(),false);
  for(const nav of ['endpoints','vlans','fdb','events','snmp','radius','certificates','settings','overview']){
    await openSimulation();await page.locator(`nav button[data-id="${nav}"]`).click();
    assert.equal(await isOpen(),false);
    assert.equal(await simulationSummary.textContent(),'Simulation');
    assert.equal(await page.locator('.page-heading .clock').count(),0);
  }
  for(const [destination,heading,present,absent] of [
    ['snmp','SNMP','SNMP service','Trusted CA certificates'],
    ['radius','RADIUS','RADIUS access','Trusted CA certificates'],
    ['certificates','Certificates','Trusted CA certificates','RADIUS access'],
    ['settings','Settings','Switch settings','SNMP service']]){
    const nav=page.locator(`nav button[data-id=${destination}]`);await nav.focus();await page.keyboard.press('Enter');
    await page.getByRole('heading',{name:heading,exact:true,level:1}).waitFor();
    assert.equal(await nav.getAttribute('aria-current'),'page');
    await page.getByRole('heading',{name:present,exact:true}).waitFor();
    assert.equal(await page.getByRole('heading',{name:absent,exact:true}).count(),0);
  }
  await page.locator('nav button[data-id=radius]').click();
  await page.locator('.page-heading button[data-action=nav][data-id=certificates]').click();
  assert.equal(await page.locator('nav button[data-id=certificates]').getAttribute('aria-current'),'page');
  await page.locator('nav button[data-id=settings]').click();
  await page.getByRole('button',{name:'Configure SNMP',exact:true}).click();
  assert.equal(await page.locator('nav button[data-id=snmp]').getAttribute('aria-current'),'page');
  await page.locator('nav button[data-id=overview]').click();
  await openSimulation();await clockRefresh();
  sameSimulation(await state(),paused);assert.equal(mutations.length,mutationCount);

  // Optional actual in-memory BER fixture persisted into this fresh app's Store.
  // No route interception or SET replay supplies these operation/effect/link rows.
  if(process.env.SWITCHLAB_TEST_COVERAGE==='full'){
    const fixture=JSON.parse(fs.readFileSync(process.env.SWITCHLAB_TEST_EVENT_FIXTURE,'utf8'));
    assert.equal(fixture.real_supported_ber,true);assert.equal(fixture.INET_socket_attempts,0);
    const actual=(await (await page.request.get(new URL('/api/v1/events?limit=2000',fixtureURL).href)).json()).events;
    for(const row of [...fixture.rows,...(fixture.display_rows??[])])assert.deepEqual(actual.find(e=>e.id===row.id),row);
    const operation=fixture.rows.find(e=>e.kind==='snmp-set'),effect=fixture.rows.find(e=>e.kind==='port-edit'),link=fixture.rows.find(e=>e.kind==='linkDown');
    assert.equal(operation.revision,effect.revision);assert.equal(effect.revision,link.revision);
    const startWrites=mutations.length,historyState=await state(),previousPort=await page.locator('.port.selected').getAttribute('data-id');
    await page.locator('nav button[data-id=events]').click();
    assert.deepEqual(await page.locator('#event-category option').allTextContents(),['All categories','System','Connectivity','Access','Switching','SNMP']);
    if(fixture.display_rows){
      const canceled=fixture.display_rows.find(e=>e.kind==='notification'&&e.status==='canceled-on-configuration');
      await page.locator('#event-category').selectOption('SNMP');await page.locator('#event-subject').fill(canceled.destination);
      const row=page.locator(`#event-history [data-event-id="${canceled.id}"]`);await row.locator('summary').click();
      assert.equal(await row.locator('dt').filter({hasText:/^Destination ID$/}).locator('..').locator('dd').textContent(),'[2001:db8::10]:1162');
      assert.ok((await row.locator('summary').textContent()).includes('Destination [2001:db8::10]:1162'));assert.equal((await row.textContent()).includes(canceled.target_id),false);
      await screenshot('event-destination.png',false);
      await page.locator('#event-category').selectOption('System');await page.locator('#event-subject').fill('Recorded <endpoint>');
      const created=fixture.display_rows.find(e=>e.kind==='endpoint-created');
      const original=page.locator(`#event-history [data-event-id="${created.id}"]`);await original.locator('summary').click();
      assert.equal(await original.locator('dt').filter({hasText:/^Endpoint ID$/}).locator('..').locator('dd').textContent(),'Recorded <endpoint>');
      assert.equal(await original.locator('endpoint').count(),0);assert.equal(await original.getByRole('button',{name:'View endpoint',exact:true}).count(),0);
      assert.equal((await original.textContent()).includes(created.endpoint_id),false);await page.locator('#event-subject').fill('');
    }
    await page.locator('#event-category').selectOption('SNMP');
    const opRow=page.locator(`#event-history [data-event-id="${operation.id}"]`);
    await opRow.getByText('SNMP SET applied',{exact:true}).waitFor();await opRow.getByText('00:00:01.234',{exact:true}).waitFor();await opRow.locator('summary').click();
    await opRow.getByText('Transaction revision',{exact:true}).waitFor();
    assert.equal(await opRow.locator('dt').filter({hasText:/^Transaction revision$/}).isVisible(),true);
    assert.equal(await opRow.locator('dt').filter({hasText:/^Transaction revision$/}).locator('..').locator('dd').isVisible(),true);
    await page.waitForFunction(()=>!document.querySelector('#toast').classList.contains('show'));await screenshot('event-operation.png',false);
    assert.equal(await opRow.locator('dt').filter({hasText:'Transaction revision'}).locator('..').locator('dd').textContent(),String(operation.revision));
    await page.locator('#event-category').selectOption('System');await page.locator('#event-subject').fill(fixture.port_id);await page.locator('#event-next').click();
    const effectRow=page.locator(`#event-history [data-event-id="${effect.id}"]`);
    await effectRow.locator('summary').click();await effectRow.getByText('true → false',{exact:true}).waitFor();
    await effectRow.getByText('admin_up',{exact:true}).waitFor();
    assert.equal(await effectRow.locator('dt').filter({hasText:/^Port ID$/}).locator('..').locator('dd').textContent(),String(effect.if_index));
    assert.ok((await effectRow.locator('summary').textContent()).includes('Port '+effect.if_index));assert.equal((await effectRow.textContent()).includes(fixture.port_id),false);await screenshot('event-effect.png',false);
    await effectRow.getByRole('button',{name:'View port',exact:true}).click();
    assert.equal(await page.locator('.port.selected').getAttribute('data-id'),fixture.port_id);
    await page.locator('nav button[data-id=events]').click();await page.locator('#event-category').selectOption('Connectivity');
    await page.locator(`#event-history [data-event-id="${link.id}"]`).getByText('Link down',{exact:true}).waitFor();
    await page.locator('#event-category').selectOption('');await page.locator('#event-subject').fill('');
    await page.locator('#event-outcome').selectOption('applied');
    assert.equal(await page.locator('#event-history .event-row').count(),1);
    await page.locator('#event-outcome').selectOption('');await page.locator('#event-text').fill('SNMP SET applied');
    assert.equal(await page.locator('#event-history .event-row').count(),1);
    await page.locator('#event-text').fill('');
    assert.equal(await page.locator('#event-history > .event-list > .event-row').count(),50);
    await page.locator('#event-next').click();assert.equal(await page.locator('#event-follow').isChecked(),false);
    const ids=await page.locator('#event-history > .event-list > .event-row').evaluateAll(rows=>rows.map(r=>r.dataset.eventId));
    const first=page.locator('#event-history > .event-list > .event-row').first();await first.locator(':scope > .event-main > details > summary').click();
    const firstId=await first.getAttribute('data-event-id');await first.locator(':scope > .event-main > details > summary').focus();
    const beforeBox=await first.boundingBox();
    await clockRefresh();
    assert.deepEqual(await page.locator('#event-history > .event-list > .event-row').evaluateAll(rows=>rows.map(r=>r.dataset.eventId)),ids);
    assert.equal(await page.locator(`#event-history [data-event-id="${firstId}"] > .event-main > details`).evaluate(el=>el.open),true);
    assert.ok(Math.abs((await first.boundingBox()).y-beforeBox.y)<2);
    sameSimulation(await state(),historyState);assert.equal(mutations.length,startWrites);
    // One intentional lab operation arrives while Follow is paused. Browsing
    // must not repeat it or pause/resume simulation; the next refresh announces it.
    const added=await page.evaluate(async()=>{const auth=await (await fetch('/api/v1/auth/status')).json(),s=await (await fetch('/api/v1/state')).json();const r=await fetch('/api/v1/endpoints',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':auth.csrf_token},body:JSON.stringify({name:'History-only endpoint',sources:[],expected_configuration_revision:s.configuration_revision})});if(!r.ok)throw Error('Synthetic endpoint creation failed');return await r.json();});
    await page.getByRole('button',{name:'1 new event',exact:true}).waitFor();
    assert.deepEqual(await page.locator('#event-history > .event-list > .event-row').evaluateAll(rows=>rows.map(r=>r.dataset.eventId)),ids);
    assert.equal((await state()).paused,historyState.paused);
    await page.getByRole('button',{name:'1 new event',exact:true}).click();
    assert.equal(await page.locator('#event-follow').isChecked(),true);
    await page.locator('#event-text').fill('Endpoint created');await page.locator('#event-subject').fill(added.id);
    const newRow=page.locator('#event-history .event-row');await newRow.locator('summary').getByText('History-only endpoint',{exact:true}).waitFor();
    await newRow.locator('summary').click();await newRow.getByRole('button',{name:'View endpoint',exact:true}).click();
    assert.equal(await page.locator('nav button[data-id=endpoints]').getAttribute('aria-current'),'page');
    // Remove only this synthetic empty endpoint through the existing UI owner.
    await page.locator(`button[data-action=edit-endpoint][data-id="${added.id}"]`).click();
    await page.locator('dialog').getByRole('button',{name:'Delete endpoint',exact:true}).click();
    await page.getByRole('button',{name:'Delete record',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});
    await page.locator('nav button[data-id=events]').click();await page.locator('#event-text').fill('');await page.locator('#event-subject').fill('');
    await page.setViewportSize({width:390,height:844});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    // Sample one rendered tree: periodic refresh can detach a control between
    // the locator query and a later boundingBox protocol call.
    const historyControls=await page.locator('#event-history button,#event-history input,#event-history select').evaluateAll(controls=>controls.map(control=>{const box=control.getBoundingClientRect();return {x:box.x,width:box.width,height:box.height,visible:getComputedStyle(control).visibility==='visible'};}).filter(box=>box.visible&&box.width>0&&box.height>0));
    assert.ok(historyControls.length>0);
    for(const box of historyControls)assert.ok(box.x>=0&&box.x+box.width<=390);
    await screenshot('event-history-mobile.png');await page.setViewportSize({width:1440,height:1100});await screenshot('event-history-desktop.png');
    await page.locator('nav button[data-id=overview]').click();
    if(previousPort)await page.locator(`button[data-action=select-port][data-id="${previousPort}"]`).click();
    console.log('Event history actual BER/API browser passed: linked SNMP/System/Connectivity, filters/details/navigation,50-row pages, stable Follow-independent reading, new-event announcement and narrow viewport; no SET replay.');
  }

  await simulationSummary.click();
  // Classic scrollbar allocation must not move the shared frame between routes.
  // Keep native scrollbars visible: headless Chromium otherwise masks this case.
  const frameMeasurements=[];
  for(const viewport of [{width:1440,height:1100},{width:1920,height:1080},{width:390,height:844}]){
    await page.setViewportSize(viewport);
    const frames=[];
    for(const destination of ['overview','endpoints','vlans','fdb','events','snmp','radius','certificates','settings','overview']){
      await page.locator(`nav button[data-id="${destination}"]`).click();
      await page.evaluate(()=>window.scrollTo(0,0));
      await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
      if(destination==='radius'){
        assert.equal(await page.locator('#radius-config.settings-grid > .card').count(),4);
        assert.equal(await page.locator('#radius-config summary').count(),0);
        for(const body of await page.locator('#radius-config > .card > .detail-body').all())assert.equal(await body.isVisible(),true);
        assert.equal(await page.locator('#radius-servers button[data-action=radius-server]').isVisible(),true);
        const layout=await page.locator('#radius-config').evaluate(el=>{
          const box=e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height};};
          return {container:box(el),access:box(el.querySelector('#radius-access')),templates:box(el.querySelector('#radius-templates')),accounting:box(el.querySelector('#radius-accounting')),dynamic:box(el.querySelector('#radius-dynamic'))};
        });
        if(viewport.width>1180){
          assert.ok(layout.access.width<layout.container.width);
          assert.ok(layout.templates.x>layout.access.x&&Math.abs(layout.templates.y-layout.access.y)<2);
          assert.ok(Math.abs(layout.templates.height-layout.access.height)<2);
          assert.ok(layout.dynamic.x>layout.accounting.x&&Math.abs(layout.dynamic.y-layout.accounting.y)<2);
          assert.ok(Math.abs(layout.dynamic.height-layout.accounting.height)<2);
        }else{
          assert.ok(Math.abs(layout.access.x-layout.templates.x)<1);assert.ok(Math.abs(layout.access.width-layout.container.width)<1);
        }
      }
      if(destination==='certificates'){
        assert.equal(await page.locator('#certificates-config.settings-grid > .card').count(),3);
        assert.equal(await page.locator('#certificates-config summary').count(),0);
        for(const body of await page.locator('#certificates-config > .card > .detail-body').all())assert.equal(await body.isVisible(),true);
        const layout=await page.locator('#certificates-config').evaluate(el=>{
          const box=e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height};};
          return {container:box(el),cas:box(el.querySelector('#radius-cas')),ca:box(el.querySelector('#radius-ca-materials')),client:box(el.querySelector('#radius-client-materials'))};
        });
        assert.ok(Math.abs(layout.cas.width-layout.container.width)<2);
        if(viewport.width>1180){
          assert.ok(layout.ca.width<layout.container.width);
          assert.ok(layout.client.x>layout.ca.x&&Math.abs(layout.client.y-layout.ca.y)<2);
          assert.ok(Math.abs(layout.client.height-layout.ca.height)<2);
        }else{
          assert.ok(Math.abs(layout.ca.x-layout.client.x)<1);assert.ok(Math.abs(layout.ca.width-layout.container.width)<1);
        }
      }
      frames.push(await page.evaluate(destination=>{
        const box=selector=>{const r=document.querySelector(selector).getBoundingClientRect();return {x:r.x,width:r.width};};
        return {destination,overflow:document.documentElement.scrollHeight>innerHeight,
          horizontal:document.documentElement.scrollWidth>innerWidth,
          main:box('main'),header:box('header'),sidebar:box('.sidebar'),page:box('.page')};
      },destination));
    }
    if(viewport.width>680)assert.ok(frames.some(f=>f.overflow)&&frames.some(f=>!f.overflow),'Exercise both scrolling and short pages');
    for(const frame of frames){
      assert.equal(frame.horizontal,false,'Shared frame must not create horizontal overflow');
      for(const selector of ['main','header','sidebar','page'])for(const dimension of ['x','width'])
        assert.ok(Math.abs(frame[selector][dimension]-frames[0][selector][dimension])<0.01,
          `${viewport.width}px ${frame.destination}: ${selector}.${dimension} must remain stable`);
    }
    frameMeasurements.push({viewport,frames});
  }
  await page.setViewportSize({width:1440,height:1100});
  await page.locator('nav button[data-id="overview"]').click();
  console.log('Shared frame passed: stable x/width across long and short routes at desktop, wide, and mobile widths; native scrolling retained.');
  await screenshot('overview-empty.png');
  await page.locator('nav button[data-id=endpoints]').click();
  await page.getByRole('button',{name:'New endpoint',exact:true}).click();
  await page.getByLabel('Display name').fill('Lab workstation');
  await page.getByLabel('MAC address',{exact:true}).fill('02:11:22:33:44:55');
  await page.locator('dialog').getByRole('button',{name:'Create endpoint',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  await page.getByRole('button',{name:'Attach',exact:true}).click();
  await page.getByRole('button',{name:'Connect endpoint',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  await openSimulation();
  const beforeSecond=await state();
  const secondResponse=page.waitForResponse(r=>r.url().endsWith('/api/v1/clock/advance')&&r.request().method()==='POST');
  await page.getByRole('button',{name:'+1s',exact:true}).click();
  assert.equal((await secondResponse).status(),200);
  assert.equal((await state()).simulation_ms,beforeSecond.simulation_ms+1000);
  // The same custom-duration dialog retains bounds, captured revision and error feedback.
  await page.getByRole('button',{name:'Advance simulation',exact:true}).click();
  assert.equal(await isOpen(),false);
  const durationInput=page.getByLabel('Duration (ms)',{exact:true});
  assert.equal(await durationInput.getAttribute('min'),'1');assert.equal(await durationInput.getAttribute('max'),'86400000');
  for(const invalid of ['0','86400001']){
    await durationInput.fill(invalid);assert.equal(await durationInput.evaluate(el=>el.checkValidity()),false);
  }
  await durationInput.fill('2500');
  const customBefore=await state();
  await page.getByRole('button',{name:'Advance time',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  assert.equal((await state()).simulation_ms,customBefore.simulation_ms+2500);
  await openSimulation();await page.getByRole('button',{name:'Advance simulation',exact:true}).click();
  const authClock=await (await page.request.get(new URL('/api/v1/auth/status',fixtureURL).href)).json();
  const staleClock=await state();
  const bumpedClock=await page.request.post(new URL('/api/v1/clock/pause',fixtureURL).href,{headers:{'X-CSRF-Token':authClock.csrf_token},data:{expected_configuration_revision:staleClock.configuration_revision}});
  assert.equal(bumpedClock.status(),200);
  const conflictClock=page.waitForResponse(r=>r.url().endsWith('/api/v1/clock/advance')&&r.request().method()==='POST');
  await page.getByRole('button',{name:'Advance time',exact:true}).click();
  assert.equal((await conflictClock).status(),409);
  await page.locator('dialog .form-error').filter({hasText:'Configuration changed while editing; reload and retry'}).waitFor();
  assert.equal((await state()).simulation_ms,staleClock.simulation_ms);
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  await clockRefresh(); // Settle the out-of-band revision before the next independent write.
  await openSimulation();
  await page.getByRole('button',{name:'Resume',exact:true}).click();
  await page.getByRole('button',{name:'Pause',exact:true}).waitFor();
  const resumed=await state();await clockRefresh();assert.ok((await state()).simulation_ms>resumed.simulation_ms);
  await page.getByRole('button',{name:'Pause',exact:true}).click();
  await page.getByRole('button',{name:'Resume',exact:true}).waitFor();
  console.log('Simulation disclosure passed: native keyboard/focus/refresh, presentation-only navigation, running/manual guards, pause/resume, +1s, custom duration and real stale-revision rejection.');
  await page.locator('nav button[data-id=fdb]').click();
  await page.getByText('02:11:22:33:44:55',{exact:true}).waitFor();
  await screenshot('learned-addresses.png');
  await page.locator('nav button[data-id=overview]').click();
  await page.waitForFunction(()=>!document.querySelector('#toast').classList.contains('show'));
  await screenshot('overview.png');
  await page.getByRole('button',{name:'Configure port',exact:true}).click();
  await page.getByLabel('Alias',{exact:true}).fill('Edited through the browser');
  await page.getByRole('button',{name:'Apply',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  // Port-view detachment changes only the attachment, using the existing revision-checked DELETE.
  const attachedBefore=await state();
  const endpoint=Object.values(attachedBefore.endpoints)[0];
  const firstPort=attachedBefore.attachments[endpoint.id];
  const sharedPort=Object.keys(attachedBefore.ports).find(id=>id!==firstPort);
  const detail=page.locator('.port-detail');
  const disconnect=e=>detail.getByRole('button',{name:`Disconnect ${e.name}`,exact:true});
  const deletePath=`/api/v1/endpoints/${endpoint.id}/attachment`;
  const deleteRoute=u=>u.pathname===deletePath;
  async function attachFromPort(eid,pid){
    await page.locator(`button[data-action="select-port"][data-id="${pid}"]`).click();
    await detail.getByRole('button',{name:'Attach endpoint',exact:true}).click();
    await page.locator('dialog select[name=endpoint]').selectOption(eid);
    assert.equal(await page.locator('dialog select[name=port]').inputValue(),pid);
    await page.getByRole('button',{name:'Connect endpoint',exact:true}).click();
    await page.locator('dialog').waitFor({state:'hidden'});
    await disconnect((await state()).endpoints[eid]).waitFor();
  }
  let detachResponse=page.waitForResponse(r=>new URL(r.url()).pathname===deletePath&&r.request().method()==='DELETE');
  await disconnect(endpoint).click();
  assert.equal((await detachResponse).status(),200);
  await detail.getByText('No endpoint attached.',{exact:true}).waitFor();
  let detached=await state();
  assert.deepEqual(detached.endpoints,attachedBefore.endpoints);
  assert.equal(detached.attachments[endpoint.id],undefined);
  assert.deepEqual(detached.ports[firstPort].attachments,[]);
  assert.equal(detached.ports[firstPort].operational_up,false);
  assert.equal(await page.locator('.port.selected').getAttribute('data-id'),firstPort);
  assert.equal(await page.locator('dialog[open]').count(),0);
  await attachFromPort(endpoint.id,firstPort);
  assert.equal((await state()).attachments[endpoint.id],firstPort);
  // Native implicit submission must still Connect, never default to Disconnect.
  await page.locator('nav button[data-id=endpoints]').click();
  await page.locator(`button[data-action="attachment"][data-id="${endpoint.id}"]`).click();
  await page.setViewportSize({width:390,height:844});
  const attachmentButtons=await page.locator('dialog footer button').evaluateAll(buttons=>buttons.map(button=>{const box=button.getBoundingClientRect();return {x:box.x,width:box.width,height:box.height};}));
  assert.equal(attachmentButtons.length,3);
  for(const box of attachmentButtons)assert.ok(box.width>0&&box.height>0&&box.x>=0&&box.x+box.width<=390);
  await page.setViewportSize({width:1440,height:1100});
  // This selects-only form has no text entry; add an inert field to exercise the
  // browser's Enter/default-button rule rather than choosing a submitter in JS.
  await page.locator('dialog form').evaluate(form=>{const input=document.createElement('input');form.append(input);input.focus();});
  const defaultConnect=page.waitForResponse(r=>new URL(r.url()).pathname===deletePath&&r.request().method()==='PUT');
  const beforeDefaultConnect=mutations.length;
  let releaseConnect,connectRequested;
  const connectGate=new Promise(resolve=>releaseConnect=resolve),connectHeld=new Promise(resolve=>connectRequested=resolve);
  await page.route(deleteRoute,async route=>{connectRequested();await connectGate;await route.continue();});
  try{
    await page.keyboard.press('Enter');await connectHeld;
    assert.deepEqual(await page.locator('dialog [type=submit]').evaluateAll(buttons=>buttons.map(button=>button.disabled)),[true,true]);
    await page.locator('dialog form').evaluate(form=>form.requestSubmit());
    await page.waitForTimeout(80);assert.equal(mutations.length,beforeDefaultConnect+1);
  }finally{releaseConnect();}
  assert.equal((await defaultConnect).status(),200);
  await page.locator('dialog').waitFor({state:'hidden'});
  await page.unroute(deleteRoute);
  assert.equal(mutations.length,beforeDefaultConnect+1);
  assert.equal((await state()).attachments[endpoint.id],firstPort);
  // The existing endpoint-library disconnect remains available.
  await page.locator(`button[data-action="attachment"][data-id="${endpoint.id}"]`).click();
  await page.getByRole('button',{name:'Disconnect endpoint',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  assert.equal((await state()).attachments[endpoint.id],undefined);
  await page.locator('nav button[data-id=overview]').click();
  await page.locator(`button[data-action="select-port"][data-id="${sharedPort}"]`).click();
  await detail.getByRole('button',{name:'Configure port',exact:true}).click();
  await page.locator('dialog select[name=mode]').selectOption('shared');
  await page.getByRole('button',{name:'Apply',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  await attachFromPort(endpoint.id,sharedPort);
  await page.locator('nav button[data-id=endpoints]').click();
  await page.getByRole('button',{name:'New endpoint',exact:true}).click();
  const literalEndpoint='Lab <b> & "two"';
  await page.getByLabel('Display name').fill(literalEndpoint);
  await page.getByLabel('MAC address',{exact:true}).fill('02:11:22:33:44:66');
  await page.locator('dialog details.metadata-drawer summary').click();
  await page.locator('textarea[name=metadata]').fill('{"fixture":"preserve sources"}');
  await page.locator('dialog').getByRole('button',{name:'Create endpoint',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  const second=Object.values((await state()).endpoints).find(e=>e.name===literalEndpoint);
  await page.locator('nav button[data-id=overview]').click();
  await attachFromPort(second.id,sharedPort);
  const sharedBefore=await state();
  assert.equal(await detail.locator('.attached').count(),2);
  assert.equal(await detail.locator('.attached b').filter({hasText:literalEndpoint}).textContent(),literalEndpoint);
  assert.equal(await detail.locator('.attached b b').count(),0);
  assert.equal(await disconnect(second).getAttribute('aria-label'),`Disconnect ${literalEndpoint}`);
  assert.equal(await disconnect(second).locator('svg').count(),1);
  // Keep one DELETE pending across the normal refresh timer and another render.
  let releaseDetach,markPending,deleteCount=0;
  const held=new Promise(resolve=>releaseDetach=resolve);
  const pending=new Promise(resolve=>markPending=resolve);
  const holdDelete=async route=>{
    if(route.request().method()!=='DELETE')return route.continue();
    deleteCount++;markPending();await held;await route.continue();
  };
  await page.route(deleteRoute,holdDelete);
  try{
    detachResponse=page.waitForResponse(r=>new URL(r.url()).pathname===deletePath&&r.request().method()==='DELETE');
    await disconnect(endpoint).click();await pending;
    assert.ok(await disconnect(endpoint).isDisabled());
    const periodic=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/events');
    await periodic;
    await page.locator(`button[data-action="select-port"][data-id="${sharedPort}"]`).click();
    assert.ok(await disconnect(endpoint).isDisabled());
    await disconnect(endpoint).evaluate(el=>el.click());
    assert.equal(deleteCount,1);
    assert.deepEqual((await state()).attachments,sharedBefore.attachments);
    releaseDetach();assert.equal((await detachResponse).status(),200);
  }finally{releaseDetach();await page.unroute(deleteRoute,holdDelete);}
  await disconnect(endpoint).waitFor({state:'hidden'});
  detached=await state();
  assert.deepEqual(detached.endpoints,sharedBefore.endpoints);
  assert.equal(detached.attachments[endpoint.id],undefined);
  assert.equal(detached.attachments[second.id],sharedPort);
  assert.deepEqual(detached.ports[sharedPort].attachments,[second.id]);
  assert.equal(detached.ports[sharedPort].operational_up,true);
  assert.equal(await page.locator('.port.selected').getAttribute('data-id'),sharedPort);
  await disconnect(second).waitFor();
  await attachFromPort(endpoint.id,sharedPort);
  // Advance the real server revision after the UI captures it; do not mock the 409.
  let conflictSnapshot;
  const staleDelete=async route=>{
    if(route.request().method()!=='DELETE')return route.continue();
    const auth=await (await page.request.get(new URL('/api/v1/auth/status',fixtureURL).href)).json();
    const current=await state();
    const changed=await page.request.post(new URL('/api/v1/clock/pause',fixtureURL).href,{headers:{'X-CSRF-Token':auth.csrf_token},data:{expected_configuration_revision:current.configuration_revision}});
    assert.equal(changed.status(),200);
    conflictSnapshot=await state();
    await route.continue();
  };
  await page.route(deleteRoute,staleDelete);
  try{
    detachResponse=page.waitForResponse(r=>new URL(r.url()).pathname===deletePath&&r.request().method()==='DELETE');
    await disconnect(endpoint).click();assert.equal((await detachResponse).status(),409);
    await page.locator('#toast.show.error').filter({hasText:'Configuration changed while editing; reload and retry'}).waitFor();
    const rejected=await state();
    assert.deepEqual(rejected.endpoints,conflictSnapshot.endpoints);
    assert.deepEqual(rejected.attachments,conflictSnapshot.attachments);
    assert.equal(rejected.configuration_revision,conflictSnapshot.configuration_revision);
    assert.equal(await disconnect(endpoint).isEnabled(),true);
    assert.equal(await page.locator('dialog[open]').count(),0);
    assert.equal(await page.locator('.port.selected').getAttribute('data-id'),sharedPort);
  }finally{await page.unroute(deleteRoute,staleDelete);}
  // A normal refresh allows retry with the new revision, without removing the other endpoint.
  await page.reload();
  await page.locator(`button[data-action="select-port"][data-id="${sharedPort}"]`).click();
  detachResponse=page.waitForResponse(r=>new URL(r.url()).pathname===deletePath&&r.request().method()==='DELETE');
  await disconnect(endpoint).click();assert.equal((await detachResponse).status(),200);
  await disconnect(endpoint).waitFor({state:'hidden'});
  assert.equal((await state()).attachments[second.id],sharedPort);
  await attachFromPort(endpoint.id,sharedPort);
  assert.deepEqual((await state()).endpoints,sharedBefore.endpoints);
  await page.setViewportSize({width:390,height:844});
  await disconnect(endpoint).waitFor();await disconnect(second).waitFor();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth),false);
  await page.setViewportSize({width:1440,height:1100});
  console.log('Port-view disconnect passed: direct empty/reconnect, endpoint-view action retained, shared isolation, literal labels, pending duplicate guard across refresh, real stale-revision rejection/retry, preserved sources/metadata and selected port, mobile layout.');
  await page.locator('nav button[data-id=snmp]').click();
  await page.locator('nav button[data-id=settings]').click();
  const beforeGeneral=await state();
  await page.getByRole('heading',{name:'Switch settings',exact:true}).waitFor();
  await page.locator('button[data-action=switch-settings]').click();
  assert.equal(await page.locator('dialog [name=oid]').count(),0);
  await page.getByLabel('Location',{exact:true}).fill('Synthetic settings location');
  const generalWrite=page.waitForRequest(r=>new URL(r.url()).pathname==='/api/v1/switch'&&r.method()==='PATCH');
  await page.getByRole('button',{name:'Apply',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});
  const generalPayload=(await generalWrite).postDataJSON();
  assert.equal('identity' in generalPayload,false);assert.equal('queue_limit' in generalPayload,false);
  assert.deepEqual((await state()).switch.identity,beforeGeneral.switch.identity);
  assert.deepEqual((await state()).radius,beforeGeneral.radius);
  await page.locator('nav button[data-id=snmp]').click();await page.locator('button[data-action=identity]').click();
  assert.equal(await page.locator('dialog [name=name]').count(),0);assert.equal(await page.locator('dialog [name=aging_seconds]').count(),0);
  const snmpIdentityWrite=page.waitForRequest(r=>new URL(r.url()).pathname==='/api/v1/switch'&&r.method()==='PATCH');
  await page.getByRole('button',{name:'Apply',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});
  const identityPayload=(await snmpIdentityWrite).postDataJSON();assert.equal('name' in identityPayload,false);assert.equal('aging_seconds' in identityPayload,false);
  assert.equal((await state()).switch.location,'Synthetic settings location');
  const initialHost=(await state()).snmp.host;
  await page.getByRole('button',{name:'Configure',exact:true}).click();
  assert.equal(await page.getByRole('checkbox',{name:'Enable SNMP',exact:true}).count(),1);
  assert.equal(await page.getByRole('checkbox',{name:'Enable SNMP',exact:true}).isChecked(),false);
  assert.equal(await page.getByRole('checkbox',{name:'Explicitly enable SNMP',exact:true}).count(),0);
  await page.getByLabel('Listen IP address',{exact:true}).fill('127.0.0.2');
  await page.getByRole('button',{name:'Apply',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  await page.reload();
  await page.locator('nav button[data-id=snmp]').click();
  await page.getByRole('button',{name:'Configure',exact:true}).click();
  assert.equal(await page.getByLabel('Listen IP address',{exact:true}).inputValue(),'127.0.0.2');
  assert.equal(await page.getByRole('checkbox',{name:'Enable SNMP',exact:true}).isChecked(),false);
  assert.equal((await state()).switch.identity.sys_object_id,null);
  await page.getByLabel('Listen IP address',{exact:true}).fill(initialHost);
  await page.getByRole('button',{name:'Apply',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  console.log('Listener form passed: exact Enable SNMP label, custom address roundtrip after reload, SNMP remains disabled.');
  assert.equal(await page.title(),'Switch Lab');
  const service=page.locator('section.card').filter({has:page.getByRole('heading',{name:'SNMP service',exact:true})});
  assert.equal(await service.getByText('Listener status',{exact:true}).count(),1);
  assert.equal(await service.getByText(/Polling state|SET state|Read state|Write state/).count(),0);
  assert.equal(await page.locator('button[data-action=polling],button[data-action=writing]').count(),0);
  for(const title of ['SNMPv2c communities','SNMPv3 users','SNMPv3 groups'])await page.getByRole('heading',{name:title,exact:true}).waitFor();
  const credentialRow=label=>page.locator('.setting-row').filter({has:page.locator('button[data-action=credential]')}).filter({has:page.locator('b').filter({hasText:label})});
  const editCredential=label=>credentialRow(label).getByRole('button',{name:'Edit',exact:true}).click();
  const access=()=>page.locator('dialog select[name=access_mode]');
  const readView=()=>page.locator('dialog select[name=polling_view]');
  const writeView=()=>page.locator('dialog select[name=writing_view]');
  const readNets=()=>page.getByLabel('Read source CIDRs',{exact:true});
  const writeNets=()=>page.getByLabel('Write source CIDRs',{exact:true});
  async function saveForm(path){
    const pending=page.waitForResponse(r=>r.url().includes('/api/v1/'+path)&&['POST','PUT'].includes(r.request().method()));
    await page.getByRole('button',{name:'Apply',exact:true}).click();
    const response=await pending;assert.equal(response.status(),200,await response.text());
    const payload=response.request().postDataJSON(),body=await response.json();
    await page.locator('dialog').waitFor({state:'hidden'});return {payload,body};
  }
  async function saveCredential(version){
    const {payload}=await saveForm('snmp/credentials');
    assert.equal(payload.version,version);
    for(const key of version==='2c'?['username','security_level','auth_protocol','priv_protocol','auth_key','priv_key']:['community','polling','writing'])assert.equal(key in payload,false);
    const credential=Object.values((await state()).credentials).find(c=>c.label===payload.label);
    for(const key of ['community','auth_key','priv_key'])assert.equal(key in credential,false);
    return {payload,credential};
  }
  async function failure(path,status,text){
    const pending=page.waitForResponse(r=>r.url().includes('/api/v1/'+path)&&['POST','PUT','DELETE'].includes(r.request().method()));
    await page.getByRole('button',{name:'Apply',exact:true}).click();
    assert.equal((await pending).status(),status);
    await page.locator('.form-error').filter({hasText:text}).waitFor();
  }
  await page.getByRole('button',{name:'Add SNMPv2c community',exact:true}).click();
  await page.getByLabel('Label',{exact:true}).fill('Browser polling');
  await page.getByLabel('Community',{exact:true}).fill('browser-community');
  assert.equal(await access().inputValue(),'read');
  assert.equal(await readView().isVisible(),true);assert.equal(await writeView().isVisible(),false);
  await access().selectOption('none');
  assert.equal(await readView().isVisible(),false);assert.equal(await writeView().isVisible(),false);
  let result=await saveCredential('2c');
  assert.equal('polling' in result.payload,false);assert.equal('writing' in result.payload,false);
  assert.deepEqual(result.credential.polling,{enabled:false,view_id:'all',networks:[]});
  assert.deepEqual(result.credential.writing,{enabled:false,view_id:null,networks:[]});
  await editCredential('Browser polling');
  await access().selectOption('read');await readNets().fill('127.0.0.0/8, ::1/128');
  await access().selectOption('write');assert.equal(await readView().isVisible(),false);
  assert.equal(await writeView().inputValue(),'all');
  await access().selectOption('read');assert.equal(await readNets().inputValue(),'127.0.0.0/8, ::1/128');
  result=await saveCredential('2c');assert.equal('community' in result.payload,false);
  assert.deepEqual(result.credential.polling.networks,['127.0.0.0/8','::1/128']);
  await editCredential('Browser polling');
  assert.equal(await page.getByLabel('Community',{exact:true}).inputValue(),'');
  await readNets().fill('192.0.2.0/24');await access().selectOption('none');
  result=await saveCredential('2c');assert.deepEqual(result.payload.polling,{enabled:false});
  assert.deepEqual(result.credential.polling.networks,['127.0.0.0/8','::1/128']);
  await editCredential('Browser polling');await access().selectOption('read-write');
  assert.equal(await writeView().inputValue(),'all');
  await writeView().selectOption('');
  let beforeInvalid=await state();
  await failure('snmp/credentials',422,'Select an existing write view');
  assert.deepEqual((await state()).credentials,beforeInvalid.credentials);
  await writeView().selectOption('interfaces');await writeNets().fill('192.0.2.0/24');
  result=await saveCredential('2c');assert.ok(result.credential.polling.enabled&&result.credential.writing.enabled);
  await editCredential('Browser polling');await access().selectOption('write');
  result=await saveCredential('2c');assert.deepEqual(result.payload.polling,{enabled:false});assert.equal('writing' in result.payload,false);
  await editCredential('Browser polling');await access().selectOption('read');await readNets().fill('');
  result=await saveCredential('2c');assert.deepEqual(result.credential.polling.networks,[]);assert.equal(result.credential.writing.enabled,false);
  await editCredential('Browser polling');
  await page.getByLabel('Community',{exact:true}).fill('discarded-unsaved-community');
  await page.getByLabel('SNMP version').selectOption('3');
  assert.equal(await page.locator('[name=community]').count(),0);
  assert.equal(await page.getByLabel('Security level').inputValue(),'authPriv');
  assert.equal(await page.locator('dialog select[name=group_choice]').inputValue(),'');
  assert.equal(await access().count(),0);
  await page.getByLabel('Username',{exact:true}).fill('browser-v3');
  await page.getByLabel('Authentication passphrase',{exact:true}).fill('browser-auth-pass');
  await page.getByLabel('Privacy passphrase',{exact:true}).fill('browser-priv-pass');
  await page.locator('dialog select[name=group_choice]').selectOption('keep');
  result=await saveCredential('3');assert.equal(result.payload.access_transfer,'keep');
  const transferredGroup=result.credential.group_id;
  assert.ok((await state()).groups[transferredGroup].polling.enabled);
  await editCredential('Browser polling');
  assert.equal(await page.getByLabel('Authentication passphrase',{exact:true}).inputValue(),'');
  result=await saveCredential('3');assert.equal('auth_key' in result.payload,false);assert.equal('group_id' in result.payload,false);
  await editCredential('Browser polling');await page.getByLabel('Authentication passphrase',{exact:true}).fill('discarded-unsaved-auth');
  await page.getByLabel('SNMP version').selectOption('2c');
  assert.equal(await page.locator('[name=username],[name=security_level],[name=auth_key],[name=priv_key]').count(),0);
  assert.equal(await page.locator('dialog select[name=access_transfer]').inputValue(),'');
  await page.getByText('Access can become usable even if the old user did not meet the group minimum',{exact:false}).waitFor();
  await page.locator('dialog select[name=access_transfer]').selectOption('keep');
  await page.getByLabel('Community',{exact:true}).fill('browser-replacement');
  result=await saveCredential('2c');assert.equal(result.payload.access_transfer,'keep');assert.ok(result.credential.polling.enabled);
  assert.ok((await state()).groups[transferredGroup]);
  // Trap forms reuse credentials or create them atomically without incoming-access fields.
  const beforeTraps=await state();
  const sharedId=Object.values(beforeTraps.credentials).find(c=>c.label==='Browser polling').id;
  const noPollingFields=async()=>assert.equal(await page.locator('dialog [name=networks],dialog [name=view_id],dialog [name=purpose],dialog [name=polling],dialog [name=writing]').count(),0);
  await page.getByRole('button',{name:'Add trap destination',exact:true}).click();
  await noPollingFields();
  await page.locator('dialog select[name=credential_mode]').selectOption('new');
  await page.getByLabel('Label',{exact:true}).fill('Canceled credential');
  await page.getByLabel('Community',{exact:true}).fill('canceled-secret');
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  assert.deepEqual((await state()).credentials,beforeTraps.credentials);
  assert.deepEqual((await state()).targets,beforeTraps.targets);
  await page.getByRole('button',{name:'Add trap destination',exact:true}).click();
  await page.locator('dialog select[name=version]').selectOption('3');
  assert.equal(await page.locator('dialog select[name=credential_mode]').inputValue(),'new');
  await noPollingFields();
  assert.equal(await page.locator('[name=community]').count(),0);
  await page.getByLabel('Label',{exact:true}).fill('Inline browser v3');
  await page.getByLabel('Username',{exact:true}).fill('inline-browser-v3');
  await page.locator('dialog select[name=security_level]').selectOption('authPriv');
  await page.getByLabel('Privacy passphrase',{exact:true}).fill('discarded-inline-privacy');
  await page.locator('dialog select[name=security_level]').selectOption('authNoPriv');
  assert.equal(await page.locator('[name=priv_key]').count(),0);
  await page.locator('dialog select[name=security_level]').selectOption('authPriv');
  assert.equal(await page.getByLabel('Privacy passphrase',{exact:true}).inputValue(),'');
  await page.getByLabel('Authentication passphrase',{exact:true}).fill('inline-browser-auth');
  await page.getByLabel('Privacy passphrase',{exact:true}).fill('inline-browser-priv');
  await page.getByLabel('Destination IP address',{exact:true}).fill('invalid-address');
  let response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/notifications/targets'&&r.request().method()==='POST');
  await page.getByRole('button',{name:'Apply',exact:true}).click();
  assert.equal((await response).status(),422);
  await page.locator('.form-error').filter({hasText:'IP'}).waitFor();
  assert.deepEqual((await state()).credentials,beforeTraps.credentials);
  assert.deepEqual((await state()).targets,beforeTraps.targets);
  await page.getByLabel('Destination IP address',{exact:true}).fill('127.0.0.1');
  response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/notifications/targets'&&r.request().method()==='POST');
  await page.getByRole('button',{name:'Apply',exact:true}).click();
  const createdResponse=await response;assert.equal(createdResponse.status(),200);
  const created=await createdResponse.json();
  const inlinePayload=createdResponse.request().postDataJSON();
  assert.equal('credential_id' in inlinePayload,false);
  assert.deepEqual(Object.keys(inlinePayload.new_credential).sort(),['auth_key','auth_protocol','label','priv_key','priv_protocol','security_level','username','version']);
  await page.locator('dialog').waitFor({state:'hidden'});
  let snapshot=await state();
  assert.equal(snapshot.targets[created.id].credential_id,created.credential_id);
  assert.equal(snapshot.credentials[created.credential_id].group_id,null);
  assert.equal('polling' in snapshot.credentials[created.credential_id],false);assert.equal('writing' in snapshot.credentials[created.credential_id],false);
  for(const key of ['community','auth_key','priv_key'])assert.equal(key in snapshot.credentials[created.credential_id],false);
  const targetRow=()=>page.locator('.setting-row').filter({has:page.locator('b',{hasText:'127.0.0.1:162'})});
  await targetRow().getByRole('button',{name:'Edit',exact:true}).click();
  await noPollingFields();
  assert.deepEqual(await page.locator('dialog select[name=credential_id]').locator('option').evaluateAll(o=>o.map(x=>x.value)),[created.credential_id]);
  assert.equal(await page.locator('[name=auth_key],[name=priv_key],[name=community]').count(),0);
  await page.locator('dialog select[name=version]').selectOption('2c');
  assert.deepEqual(await page.locator('dialog select[name=credential_id]').locator('option').evaluateAll(o=>o.map(x=>x.value)),[sharedId]);
  response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/notifications/targets/'+created.id&&r.request().method()==='PUT');
  await page.getByRole('button',{name:'Apply',exact:true}).click();
  const selected=await response;assert.equal(selected.status(),200);
  assert.equal('new_credential' in selected.request().postDataJSON(),false);
  assert.equal(selected.request().postDataJSON().credential_id,sharedId);
  await page.locator('dialog').waitFor({state:'hidden'});
  snapshot=await state();assert.deepEqual(snapshot.credentials[sharedId].polling,beforeTraps.credentials[sharedId].polling);
  assert.ok(snapshot.credentials[created.credential_id]);
  await credentialRow('Browser polling').getByRole('button',{name:'Edit',exact:true}).click();
  await page.getByText('Trap destinations: 127.0.0.1:162.',{exact:false}).waitFor();
  assert.equal(await page.getByLabel('Community',{exact:true}).inputValue(),'');
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await targetRow().getByRole('button',{name:'Edit',exact:true}).click();
  await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();
  await page.getByRole('button',{name:'Delete record',exact:true}).click();
  await page.locator('dialog').waitFor({state:'hidden'});
  snapshot=await state();assert.equal(Object.keys(snapshot.targets).length,0);assert.equal(Object.keys(snapshot.credentials).length,2);
  console.log('Shared trap browser checks passed: inline create/cancel/failure atomicity, version filtering, secret-free selection, polling separation and retained credentials.');
  const initialViews=(await state()).views;
  assert.deepEqual(initialViews.all,{id:'all',name:'iso',includes:['1']});
  assert.deepEqual(initialViews.internet,{id:'internet',name:'internet',includes:['1.3.6.1']});
  assert.deepEqual(initialViews.interfaces.includes,['1.3.6.1.2.1.1','1.3.6.1.2.1.2','1.3.6.1.2.1.31']);
  assert.equal(await page.locator('button[data-action=view][data-id=all]').locator('..').locator('..').locator('b').textContent(),'iso');
  // Inactive restrictions survive missing views, with literal labels and no injected markup.
  await editCredential('Browser polling');await access().selectOption('none');await saveCredential('2c');
  await page.locator(`button[data-action=group][data-id="${transferredGroup}"]`).click();
  await access().selectOption('none');await saveForm('snmp/groups');
  for(const view of Object.values((await state()).views)){
    await page.locator(`button[data-action=view][data-id="${view.id}"]`).click();
    await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();
    await page.getByRole('button',{name:'Delete record',exact:true}).click();await page.locator('dialog').waitFor({state:'hidden'});
  }
  assert.deepEqual((await state()).views,{});
  const literalLabel='Browser <span data-fixture="access-label">literal</span> & view';
  await page.getByRole('button',{name:'Add trap destination',exact:true}).click();
  await page.locator('dialog select[name=credential_mode]').selectOption('new');
  await page.getByLabel('Label',{exact:true}).fill(literalLabel);await page.getByLabel('Community',{exact:true}).fill('browser-no-view');
  const noView=(await saveForm('notifications/targets')).body;
  const retainedTarget=(await state()).targets[noView.id];
  const openLiteral=async()=>{
    await editCredential(literalLabel);
    assert.equal(await page.locator('dialog h2').textContent(),'Edit credential');
    assert.equal(await page.getByLabel('Label',{exact:true}).inputValue(),literalLabel);
    assert.equal(await page.locator('[data-fixture="access-label"]').count(),0);
  };
  await openLiteral();await access().selectOption('read');
  assert.equal(await readView().inputValue(),'all');
  assert.equal(await readView().locator('option:checked').textContent(),'Missing view');
  beforeInvalid=await state();await failure('snmp/credentials',422,'Unknown read view');
  assert.deepEqual((await state()).credentials,beforeInvalid.credentials);assert.deepEqual((await state()).targets,beforeInvalid.targets);
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.getByRole('button',{name:'Add OID view',exact:true}).click();
  await page.getByLabel('Name',{exact:true}).fill('Invalid prefix');
  for(const prefix of ['3','1.40','1..3']){
    beforeInvalid=await state();
    await page.locator('dialog input[name=includes]').fill(prefix);
    await failure('snmp/views',422,'OID');
    snapshot=await state();assert.deepEqual(snapshot.views,beforeInvalid.views);assert.equal(snapshot.configuration_revision,beforeInvalid.configuration_revision);
  }
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  async function addView(name){
    await page.getByRole('button',{name:'Add OID view',exact:true}).click();
    assert.equal(await page.locator('dialog input[name=includes]').inputValue(),'1');
    await page.getByLabel('Name',{exact:true}).fill(name);
    const id=(await saveForm('snmp/views')).body.id;
    assert.deepEqual((await state()).views[id].includes,['1']);
    return id;
  }
  const readViewId=await addView('Browser read'),writeViewId=await addView('Browser write');
  for(const prefix of ['1.3.6.1','1']){
    await page.locator(`button[data-action=view][data-id="${readViewId}"]`).click();
    await page.locator('dialog input[name=includes]').fill(prefix);
    await saveForm('snmp/views');assert.deepEqual((await state()).views[readViewId].includes,[prefix]);
  }
  console.log('Root-prefix view checks passed: iso/internet defaults, root create/edit, invalid atomic rejection and stable internal references.');
  await openLiteral();await access().selectOption('read-write');
  assert.equal(await readView().inputValue(),'all');assert.equal(await writeView().inputValue(),readViewId);
  await readView().selectOption(readViewId);await writeView().selectOption(writeViewId);
  await readNets().fill('127.0.0.0/8');await writeNets().fill('192.0.2.0/24, 2001:db8::/32');
  result=await saveCredential('2c');
  assert.deepEqual(result.credential.polling,{enabled:true,view_id:readViewId,networks:['127.0.0.0/8']});
  assert.deepEqual(result.credential.writing,{enabled:true,view_id:writeViewId,networks:['192.0.2.0/24','2001:db8::/32']});
  await page.locator(`button[data-action=view][data-id="${writeViewId}"]`).click();
  await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();
  response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/snmp/views/'+writeViewId&&r.request().method()==='DELETE');
  await page.getByRole('button',{name:'Delete record',exact:true}).click();assert.equal((await response).status(),422);
  await page.locator('dialog .form-error').filter({hasText:'Select an existing write view'}).waitFor();
  const viewErr=await page.locator('dialog .form-error').textContent();
  assert.ok(!viewErr.includes('[{"field"')&&!viewErr.includes('Value error,'),`expected human-readable validation error, got: ${viewErr}`);
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await openLiteral();await writeNets().fill('');await saveCredential('2c');
  await openLiteral();await access().selectOption('none');await saveCredential('2c');
  await page.locator(`button[data-action=view][data-id="${readViewId}"]`).click();
  await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();
  await page.getByRole('button',{name:'Delete record',exact:true}).click();await page.locator('dialog').waitFor({state:'hidden'});
  await openLiteral();await access().selectOption('read');
  assert.equal(await readView().inputValue(),readViewId);
  assert.equal(await readView().locator('option:checked').textContent(),'Missing view');
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  assert.deepEqual((await state()).targets[noView.id],retainedTarget);
  // Shared groups own policy; users have one membership selector and no overrides.
  await page.getByRole('button',{name:'Add SNMPv3 group',exact:true}).click();
  await page.getByLabel('Label',{exact:true}).fill('Browser group');
  assert.equal(await page.getByLabel('Minimum security level').inputValue(),'authPriv');assert.equal(await access().inputValue(),'read');
  await access().selectOption('none');
  const groupId=(await saveForm('snmp/groups')).body.id;
  await page.locator('.settings-grid').getByRole('button',{name:'Add SNMPv3 user',exact:true}).click();
  assert.equal(await page.getByLabel('Security level').inputValue(),'authPriv');
  assert.equal(await page.locator('dialog select[name=group_choice]').inputValue(),'create:read');assert.equal(await access().count(),0);
  await page.getByLabel('Label',{exact:true}).fill('Grouped browser user');await page.getByLabel('Username',{exact:true}).fill('grouped-browser');
  await page.getByLabel('Security level').selectOption('noAuthNoPriv');
  await page.locator('dialog select[name=group_choice]').selectOption('group:'+groupId);
  await page.getByText("This user's security level does not meet the group's minimum",{exact:false}).waitFor();
  const grouped=(await saveCredential('3')).credential;
  await editCredential('Inline browser v3');await page.locator('dialog select[name=group_choice]').selectOption('group:'+groupId);await saveCredential('3');
  await page.locator(`button[data-action=group][data-id="${groupId}"]`).click();
  await page.getByText('Grouped browser user (noAuthNoPriv)',{exact:false}).waitFor();
  await page.getByText('Below selected minimum: Grouped browser user.',{exact:false}).waitFor();
  await page.getByLabel('Minimum security level').selectOption('noAuthNoPriv');
  assert.equal(await page.locator('#group-members-hint').textContent(),'');await access().selectOption('write');
  await writeView().selectOption(writeViewId);await writeNets().fill('192.0.2.0/24');
  const groupSave=await saveForm('snmp/groups');assert.equal('polling' in groupSave.payload,false);
  snapshot=await state();assert.equal(snapshot.credentials[grouped.id].group_id,groupId);
  assert.equal(snapshot.credentials[created.credential_id].group_id,groupId);
  assert.equal('writing' in snapshot.credentials[grouped.id],false);
  await page.locator(`button[data-action=group][data-id="${groupId}"]`).click();
  await writeNets().fill('203.0.113.0/24');await access().selectOption('none');
  const hiddenSave=await saveForm('snmp/groups');assert.deepEqual(hiddenSave.payload.writing,{enabled:false});
  assert.deepEqual((await state()).groups[groupId].writing.networks,['192.0.2.0/24']);
  // A real competing revision rejects the entire combined group form.
  await page.locator(`button[data-action=group][data-id="${groupId}"]`).click();
  await access().selectOption('read-write');await readView().selectOption(writeViewId);await writeView().selectOption(writeViewId);
  await page.getByLabel('Label',{exact:true}).fill('Rejected group rename');
  const auth=await (await page.request.get(new URL('/api/v1/auth/status',fixtureURL).href)).json();
  snapshot=await state();
  assert.equal((await page.request.post(new URL('/api/v1/clock/pause',fixtureURL).href,{headers:{'X-CSRF-Token':auth.csrf_token},data:{expected_configuration_revision:snapshot.configuration_revision}})).status(),200);
  const beforeStale=await state();await failure('snmp/groups',409,'Configuration changed while editing');
  assert.deepEqual((await state()).groups,beforeStale.groups);assert.deepEqual((await state()).credentials,beforeStale.credentials);
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await clockRefresh(); // Publish the competing revision after dismissing the stale form.
  await require('./browser/snmp-security.cjs')({page,state,saveForm,editCredential,grouped,groupId,screenshot});
  // Only presentation is synthetic here: the actual application remains disabled/unset.
  const statusURL=u=>u.pathname==='/api/v1/state';
  const displayWriter=async route=>{
    const actual=await route.fetch(),body=await actual.json();
    body.snmp_status={...body.snmp_status,ready:false,reason:'credentials_required',listener_ready:true,writing_ready:true,writing_reason:'ready'};
    await route.fulfill({response:actual,json:body});
  };
  await page.route(statusURL,displayWriter);
  await page.reload();await page.locator('nav button[data-id=snmp]').click();
  await service.getByText('Listening',{exact:true}).waitFor();
  assert.equal(await service.getByText(/Polling state|SET state|Read state|Write state/).count(),0);
  await page.unroute(statusURL,displayWriter);await page.reload();await page.locator('nav button[data-id=snmp]').click();
  assert.equal((await state()).snmp.enabled,false);assert.equal((await state()).switch.identity.sys_object_id,null);
  console.log('Unified access browser passed: four modes, sparse/hidden drafts, explicit conversions, shared users/groups, mismatch/defaults, missing views, literal labels, real atomic errors, one listener status and exact title.');

  await page.locator('nav button[data-id=radius]').click();
  const radiusBeforeCancel=await state();
  for(const [section,action] of [['radius-access','radius-settings'],['radius-templates','radius-template'],['radius-accounting','accounting-settings'],['radius-dynamic','dynamic-settings']]){
    const card=page.locator('#'+section),control=card.locator(`:scope > .card-head button[data-action=${action}]`);
    assert.equal(await card.locator(':scope > .detail-body').isVisible(),true);
    await control.focus();await page.keyboard.press('Enter');await page.locator('dialog[open]').waitFor();
    await page.getByRole('button',{name:'Cancel',exact:true}).click();
    assert.equal(await card.locator(':scope > .detail-body').isVisible(),true);
  }
  await page.locator('nav button[data-id=certificates]').click();
  for(const [section,action] of [['radius-cas','ca-edit'],['radius-ca-materials','radius-material-ca'],['radius-client-materials','radius-material-client']]){
    const card=page.locator('#'+section),control=card.locator(`:scope > .card-head button[data-action=${action}]`);
    assert.equal(await card.locator(':scope > .detail-body').isVisible(),true);
    await control.focus();await page.keyboard.press('Enter');await page.locator('dialog[open]').waitFor();
    await page.getByRole('button',{name:'Cancel',exact:true}).click();
    assert.equal(await card.locator(':scope > .detail-body').isVisible(),true);
  }
  assert.deepEqual((await state()).radius,radiusBeforeCancel.radius);
  await page.locator('nav button[data-id=snmp]').click();


  // The port form preserves independent egress sets and previews native API convenience.
  await page.locator('nav button[data-id=vlans]').click();
  for(const vid of [10,20,30]){
    await page.getByRole('button',{name:'Add VLAN',exact:true}).click();
    await page.getByLabel('VLAN ID',{exact:true}).fill(String(vid));
    await page.getByLabel('Name',{exact:true}).fill('Browser VLAN '+vid);
    await page.getByRole('button',{name:'Apply',exact:true}).click();
    await page.locator('dialog').waitFor({state:'hidden'});
  }
  await page.locator('nav button[data-id=overview]').click();
  await page.locator(`button[data-action="select-port"][data-id="${sharedPort}"]`).click();
  const openPort=()=>detail.getByRole('button',{name:'Configure port',exact:true}).click();
  const savePort=async()=>{
    const request=page.waitForRequest(r=>new URL(r.url()).pathname==='/api/v1/ports/'+sharedPort&&r.method()==='PATCH');
    await page.getByRole('button',{name:'Apply',exact:true}).click();
    const payload=(await request).postDataJSON();
    await page.locator('dialog').waitFor({state:'hidden'});
    return payload;
  };
  const ulabel='Untagged',flabel='Forbidden';
  const endpointData=(await state()).endpoints;
  await openPort();
  // Familiar labels must still submit the original attachment/authentication enums.
  for(const [name,expected] of [
    ['mode',[['direct','Direct · one endpoint'],['shared','Shared · explicit partner']]],
    ['auth_control',[['force-authorized','Force authorized'],['auto','Auto'],['force-unauthorized','Force unauthorized']]],
    ['auth_method',[['dot1x','802.1X'],['mab','MAB'],['dot1x-mab','802.1X + MAB']]],
    ['auth_host_mode',[['single-host','Single-host'],['multi-auth','Multi-auth'],['multi-host','Multi-host']]]]){
    assert.deepEqual(await page.locator(`dialog [name=${name}] option`).evaluateAll(options=>options.map(o=>[o.value,o.textContent])),expected);
  }
  assert.equal(await page.getByLabel('MAB fallback after RADIUS Access-Reject',{exact:true}).getAttribute('name'),'auth_reject');
  assert.equal(await page.getByLabel('Enable port',{exact:true}).getAttribute('name'),'admin_up');
  await page.getByLabel('Allowed',{exact:true}).fill('1, 10, 20');
  await page.getByLabel(ulabel).fill('1, 20');
  await page.getByLabel(flabel).fill('30');
  assert.deepEqual((await savePort()).untagged,[1,20]);
  await openPort();
  assert.equal(await page.getByLabel(ulabel).inputValue(),'1, 20');
  await page.getByLabel('Alias',{exact:true}).fill('Independent egress preserved');
  assert.equal('untagged' in await savePort(),false);
  assert.deepEqual((await state()).ports[sharedPort].untagged,[1,20]);
  await openPort();
  await page.getByRole('combobox',{name:'PVID',exact:true}).selectOption('10');
  assert.equal(await page.getByLabel(ulabel).inputValue(),'10, 20');
  assert.equal('untagged' in await savePort(),false);
  assert.deepEqual((await state()).ports[sharedPort].untagged,[10,20]);
  await openPort();
  await page.getByLabel(ulabel).fill('');
  await page.getByRole('combobox',{name:'PVID',exact:true}).selectOption('20');
  assert.equal(await page.getByLabel(ulabel).inputValue(),'');
  await page.getByRole('combobox',{name:'PVID',exact:true}).selectOption('10');
  assert.deepEqual((await savePort()).untagged,[]);
  await openPort();
  await page.getByRole('combobox',{name:'PVID',exact:true}).selectOption('20');
  assert.equal(await page.getByLabel(ulabel).inputValue(),'20');
  assert.equal('untagged' in await savePort(),false);
  snapshot=await state();
  assert.equal(snapshot.ports[sharedPort].pvid,20);assert.deepEqual(snapshot.ports[sharedPort].untagged,[20]);
  assert.deepEqual(snapshot.ports[sharedPort].forbidden,[30]);assert.deepEqual(snapshot.endpoints,endpointData);
  await openPort();
  await page.getByLabel(flabel).fill('1');
  response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/ports/'+sharedPort&&r.request().method()==='PATCH');
  await page.getByRole('button',{name:'Apply',exact:true}).click();
  assert.equal((await response).status(),422);
  await page.locator('.form-error').filter({hasText:'forbidden VLANs cannot be admitted'}).waitFor();
  assert.deepEqual((await state()).ports[sharedPort],snapshot.ports[sharedPort]);
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await detail.getByText('Untagged',{exact:true}).waitFor();
  await detail.getByText('Forbidden',{exact:true}).waitFor();
  await page.locator('nav button[data-id=vlans]').click();
  await page.getByRole('columnheader',{name:'Forbidden',exact:true}).waitFor();
  const vlan20=page.locator('tbody tr').filter({has:page.locator('td:first-child .pill',{hasText:/^20$/})});
  assert.ok((await vlan20.locator('td').nth(4).textContent()).split(', ').includes(String(snapshot.ports[sharedPort].bridge_port)));
  await page.locator('nav button[data-id=snmp]').click();
  console.log('Independent VLAN browser passed: actual admitted/untagged/forbidden sets, explicit empty egress, untouched native preview/formula, unrelated edit preservation, rejected overlap and unchanged endpoint/source data.');
  await page.locator('nav button[data-id=radius]').click();
  // RADIUS uses the existing source/selected-port owners. No server or
  // listener is enabled here; protocol interoperability is tested separately.
  const radiusCard=page.locator('#radius-config');
  const certCard=page.locator('#certificates-config');
  const saveRadius=async()=>{await page.locator('dialog button[type=submit]').click();await page.locator('dialog[open]').waitFor({state:'hidden'});};
  const addServer=radiusCard.locator('#radius-servers button[data-action=radius-server]');
  await addServer.focus();
  const radiusScroll=await page.evaluate(()=>scrollY);
  await clockRefresh();
  assert.equal(await addServer.isVisible(),true);
  assert.equal(await addServer.evaluate(el=>el===document.activeElement),true);
  assert.ok(Math.abs((await page.evaluate(()=>scrollY))-radiusScroll)<2);
  await radiusCard.locator('#radius-servers button[data-action=radius-server]').click();
  await page.getByText(/In Docker bridge mode, the local source IP must exist inside the container/).waitFor();
  await page.getByLabel('Label',{exact:true}).fill('Browser RADIUS');await page.getByLabel('Server IP address',{exact:true}).fill('192.0.2.10');
  await page.getByLabel('Shared secret',{exact:true}).fill('synthetic-browser-radius-secret');await page.getByLabel('Enabled',{exact:true}).uncheck();await saveRadius();
  let radiusState=await state();const radiusServer=radiusState.radius.servers[0];assert.ok(radiusServer.has_secret);assert.equal(radiusServer.enabled,false);
  await radiusCard.locator('.setting-row').filter({hasText:'Browser RADIUS'}).getByRole('button',{name:'Edit',exact:true}).click();
  assert.equal(await page.getByLabel('Shared secret',{exact:true}).inputValue(),'');await page.getByLabel('Label',{exact:true}).fill('Browser RADIUS renamed');await saveRadius();
  await page.locator('nav button[data-id=certificates]').click();
  await certCard.getByRole('button',{name:'Add CA certificate',exact:true}).click();
  assert.equal(await page.locator('dialog [name=kind]').count(),0);
  assert.equal(await page.locator('dialog #client-key-fields').count(),0);
  await page.getByLabel('Label',{exact:true}).fill('Browser trust');
  const beforeFile=await state(),beforeFileWrites=mutations.length;
  await page.locator('dialog [name=certificate_file]').setInputFiles(process.env.SWITCHLAB_TEST_RADIUS_CA_FILE);
  assert.equal(mutations.length,beforeFileWrites);assert.deepEqual((await state()).radius,beforeFile.radius);
  assert.equal(await page.locator('dialog textarea[name=certificate]').inputValue(),'');
  await saveRadius();
  radiusState=await state();const trust=Object.values(radiusState.radius.materials).find(m=>m.label==='Browser trust');
  const certRow=label=>certCard.locator('#radius-ca-materials .setting-row, #radius-client-materials .setting-row').filter({has:page.locator('b').filter({hasText:label})});
  await certRow('Browser trust').getByRole('button',{name:'Edit',exact:true}).click();
  assert.equal(await page.locator('dialog textarea[name=certificate]').inputValue(),'');
  assert.equal(await page.locator('dialog [name=certificate_file]').inputValue(),'');
  await page.getByLabel('Label',{exact:true}).fill('Browser trust renamed');await saveRadius();
  assert.equal(await page.locator('dialog').textContent(),'');
  assert.ok((await state()).radius.materials[trust.id].has_certificate);
  // Client certificate/key files stay draft-only; saved bytes are never redisplayed.
  await certCard.getByRole('button',{name:'Add certificate',exact:true}).click();
  assert.equal(await page.locator('dialog [name=kind]').count(),0);
  assert.equal(await page.locator('dialog #client-key-fields').isVisible(),true);
  await page.getByLabel('Label',{exact:true}).fill('Browser client');
  await page.locator('dialog [name=certificate_file]').setInputFiles(process.env.SWITCHLAB_TEST_RADIUS_CA_FILE);
  await page.locator('dialog [name=private_key_file]').setInputFiles(process.env.SWITCHLAB_TEST_RADIUS_KEY_FILE);
  await page.getByLabel('Key password',{exact:true}).fill('synthetic-certificate-password');await saveRadius();
  const clientCertificate=Object.values((await state()).radius.materials).find(m=>m.label==='Browser client');
  assert.ok(clientCertificate.has_private_key&&clientCertificate.has_key_password);
  await certRow('Browser client').getByRole('button',{name:'Edit',exact:true}).click();
  assert.equal(await page.locator('dialog textarea[name=private_key]').inputValue(),'');
  assert.equal(await page.getByLabel('Key password',{exact:true}).inputValue(),'');
  await page.getByLabel('Label',{exact:true}).fill('Browser client renamed');
  const sparse=page.waitForRequest(r=>r.url().endsWith('/radius/materials')&&r.method()==='POST');await saveRadius();
  const sparsePayload=(await sparse).postDataJSON();for(const key of ['certificate','private_key','key_password'])assert.equal(key in sparsePayload,false);
  assert.ok((await state()).radius.materials[clientCertificate.id].has_key_password);
  // Save snapshots both PEM drafts before any file read: later choices belong
  // to the next edit, never to the request already in flight.
  const pemSnapshotCases=[];
  for(const change of ['replace key file','change key mode and paste']){
    await certRow('Browser client renamed').getByRole('button',{name:'Edit',exact:true}).click();
    await page.locator('dialog [name=certificate_file]').setInputFiles(process.env.SWITCHLAB_TEST_RADIUS_CA_FILE);
    await page.locator('dialog [name=private_key_file]').setInputFiles(process.env.SWITCHLAB_TEST_RADIUS_KEY_FILE);
    await page.getByLabel('Key password',{exact:true}).fill('synthetic-certificate-password');
    const clickedRevision=(await state()).configuration_revision;
    await page.evaluate(()=>{
      const certificate=document.querySelector('dialog [name=certificate_file]').files[0];
      const read=File.prototype.arrayBuffer;
      window.restoreSnapshotRead=()=>{File.prototype.arrayBuffer=read;delete window.releaseSnapshotRead;delete window.restoreSnapshotRead;};
      File.prototype.arrayBuffer=function(){return this===certificate?new Promise(resolve=>{window.releaseSnapshotRead=()=>read.call(this).then(resolve);}):read.call(this);};
    });
    const saved=page.waitForResponse(r=>r.url().endsWith('/radius/materials')&&r.request().method()==='POST');
    await page.getByRole('button',{name:'Save changes',exact:true}).click();
    await page.waitForFunction(()=>!!window.releaseSnapshotRead);
    if(change==='replace key file'){
      await page.locator('dialog [name=private_key_file]').setInputFiles({name:'later-key.pem',mimeType:'text/plain',buffer:Buffer.from('later unsaved key file')});
    }else{
      await page.locator('dialog [name=private_key_input]').selectOption('paste');
      await page.locator('dialog textarea[name=private_key]').fill('later unsaved pasted key');
    }
    await page.getByLabel('Label',{exact:true}).fill('Later unsaved label');
    await page.getByLabel('Key password',{exact:true}).fill('later-unsaved-password');
    await page.evaluate(async()=>{await window.releaseSnapshotRead();window.restoreSnapshotRead();});
    const response=await saved,payload=response.request().postDataJSON();
    // Compare privately; assertion output must never print PEM/key/password values.
    const expected={id:clientCertificate.id,kind:'client',label:'Browser client renamed',certificate:radiusCA,private_key:fs.readFileSync(process.env.SWITCHLAB_TEST_RADIUS_KEY_FILE,'utf8'),key_password:'synthetic-certificate-password',expected_configuration_revision:clickedRevision};
    const exact=Object.keys(payload).sort().join()===Object.keys(expected).sort().join()&&Object.keys(expected).every(key=>payload[key]===expected[key]);
    if(response.ok())await page.locator('dialog[open]').waitFor({state:'hidden'});
    else {await page.locator('dialog .form-error').filter({hasText:/./}).waitFor();await page.getByRole('button',{name:'Cancel',exact:true}).click();}
    const retained=(await state()).radius.materials[clientCertificate.id];
    const passed=exact&&response.status()===200&&retained.label==='Browser client renamed'&&retained.has_private_key&&retained.has_key_password;
    pemSnapshotCases.push(passed);console.log(`PEM Save snapshot (${change}): ${passed?'pass':'FAIL'}`);
  }
  assert.deepEqual(pemSnapshotCases,[true,true],'Save must use the exact click-time certificate/key/scalar/revision snapshot');
  // File read/size failures keep the other draft; no failed read silently saves blank.
  await certRow('Browser trust renamed').getByRole('button',{name:'Edit',exact:true}).click();
  await page.locator('dialog [name=certificate_input]').selectOption('paste');await page.locator('dialog textarea[name=certificate]').fill(radiusCA);
  await page.locator('dialog [name=certificate_input]').selectOption('file');
  await page.locator('dialog [name=certificate_file]').setInputFiles({name:'oversize.pem',mimeType:'text/plain',buffer:Buffer.alloc(262145)});
  await page.evaluate(()=>{window.originalFileRead=File.prototype.arrayBuffer;window.fileReads=0;File.prototype.arrayBuffer=function(){window.fileReads++;return window.originalFileRead.call(this);};});
  const beforeBadRead=mutations.length;await page.getByRole('button',{name:'Save changes',exact:true}).click();
  await page.locator('dialog .form-error').filter({hasText:'size limit'}).waitFor();
  assert.equal(await page.evaluate(()=>window.fileReads),0);assert.equal(mutations.length,beforeBadRead);
  await page.locator('dialog [name=certificate_file]').setInputFiles({name:'invalid-utf8.pem',mimeType:'text/plain',buffer:Buffer.from([255])});
  await page.getByRole('button',{name:'Save changes',exact:true}).click();await page.locator('dialog .form-error').filter({hasText:'UTF-8'}).waitFor();
  assert.equal(mutations.length,beforeBadRead);assert.ok((await page.locator('dialog textarea[name=certificate]').inputValue())===radiusCA,'Alternate PEM draft is preserved');
  await page.evaluate(()=>{File.prototype.arrayBuffer=window.originalFileRead;delete window.originalFileRead;});
  await page.locator('dialog [name=certificate_input]').selectOption('paste');await saveRadius();
  // Invalid parsed material is rejected atomically, including a useful entered label.
  await certRow('Browser trust renamed').getByRole('button',{name:'Edit',exact:true}).click();
  await page.getByLabel('Label',{exact:true}).fill('Must not commit');
  await page.locator('dialog [name=certificate_input]').selectOption('paste');await page.locator('dialog textarea[name=certificate]').fill('not a certificate');
  const beforeInvalidMaterial=(await state()).radius.materials;
  await page.getByRole('button',{name:'Save changes',exact:true}).click();await page.locator('dialog .form-error').filter({hasText:'Invalid certificate'}).waitFor();
  assert.deepEqual((await state()).radius.materials,beforeInvalidMaterial);
  assert.equal(await page.locator('dialog textarea[name=certificate]').inputValue(),'not a certificate');await page.getByRole('button',{name:'Cancel',exact:true}).click();
  // A canceled asynchronous file read cannot submit or close the next dialog.
  await certCard.getByRole('button',{name:'Add CA certificate',exact:true}).click();await page.getByLabel('Label',{exact:true}).fill('Canceled read');
  await page.locator('dialog [name=certificate_file]').setInputFiles(process.env.SWITCHLAB_TEST_RADIUS_CA_FILE);
  await page.evaluate(()=>{window.originalFileRead=File.prototype.arrayBuffer;File.prototype.arrayBuffer=function(){return new Promise(resolve=>{window.releaseFileRead=()=>window.originalFileRead.call(this).then(resolve);});};});
  const beforeCanceledRead=mutations.length;await page.getByRole('button',{name:'Save changes',exact:true}).click();
  await page.waitForFunction(()=>!!window.releaseFileRead);await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await certCard.getByRole('button',{name:'Add CA certificate',exact:true}).click();await page.getByLabel('Label',{exact:true}).fill('Next dialog');
  await page.evaluate(async()=>{await window.releaseFileRead();File.prototype.arrayBuffer=window.originalFileRead;delete window.originalFileRead;delete window.releaseFileRead;});
  await page.waitForTimeout(80);assert.equal(mutations.length,beforeCanceledRead);assert.equal(await page.getByLabel('Label',{exact:true}).inputValue(),'Next dialog');
  await page.getByRole('button',{name:'Cancel',exact:true}).click();assert.equal(await page.locator('dialog').textContent(),'');
  await certRow('Browser trust renamed').getByRole('button',{name:'Edit',exact:true}).click();
  await page.getByLabel('Label',{exact:true}).fill('Stale certificate edit');
  const staleMaterialBefore=await state();
  assert.equal((await page.request.post(new URL('/api/v1/clock/pause',fixtureURL).href,{headers:{'X-CSRF-Token':auth.csrf_token},data:{expected_configuration_revision:staleMaterialBefore.configuration_revision}})).status(),200);
  await page.getByRole('button',{name:'Save changes',exact:true}).click();await page.locator('dialog .form-error').filter({hasText:'Configuration changed while editing'}).waitFor();
  assert.deepEqual((await state()).radius.materials,staleMaterialBefore.radius.materials);await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await clockRefresh(); // The next form must open after the deliberate stale case settles.
  await page.locator('nav button[data-id=radius]').click();
  await radiusCard.getByRole('button',{name:'Add supplicant template',exact:true}).click();
  assert.equal(await page.locator('dialog [name=client_identity_id]').inputValue(),'');assert.ok((await page.locator('dialog [name=client_identity_id]').textContent()).includes('Browser client renamed'));assert.equal(await page.getByLabel('Expected server DNS name',{exact:true}).getAttribute('required'),null);
  await page.getByLabel('Template label',{exact:true}).fill('Browser supplicant');await page.locator('dialog [name=method]').selectOption('peap');
  await page.getByLabel('Outer identity',{exact:true}).fill('outer-browser');await page.locator('dialog [name=trust_id]').selectOption(trust.id);
  await page.getByLabel('Expected server DNS name',{exact:true}).fill('radius-fixture.invalid');await page.getByLabel('Inner username',{exact:true}).fill('inner-'+ 'x'.repeat(64));
  await page.getByLabel('Password',{exact:true}).fill('synthetic-browser-peap-password');await saveRadius();
  radiusState=await state();const template=Object.values(radiusState.radius.templates).find(t=>t.label==='Browser supplicant');
  await page.locator('nav button[data-id=endpoints]').click();
  for(const sourceEndpoint of [endpoint,second]){
    await page.locator(`button[data-action=edit-endpoint][data-id="${sourceEndpoint.id}"]`).click();
    await page.locator('dialog').getByRole('button',{name:'Supplicant profiles…',exact:true}).click();
    await page.locator('dialog [name=template_id]').selectOption(template.id);assert.equal(await page.locator('dialog [name=method]').inputValue(),'peap');
    if(sourceEndpoint.id===endpoint.id)await page.getByLabel('Inner username',{exact:true}).fill('custom-browser-inner');
    await saveRadius();
  }
  radiusState=await state();assert.equal(radiusState.endpoints[endpoint.id].sources[0].supplicant.username,'custom-browser-inner');
  assert.equal(radiusState.endpoints[second.id].sources[0].supplicant.username,'inner-'+ 'x'.repeat(64));
  assert.ok(radiusState.endpoints[endpoint.id].sources[0].supplicant.has_password);
  await page.locator('nav button[data-id=certificates]').click();
  await certRow('Browser trust renamed').getByText('1 template · 2 copied source profiles',{exact:true}).waitFor();
  await certRow('Browser trust renamed').getByRole('button',{name:'Edit',exact:true}).click();
  await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();
  const beforeReferencedDelete=(await state()).radius.materials;
  const refBox=page.locator('dialog .ref-warning');
  await refBox.waitFor();
  const refText=await refBox.textContent();
  assert.ok(refText.includes('In use by'),`expected In use by heading, got: ${refText}`);
  assert.ok(refText.includes('Browser supplicant'),`expected template reference, got: ${refText}`);
  assert.ok(refText.includes(endpoint.name)&&refText.includes(endpoint.sources[0].mac),`expected endpoint 1 + MAC reference, got: ${refText}`);
  assert.ok(refText.includes(second.name)&&refText.includes(second.sources[0].mac),`expected endpoint 2 + MAC reference, got: ${refText}`);
  assert.equal(await page.locator('dialog button[type=submit]').isDisabled(),true);
  // Jump directly from the In use by list to the endpoint's supplicant profile dialog.
  await refBox.locator('.ref-item').filter({hasText:endpoint.sources[0].mac}).getByRole('button',{name:'Edit',exact:true}).click();
  await page.locator('dialog .dialog-head h2').filter({hasText:endpoint.sources[0].mac}).waitFor();
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.locator('dialog[open]').waitFor({state:'hidden'});
  assert.deepEqual((await state()).radius.materials,beforeReferencedDelete);
  await page.locator('nav button[data-id=radius]').click();
  await radiusCard.locator('.setting-row').filter({hasText:'Browser supplicant'}).getByRole('button',{name:'Edit',exact:true}).click();
  await page.getByLabel('Inner username',{exact:true}).fill('changed-template-only');await saveRadius();
  radiusState=await state();assert.equal(radiusState.endpoints[endpoint.id].sources[0].supplicant.username,'custom-browser-inner');assert.equal(radiusState.endpoints[second.id].sources[0].supplicant.username,'inner-'+ 'x'.repeat(64));
  // Verify EAP-TTLS and Chained EAP-TEAP templates roundtrip and retain passwords on blank edit.
  await radiusCard.locator('#radius-templates > .card-head button[data-action=radius-template]').click();
  await page.getByLabel('Template label',{exact:true}).fill('Browser TTLS PAP');
  await page.locator('dialog [name=method]').selectOption('ttls');
  await page.getByLabel('Outer identity',{exact:true}).fill('anon@corp.example');
  await page.locator('dialog [name=trust_id]').selectOption(trust.id);
  await page.locator('dialog [name=inner_method]').selectOption('pap');
  await page.getByLabel('Inner username',{exact:true}).fill('ttls-user');
  await page.getByLabel('Password',{exact:true}).fill('synthetic-ttls-password');
  await saveRadius();
  radiusState=await state();const ttlsTemplate=Object.values(radiusState.radius.templates).find(t=>t.label==='Browser TTLS PAP');
  assert.equal(ttlsTemplate.profile.method,'ttls');assert.equal(ttlsTemplate.profile.inner_method,'pap');assert.equal(ttlsTemplate.profile.has_password,true);
  await radiusCard.locator('.setting-row').filter({hasText:'Browser TTLS PAP'}).getByText(/EAP-TTLS · PAP/).waitFor();
  const browserClientMat=Object.values(radiusState.radius.materials).find(m=>m.kind==='client'&&m.label==='Browser client renamed');
  await radiusCard.locator('#radius-templates > .card-head button[data-action=radius-template]').click();
  await page.getByLabel('Template label',{exact:true}).fill('Browser TEAP Chained');
  await page.locator('dialog [name=method]').selectOption('teap');
  await page.getByLabel('Outer identity',{exact:true}).fill('anon@corp.example');
  await page.locator('dialog [name=trust_id]').selectOption(trust.id);
  await page.locator('dialog [name=teap_mode]').selectOption('chained');
  await page.locator('dialog [name=machine_method]').selectOption('tls');
  await page.getByLabel('Machine identity',{exact:true}).fill('host/workstation-01.corp.example');
  await page.locator('dialog [name=machine_client_identity_id]').selectOption(browserClientMat.id);
  await page.locator('dialog [name=inner_method]').selectOption('mschapv2');
  await page.getByLabel('Inner username',{exact:true}).fill('teap-user');
  await page.getByLabel('Password',{exact:true}).fill('synthetic-teap-password');
  await page.locator('dialog [name=teap_compat_freeradius]').check();
  await saveRadius();
  radiusState=await state();const teapTemplate=Object.values(radiusState.radius.templates).find(t=>t.label==='Browser TEAP Chained');
  assert.equal(teapTemplate.profile.method,'teap');assert.equal(teapTemplate.profile.machine_method,'tls');assert.equal(teapTemplate.profile.inner_method,'mschapv2');
  assert.equal(teapTemplate.profile.machine_client_identity_id,browserClientMat.id);assert.equal(teapTemplate.profile.has_password,true);assert.equal(teapTemplate.profile.teap_compat_freeradius,true);
  await radiusCard.locator('.setting-row').filter({hasText:'Browser TEAP Chained'}).getByText(/EAP-TEAP · Machine EAP-TLS \+ User EAP-MSCHAPv2/).waitFor();
  // Verify Machine cert reference appears in client cert delete dialog and blocks deletion.
  await page.locator('nav button[data-id=certificates]').click();
  await certRow('Browser client renamed').getByRole('button',{name:'Edit',exact:true}).click();
  await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();
  const machRefText=await page.locator('dialog .ref-warning').textContent();
  assert.ok(machRefText.includes('Browser TEAP Chained')&&machRefText.includes('Machine cert'),`expected Machine cert ref, got: ${machRefText}`);
  assert.equal(await page.locator('dialog button[type=submit]').isDisabled(),true);
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.locator('dialog[open]').waitFor({state:'hidden'});
  await page.locator('nav button[data-id=radius]').click();
  // Verify method switching clears stale "Leave blank to keep saved" and enforces required password,
  // and TEAP inline CSR seeds from machine_identity rather than outer identity.
  await radiusCard.locator('.setting-row').filter({hasText:'Browser TTLS PAP'}).getByRole('button',{name:'Edit',exact:true}).click();
  assert.equal(await page.locator('dialog [name=password]').getAttribute('placeholder'),'Leave blank to keep saved');
  assert.equal(await page.locator('dialog [name=password]').getAttribute('required'),null);
  await page.locator('dialog [name=method]').selectOption('peap');
  assert.equal(await page.locator('dialog [name=password]').getAttribute('placeholder'),null);
  assert.notEqual(await page.locator('dialog [name=password]').getAttribute('required'),null);
  await page.locator('dialog [name=method]').selectOption('ttls');
  assert.equal(await page.locator('dialog [name=password]').getAttribute('placeholder'),'Leave blank to keep saved');
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.locator('dialog[open]').waitFor({state:'hidden'});
  await radiusCard.locator('.setting-row').filter({hasText:'Browser TEAP Chained'}).getByRole('button',{name:'Edit',exact:true}).click();
  await page.locator('dialog button.csr-inline-generate[data-csr-field="machine_client_identity_id"]').click();
  assert.equal(await page.locator('dialog [name=common_name]').inputValue(),'workstation-01.corp.example');
  assert.equal(await page.locator('dialog [name=dns_names]').inputValue(),'workstation-01.corp.example');
  await page.locator('dialog button.cancel').click();
  await page.locator('dialog [name=teap_mode]').waitFor();
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.locator('dialog[open]').waitFor({state:'hidden'});
  for(const tplLabel of ['Browser TTLS PAP','Browser TEAP Chained']){
    await radiusCard.locator('.setting-row').filter({hasText:tplLabel}).getByRole('button',{name:'Edit',exact:true}).click();
    await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();
    await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();
    await page.locator('dialog[open]').waitFor({state:'hidden'});
  }
  await radiusCard.locator('#radius-accounting > .card-head button[data-action=accounting-target]').click();
  assert.equal(await page.getByLabel('UDP port',{exact:true}).inputValue(),'1813');await page.getByLabel('Label',{exact:true}).fill('Browser collector');
  await page.getByLabel('Server IP address',{exact:true}).fill('192.0.2.11');await page.getByLabel('Shared secret',{exact:true}).fill('synthetic-browser-accounting-secret');await saveRadius();
  await radiusCard.locator('.setting-row').filter({hasText:'Browser collector'}).getByRole('button',{name:'Edit',exact:true}).click();assert.equal(await page.getByLabel('Shared secret',{exact:true}).inputValue(),'');await saveRadius();
  for(const [mode,interval] of [['local',120],['off',0],['server',null]]){
    await radiusCard.locator('#radius-accounting > .card-head button[data-action=accounting-settings]').click();await page.locator('dialog [name=interim_mode]').selectOption(mode);
    await page.getByLabel('Local interim (sim s)',{exact:true}).fill('120');
    await page.getByLabel('Response timeout (s)',{exact:true}).fill('4');await page.getByLabel('Attempts per server',{exact:true}).fill('2');await page.getByLabel('Retry backoff (s)',{exact:true}).fill('0');await saveRadius();
    radiusState=await state();assert.equal(radiusState.radius.accounting.interim_seconds,interval);assert.equal(radiusState.radius.accounting.response_timeout_seconds,4);assert.equal(radiusState.radius.accounting.attempts,2);assert.equal(radiusState.radius.accounting.retry_backoff_seconds,0);
    assert.equal(radiusState.radius.accounting.enabled,false);assert.equal(radiusState.radius.response_timeout_seconds,3);assert.equal(radiusState.radius.attempts,3);
  }
  await radiusCard.locator('#radius-dynamic > .card-head button[data-action=dynamic-sender]').click();
  await page.getByLabel('Label',{exact:true}).fill('Browser sender');await page.getByLabel('Client IP address',{exact:true}).fill('192.0.2.12');await page.getByLabel('Shared secret',{exact:true}).fill('synthetic-browser-das-secret');await saveRadius();
  await radiusCard.locator('.setting-row').filter({hasText:'Browser sender'}).getByRole('button',{name:'Edit',exact:true}).click();assert.equal(await page.getByLabel('Shared secret',{exact:true}).inputValue(),'');await saveRadius();
  await radiusCard.locator('#radius-dynamic > .card-head button[data-action=dynamic-settings]').click();
  assert.equal(await page.locator('dialog [name=require_event_timestamp]').isChecked(),false);
  assert.equal(await page.locator('dialog [name=require_message_authenticator]').isChecked(),false);
  await page.getByLabel('Bind IP address',{exact:true}).fill('127.0.0.1');await page.getByLabel('UDP port',{exact:true}).fill('3799');
  await page.locator('dialog [name=require_event_timestamp]').check();
  await page.locator('dialog [name=require_message_authenticator]').check();
  await saveRadius();
  radiusState=await state();assert.equal(radiusState.radius.dynamic_authorization.enabled,false);assert.equal(radiusState.radius.dynamic_status.ready,false);assert.ok(radiusState.radius.dynamic_authorization.senders[0].has_secret);
  assert.equal(radiusState.radius.dynamic_authorization.require_event_timestamp,true);
  assert.equal(radiusState.radius.dynamic_authorization.require_message_authenticator,true);
  await radiusCard.locator('#radius-dynamic').getByText(/0 dropped/).waitFor();
  await radiusCard.locator('#radius-dynamic > .card-head button[data-action=dynamic-settings]').click();
  assert.equal(await page.locator('dialog [name=require_event_timestamp]').isChecked(),true);
  assert.equal(await page.locator('dialog [name=require_message_authenticator]').isChecked(),true);
  await page.locator('dialog [name=require_event_timestamp]').uncheck();
  await page.locator('dialog [name=require_message_authenticator]').uncheck();
  await saveRadius();
  radiusState=await state();assert.equal(radiusState.radius.dynamic_authorization.require_event_timestamp,false);assert.equal(radiusState.radius.dynamic_authorization.require_message_authenticator,false);
  for(const label of ['Browser collector','Browser sender']){await radiusCard.locator('.setting-row').filter({hasText:label}).getByRole('button',{name:'Edit',exact:true}).click();await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();await page.locator('dialog').getByRole('button',{name:'Delete',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});}
  await page.locator('nav button[data-id=overview]').click();await page.locator(`button[data-action=select-port][data-id="${sharedPort}"]`).click();
  const overviewClasses=await page.locator(`button[data-action=select-port][data-id="${sharedPort}"]`).getAttribute('class');
  const carrier=(await state()).ports[sharedPort].operational_up;
  await openPort();await page.locator('dialog [name=auth_control]').selectOption('auto');await page.locator('dialog [name=auth_method]').selectOption('dot1x');await page.locator('dialog [name=auth_host_mode]').selectOption('multi-auth');await savePort();
  assert.equal((await state()).ports[sharedPort].operational_up,carrier);
  assert.equal(await page.locator(`button[data-action=select-port][data-id="${sharedPort}"]`).getAttribute('class'),overviewClasses);
  // Presentation-only responses exercise simultaneous successful, pending, failed
  // clients and safe on-demand attributes. They never install a backend grant.
  const macA=endpoint.sources[0].mac,macB=second.sources[0].mac,macC='02:11:22:33:44:77';
  const safeResponse={nas_code:2,nas_code_name:'Access-Accept',request_attributes:[{type:1,name:'User-Name',value:'021122334455',display_value:'021122334455',sensitive:false,supported:true,status:'present'},{type:2,name:'User-Password',value:'mab-secret',display_value:'mab-secret',sensitive:true,supported:true,status:'present'}],attributes:[{type:6,name:'Service-Type',status:'present',value:2,display_value:'Framed (2)',sensitive:false,supported:true},{type:81,name:'Tunnel-Private-Group-ID',status:'present',value:30,display_value:'30',sensitive:false,supported:true},{type:24,name:'State',status:'present',value:'opaque-state-token',display_value:'opaque-state-token',sensitive:true,supported:false},{type:26,name:'Vendor-Specific',status:'present',vendor_id:9,vendor_name:'Cisco',vsa_format:'tlv',vendor_attributes:[{vendor_type:1,vendor_length:18,name:'Cisco-AVPair',value:'role=engineering',display_value:'role=engineering',raw_hex:'726f6c653d656e67696e656572696e67',sensitive:false}],sensitive:false,supported:false},{name:'Session-Timeout',status:'absent'}],omitted:[]};
  const badResponse={nas_code:2,nas_code_name:'Access-Accept',attributes:[{type:6,name:'Service-Type',status:'present',value:8,display_value:'Authenticate-Only (8)',sensitive:false,supported:true},{type:28,name:'Idle-Timeout',status:'invalid',value:'bad',display_value:'bad',sensitive:false,supported:true},{type:11,name:'Filter-Id',status:'present',value:'policy-x',display_value:'policy-x',sensitive:false,supported:false}],omitted:[]};
  const displayRadius=async route=>{const actual=await route.fetch(),body=await actual.json();body.authentication_sessions=[{id:'browser-display-session',port_id:sharedPort,mac:macA,method:'peap',vid:20,source:'radius',started_ms:0,in_octets:128,in_packets:2,lease_deadline_ms:60000,idle_deadline_ms:30000,reauthentication_deadline_ms:60000}];body.authentication_clients=[{port_id:sharedPort,mac:macA,status:'authorized',method:'peap',response:safeResponse},{port_id:sharedPort,mac:macB,status:'pending',method:'peap'},{port_id:sharedPort,mac:macC,status:'failed',reason:'local-policy <b>not applied</b>',response:badResponse}];await route.fulfill({response:actual,json:body});};
  let historyRollover=false;
  const displayHistory=async route=>{const actual=await route.fetch(),body=await actual.json();body.events.push(
    ...[900000,900001].map(id=>({id,kind:'authentication-failed',port_id:sharedPort,...(id===900001?{if_index:808}:{}),mac:macC,simulation_ms:1000,reason:'local-policy <b>not applied</b>',response:badResponse})),
    ...[900002,900003].map(id=>({id,kind:'accounting',simulation_ms:1500,revision:700,status:'sent',session_id:'display-session',record_id:'record-'+id})),
    ...[900004,900005,900006].map(id=>({id,kind:'mac-age',simulation_ms:2000+(id-900004)*100,revision:id===900006?702:701,port_id:sharedPort,mac:macC,vid:20})),
    {id:900007,kind:'dynamic-settings',simulation_ms:2500,revision:703,raw_packet:'private-marker-not-for-history'},
    {id:900008,kind:'boot',simulation_ms:0,revision:704},
    {id:900009,kind:'attach',simulation_ms:123,revision:705,endpoint_id:'deleted-history-endpoint',after_port_id:sharedPort},
    {id:900010,kind:'notification',simulation_ms:200,revision:706,target_id:'deleted-target-uuid',destination:'[2001:db8::8]:162',status:'queued'},
    {id:900011,kind:'radius-material-delete',simulation_ms:201,revision:707,resource_id:'deleted-material-uuid',resource_label:'CA <label>'},
    {id:900012,kind:'notification',simulation_ms:202,revision:708,target_id:'unresolved-target-uuid',status:'queued'},
    {id:900013,kind:'attach',simulation_ms:203,revision:709,endpoint_id:'old-endpoint-uuid',endpoint_name:'Old name',before_port_id:'gone-port-uuid',before_if_index:77,after_port_id:sharedPort,after_if_index:88});
    if(historyRollover)body.events=body.events.filter(e=>e.id>=900000);
    body.oldest_id=body.events[0]?.id??0;body.latest_id=body.events.at(-1)?.id??0;
    await route.fulfill({response:actual,json:body});};
  const eventsURL=u=>u.pathname==='/api/v1/events';
  await page.route(statusURL,displayRadius);await page.route(eventsURL,displayHistory);
  try{
    await page.reload();await page.locator(`button[data-action=select-port][data-id="${sharedPort}"]`).click();
    assert.equal(await page.locator('.port-detail').count(),1);
    for(const heading of ['Link','VLANs','Attached endpoints','Port access'])await detail.getByRole('heading',{name:new RegExp('^'+heading)}).waitFor();
    for(const label of ['Admin / carrier','Mode','Shared link partner','Forced link fault','PVID','Allowed','Untagged','Forbidden'])await detail.getByText(label,{exact:true}).waitFor();
    await detail.getByRole('button',{name:'Configure port',exact:true}).waitFor();await detail.getByRole('button',{name:'Attach endpoint',exact:true}).waitFor();
    await detail.getByRole('button',{name:'Reauthenticate',exact:true}).waitFor();await detail.getByRole('button',{name:'Restart authentication',exact:true}).waitFor();
    assert.ok((await detail.locator('.port-meta').textContent()).includes('ifIndex '+(await state()).ports[sharedPort].if_index));

    const clientRows=detail.locator('.authentication-clients tbody tr');
    await clientRows.filter({hasText:macA}).locator('[data-label="Access"]').getByText('Authorized',{exact:true}).waitFor();await clientRows.filter({hasText:macB}).locator('[data-label="Access"]').getByText('pending',{exact:true}).waitFor();await clientRows.filter({hasText:macC}).locator('[data-label="Access"]').getByText('failed',{exact:true}).waitFor();
    assert.equal(await clientRows.locator('td b').filter({hasText:'not applied'}).count(),0);
    const currentDetails=page.locator(`[id="current-response-${sharedPort}-${macA}"]`);await currentDetails.locator(':scope > summary').click();
    await currentDetails.locator('summary').getByText('RADIUS attributes',{exact:true}).waitFor();
    await currentDetails.getByText('RADIUS response: Access-Accept',{exact:true}).waitFor();
    assert.equal(await currentDetails.getByText('Session-Timeout',{exact:true}).count(),0,'Absent RADIUS attributes must not be listed');
    assert.equal(await currentDetails.getByText('absent',{exact:true}).count(),0,'Absent status text must not be listed');
    assert.ok((await currentDetails.textContent()).includes('Tunnel-Private-Group-ID'));
    assert.ok((await currentDetails.textContent()).includes('Cisco'));
    assert.ok((await currentDetails.textContent()).includes('role=engineering'));
    // Sensitive attributes are masked as ******** by default until Show secrets is clicked.
    assert.ok((await currentDetails.textContent()).includes('********'));
    assert.equal((await currentDetails.textContent()).includes('opaque-state-token'),false);
    assert.equal((await currentDetails.textContent()).includes('mab-secret'),false);
    await currentDetails.locator('button.radius-secrets-toggle').click();
    await currentDetails.getByText('opaque-state-token',{exact:true}).waitFor();
    assert.ok((await currentDetails.textContent()).includes('mab-secret'));
    await currentDetails.locator('button.radius-secrets-toggle').click();
    assert.equal((await currentDetails.textContent()).includes('opaque-state-token'),false);
    const authorizedRow=clientRows.filter({hasText:macA});
    const effectiveVlan=authorizedRow.locator('[data-label="Effective VLAN"]');
    assert.equal(await effectiveVlan.isVisible(),true);
    assert.match((await effectiveVlan.innerText()).trim(),/^20\s*RADIUS-assigned$/);
    await authorizedRow.getByText('Session timeout at 00:01:00 (simulation time) · Idle timeout at 00:00:30 (simulation time)',{exact:true}).waitFor();
    await detail.locator('.access-policy').getByText('Multi-auth',{exact:true}).waitFor();
    await detail.locator('.access-policy').getByText('Auto',{exact:true}).waitFor();
    const recentMove=page.locator('.overview-columns .event-list [data-event-id="900013"]');
    await recentMove.locator('summary').click();
    assert.equal(await recentMove.locator('dt').filter({hasText:/^Previous port ID$/}).locator('..').locator('dd').textContent(),'77');
    assert.equal(await recentMove.locator('dt').filter({hasText:/^Connected port ID$/}).locator('..').locator('dd').textContent(),'88');
    assert.ok((await recentMove.locator('summary').textContent()).includes('Port 77 → Port 88'));assert.equal((await recentMove.textContent()).includes('gone-port-uuid'),false);
    const history=page.locator(`[id="auth-history-${sharedPort}-${macC}"]`);await history.locator(':scope > summary').click();assert.equal(await history.getByText('Authentication failed',{exact:true}).count(),2);
    const historical=history.locator('.event-disclosure').first();await historical.locator(':scope > summary').click();const returned=historical.locator('details').filter({has:page.getByText('RADIUS attributes',{exact:true})});await returned.locator('summary').click();await historical.getByText('invalid',{exact:true}).waitFor();
    assert.equal(await historical.locator('dt').filter({hasText:/^Port ID$/}).locator('..').locator('dd').textContent(),'808');
    assert.ok((await historical.locator(':scope > summary').textContent()).includes('Port 808'));assert.equal((await historical.textContent()).includes(sharedPort),false);
    await historical.locator(':scope > summary').focus();const scroll=await page.evaluate(()=>scrollY);
    await clockRefresh();
    assert.equal(await history.evaluate(el=>el.open),true);assert.equal(await historical.evaluate(el=>el.open),true);
    assert.equal(await historical.locator(':scope > summary').evaluate(el=>el===document.activeElement),true);
    assert.equal(await page.locator('.port.selected').getAttribute('data-id'),sharedPort);assert.equal(await page.evaluate(()=>scrollY),scroll);
    await screenshot('port-detail-desktop.png');
    await page.setViewportSize({width:390,height:844});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    // Sample one rendered tree: periodic refresh can detach a control between
    // the locator query and a later boundingBox protocol call.
    const detailControls=await detail.locator('button,summary').evaluateAll(controls=>controls.map(control=>{const box=control.getBoundingClientRect();return {x:box.x,width:box.width,height:box.height,visible:getComputedStyle(control).visibility==='visible'};}).filter(box=>box.visible&&box.width>0&&box.height>0));
    assert.ok(detailControls.length>0);
    for(const box of detailControls)assert.ok(box.x>=0&&box.x+box.width<=390);
    await screenshot('port-detail-mobile.png');await page.setViewportSize({width:1440,height:1100});
    const historyWrites=mutations.length;
    await page.locator('nav button[data-id=events]').click();await page.locator('#event-category').selectOption('Access');
    await page.locator('#event-text').fill('Authentication failed');
    for(const id of [900000,900001])await page.locator(`#event-history [data-event-id="${id}"]`).getByText('Authentication failed',{exact:true}).waitFor();
    assert.equal(await page.locator('#event-history b').filter({hasText:'not applied'}).count(),0);
    const failed=page.locator('#event-history [data-event-id="900001"]');await failed.locator(':scope > .event-main > details > summary').click();
    assert.equal(await failed.getByText('Attempt ID',{exact:true}).count(),0);
    assert.equal(await failed.locator('dt').filter({hasText:/^Port ID$/}).locator('..').locator('dd').textContent(),'808');
    const legacy=page.locator('#event-history [data-event-id="900000"]');await legacy.locator(':scope > .event-main > details > summary').click();
    assert.equal(await legacy.locator('dt').filter({hasText:/^Port ID$/}).locator('..').locator('dd').textContent(),String((await state()).ports[sharedPort].if_index)+' (current)');

    await failed.getByRole('button',{name:'View client on port',exact:true}).click();
    assert.equal(await page.locator('.port.selected').getAttribute('data-id'),sharedPort);
    await page.locator('nav button[data-id=events]').click();await page.locator('#event-text').fill('RADIUS accounting');
    for(const id of [900002,900003])await page.locator(`#event-history [data-event-id="${id}"]`).getByText('RADIUS accounting',{exact:true}).waitFor();
    assert.equal(await page.locator('#event-history .event-row').count(),2,'Distinct accounting records must not group');
    await page.locator('#event-category').selectOption('Switching');await page.locator('#event-text').fill('MAC address aged out');await page.locator('#event-subject').fill(macC);
    const group=page.locator('#event-history > .event-list > [data-event-id="900005"]');await group.getByText('MAC address aged out × 2',{exact:true}).waitFor();
    await page.locator('#event-history [data-event-id="900006"]').getByText('MAC address aged out',{exact:true}).waitFor();
    await group.locator(':scope > .event-main > details > summary').click();await group.getByText('2 original events · 00:00:02.000–00:00:02.100',{exact:true}).click();
    assert.deepEqual(await group.locator('.event-row').evaluateAll(rows=>rows.map(r=>+r.dataset.eventId)),[900005,900004]);
    await page.locator('#event-group').uncheck();assert.equal(await page.locator('#event-history .event-row').count(),3);
    await page.locator('#event-group').check();await page.locator('#event-category').selectOption('System');await page.locator('#event-text').fill('dynamic settings');await page.locator('#event-subject').fill('');
    const settingsRow=page.locator('#event-history [data-event-id="900007"]');await settingsRow.locator('summary').click();
    assert.equal(await settingsRow.getAttribute('data-category'),'System');assert.equal((await settingsRow.textContent()).includes('private-marker-not-for-history'),false);
    await page.locator('#event-text').fill('Switch booted');await page.locator('#event-history [data-event-id="900008"]').getByText('Timeline reset',{exact:true}).waitFor();
    await page.locator('#event-text').fill('');
    await page.locator('#event-category').selectOption('SNMP');await page.locator('#event-subject').fill('[2001:db8::8]:162');
    const destination=page.locator('#event-history [data-event-id="900010"]');await destination.locator('summary').click();
    assert.equal(await destination.locator('dt').filter({hasText:/^Destination ID$/}).locator('..').locator('dd').textContent(),'[2001:db8::8]:162');assert.equal((await destination.textContent()).includes('deleted-target-uuid'),false);
    await page.locator('#event-subject').fill('unresolved-target-uuid');const unknown=page.locator('#event-history [data-event-id="900012"]');await unknown.locator('summary').click();
    assert.equal(await unknown.locator('dt').filter({hasText:/^Destination ID$/}).locator('..').locator('dd').textContent(),'Destination unavailable');assert.equal((await unknown.textContent()).includes('unresolved-target-uuid'),false);
    await page.locator('#event-category').selectOption('System');await page.locator('#event-subject').fill('CA <label>');const material=page.locator('#event-history [data-event-id="900011"]');await material.locator('summary').click();
    assert.equal(await material.locator('dt').filter({hasText:/^Record ID$/}).locator('..').locator('dd').textContent(),'CA <label>');assert.equal(await material.locator('label').count(),0);assert.equal((await material.textContent()).includes('deleted-material-uuid'),false);
    await page.locator('#event-category').selectOption('Connectivity');await page.locator('#event-text').fill('');await page.locator('#event-subject').fill('deleted-history-endpoint');
    const deleted=page.locator('#event-history [data-event-id="900009"]');await deleted.locator('summary').click();
    assert.ok((await deleted.textContent()).includes('Not recorded →'));assert.ok((await deleted.textContent()).includes('Endpoint removed'));assert.equal((await deleted.textContent()).includes('deleted-history-endpoint'),false);
    assert.equal(await deleted.getByRole('button',{name:'View endpoint',exact:true}).count(),0);
    assert.equal(await deleted.getByText('Previous port ID',{exact:true}).count(),0);
    historyRollover=true;await page.locator('#event-history .event-retention').waitFor();
    assert.equal(await page.locator('#event-follow').isChecked(),false);assert.equal(await deleted.locator('.event-disclosure').evaluate(el=>el.open),true);
    assert.equal(mutations.length,historyWrites,'History controls must not mutate simulation or configuration');
    console.log('Event presentation passed: five categories, accounting in Access/configuration in System, separate unknown attempts/distinct records, reversible adjacent repeats, safe details, recorded-ID navigation, reset markers and retained-window loss without writes.');
  }finally{await page.unroute(statusURL,displayRadius);await page.unroute(eventsURL,displayHistory);}
  await page.reload();await page.locator(`button[data-action=select-port][data-id="${sharedPort}"]`).click();
  await openPort();await page.locator('dialog [name=auth_control]').selectOption('force-authorized');await savePort();
  radiusState=await state();assert.equal(radiusState.authentication_sessions.length,0);assert.equal(radiusState.ports[sharedPort].operational_up,carrier);
  assert.equal(radiusState.radius.accounting.targets.length,0);assert.equal(radiusState.radius.dynamic_authorization.senders.length,0);
  assert.equal(radiusState.radius.servers.length,1);assert.equal(radiusState.radius.servers[0].enabled,false);
  const radiusText=JSON.stringify(radiusState);for(const privateValue of ['synthetic-browser-radius-secret','synthetic-browser-peap-password','synthetic-browser-accounting-secret','synthetic-browser-das-secret','BEGIN CERTIFICATE'])assert.equal(radiusText.includes(privateValue),false);
  await page.locator('nav button[data-id=certificates]').click();
  console.log('RADIUS browser passed: independent disabled destinations, captured retry policy, sparse secrets, copied profiles/templates, unchanged carrier/colors, selected-port successful/pending/failed presentation, escaped unmerged authentication history, safe on-demand attributes, focus/disclosure/scroll refresh and mobile. Presentation samples do not authorize backend sessions.');
  // Import and PEM reads share the opening form's revision/lifetime boundary.
  // Canceled and replaced are distinct: neither may dispatch an import, while
  // an open stale form must dispatch its own revision and keep the real 409.
  const importURL=new URL('/api/v1/scenarios/import',fixtureURL).href;
  const importScenario=await (await page.request.get(new URL('/api/v1/scenarios/export',fixtureURL).href)).json();
  for(const outcome of ['canceled','replaced','stale']){
    await clockRefresh();
    await page.locator('button[data-action=import]').click();
    await page.locator('dialog [name=file]').setInputFiles({name:'deferred-scenario.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(importScenario))});
    const opened=await state(),beforeImport=mutations.length;
    await page.evaluate(()=>{
      const selected=document.querySelector('dialog [name=file]').files[0],read=File.prototype.text;
      window.restoreImportRead=()=>{File.prototype.text=read;delete window.restoreImportRead;delete window.releaseImportRead;};
      File.prototype.text=function(){return this===selected?new Promise(resolve=>{window.releaseImportRead=()=>read.call(this).then(resolve);}):read.call(this);};
    });
    await page.getByRole('button',{name:'Apply scenario',exact:true}).click();
    await page.waitForFunction(()=>!!window.releaseImportRead);
    if(outcome!=='stale')await page.getByRole('button',{name:'Cancel',exact:true}).click();
    if(outcome!=='canceled'){
      assert.equal((await page.request.post(new URL('/api/v1/clock/pause',fixtureURL).href,{headers:{'X-CSRF-Token':auth.csrf_token},data:{expected_configuration_revision:opened.configuration_revision}})).status(),200);
      if(outcome==='replaced'){
        await clockRefresh();
        await certCard.getByRole('button',{name:'Add CA certificate',exact:true}).click();
        await page.getByLabel('Label',{exact:true}).fill('Replacement import draft');
      }
    }
    const beforeRelease=await state(),toastBeforeRelease=await page.locator('#toast').textContent();
    const staleImport=outcome==='stale'?page.waitForResponse(r=>r.url()===importURL&&r.request().method()==='POST'):null;
    await page.evaluate(async()=>{await window.releaseImportRead();window.restoreImportRead();});
    if(staleImport){
      const response=await staleImport;
      assert.equal(response.status(),409);
      assert.equal(response.request().postDataJSON().expected_configuration_revision,opened.configuration_revision);
      await page.locator('dialog .form-error').filter({hasText:'Configuration changed while editing'}).waitFor();
      assert.equal(await page.locator('dialog [name=file]').evaluate(input=>input.files[0].name),'deferred-scenario.json');
    }else{
      await page.waitForTimeout(80);
      assert.equal(mutations.length,beforeImport,'Retired import must not dispatch');
      assert.equal(await page.locator('#toast').textContent(),toastBeforeRelease);
      if(outcome==='replaced'){
        assert.equal(await page.getByLabel('Label',{exact:true}).inputValue(),'Replacement import draft');
        assert.equal(await page.locator('dialog .form-error').textContent(),'');
      }else{
        assert.equal(await page.locator('dialog[open]').count(),0);
        assert.equal(await page.locator('dialog').textContent(),'');
      }
    }
    const afterRelease=await state();
    for(const key of ['configuration_revision','switch','vlans','endpoints','attachments','radius'])assert.deepEqual(afterRelease[key],beforeRelease[key],key);
    if(outcome!=='canceled')await page.getByRole('button',{name:'Cancel',exact:true}).click();
  }
  await clockRefresh(); // Leave the final stale branch at the same fresh-state boundary.
  console.log('Deferred import browser passed: canceled/replaced reads never dispatch or disturb replacement; open stale read sends its opening revision and retains the server rejection.');
  // Explicit startup save is global; lab saves never save dirty switch policy.
  assert.equal(await page.getByRole('button',{name:'Save configuration',exact:true}).count(),1);
  const saveConfiguration=async()=>{
    const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/switch/save'&&r.request().method()==='POST');
    await page.getByRole('button',{name:'Save configuration',exact:true}).click();
    assert.equal((await response).status(),200);
    await page.locator('#configuration-status').getByText('Saved',{exact:true}).waitFor();
    assert.equal(await page.getByRole('button',{name:'Save configuration',exact:true}).count(),0);
    assert.equal((await state()).configuration_status.unsaved,false);
  };
  const deniedSaveState=await state();
  assert.equal((await page.request.post(new URL('/api/v1/switch/save',fixtureURL).href,{data:{expected_configuration_revision:deniedSaveState.configuration_revision}})).status(),403);
  assert.deepEqual((await state()).configuration_status,deniedSaveState.configuration_status);
  await saveConfiguration();
  await page.locator('nav button[data-id=vlans]').click();
  await page.getByRole('button',{name:'Add VLAN',exact:true}).click();
  await page.getByLabel('VLAN ID',{exact:true}).fill('3099');await page.getByLabel('Name',{exact:true}).fill('Saved browser VLAN');
  await page.getByRole('button',{name:'Apply',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});
  await page.locator('#configuration-status').getByText('Unsaved changes',{exact:true}).waitFor();
  const beforeSave=await state(),saveRoute=u=>u.pathname==='/api/v1/switch/save';
  await page.route(saveRoute,async route=>{
    const body=route.request().postDataJSON();body.expected_configuration_revision=beforeSave.configuration_revision-1;
    await route.continue({postData:JSON.stringify(body)});
  });
  try{
    const denied=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/switch/save'&&r.request().method()==='POST');
    await page.getByRole('button',{name:'Save configuration',exact:true}).click();assert.equal((await denied).status(),409);
    await page.locator('#toast').getByText('Configuration changed while editing; reload and retry',{exact:true}).waitFor();
    assert.deepEqual((await state()).configuration_status,beforeSave.configuration_status);
  }finally{await page.unroute(saveRoute);}
  await page.getByRole('button',{name:'Save configuration',exact:true}).focus();
  await clockRefresh();
  assert.equal(await page.locator('#save-configuration').evaluate(el=>el===document.activeElement),true);
  await saveConfiguration();
  const savedStartup=await state();
  await page.locator('button[data-action=edit-vlan][data-id="3099"]').click();
  await page.getByLabel('Name',{exact:true}).fill('Unsaved browser VLAN');await page.getByRole('button',{name:'Apply',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});
  await page.locator('nav button[data-id=endpoints]').click();
  await page.locator(`button[data-action=edit-endpoint][data-id="${endpoint.id}"]`).click();
  await page.getByLabel('Display name',{exact:true}).fill('Durable browser endpoint');
  await page.getByRole('button',{name:'Save endpoint',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});
  const dirtyLab=await state();assert.equal(dirtyLab.configuration_status.unsaved,true);
  assert.equal(dirtyLab.configuration_status.startup_revision,savedStartup.configuration_status.startup_revision);
  await page.locator('nav button[data-id=settings]').click();await page.locator('button[data-action=reboot]').click();
  await page.locator('dialog').getByText(/Discard unsaved switch settings/).waitFor();
  const bootResponse=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/switch/reboot'&&r.request().method()==='POST');
  await page.locator('dialog').getByRole('button',{name:'Reboot switch',exact:true}).click();assert.equal((await bootResponse).status(),200);await page.locator('dialog[open]').waitFor({state:'hidden'});
  const booted=await state();assert.equal(booted.vlans['3099'].name,'Saved browser VLAN');
  assert.equal(booted.endpoints[endpoint.id].name,'Durable browser endpoint');assert.deepEqual(booted.attachments,dirtyLab.attachments);
  assert.equal(booted.simulation_ms,0);assert.equal(booted.configuration_status.unsaved,false);
  assert.ok(booted.configuration_revision>dirtyLab.configuration_revision);assert.ok(booted.revision>dirtyLab.revision);
  assert.equal((await (await page.request.get(new URL('/api/v1/auth/status',fixtureURL).href)).json()).authenticated,true);
  await page.locator('nav button[data-id=radius]').click();
  console.log('Running/startup browser passed: one global revision-checked Save, Apply versus durable lab Save, dirty/focus refresh, real stale rejection, saved restore with physical edits retained and manager login preserved.');
  // Physical inventory is durable; ordinary form mutations own revision and selection.
  await page.locator('nav button[data-id=overview]').click();await clockRefresh();
  const inventoryStart=await state(),inventoryWrites=mutations.length;
  await page.getByRole('button',{name:'Add port',exact:true}).click();
  await page.getByLabel('Name',{exact:true}).fill('Canceled port');
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await detail.getByRole('button',{name:'Configure port',exact:true}).click();
  await page.locator('dialog').getByRole('button',{name:'Delete port',exact:true}).click();
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  assert.equal(mutations.length,inventoryWrites);assert.deepEqual((await state()).ports,inventoryStart.ports);
  const portsURL=new URL('/api/v1/ports',fixtureURL).href;
  await page.getByRole('button',{name:'Add port',exact:true}).click();
  await page.getByLabel('Name',{exact:true}).fill('Browser added port');
  await page.getByLabel('Speed (bps)',{exact:true}).fill('2500000000');await page.getByLabel('MTU',{exact:true}).fill('9000');
  const addResponse=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/ports'&&r.request().method()==='POST');
  await page.locator('dialog').getByRole('button',{name:'Add port',exact:true}).click();
  const addedResponse=await addResponse;assert.equal(addedResponse.status(),200);
  const addedID=(await addedResponse.json()).id;
  await page.locator('dialog[open]').waitFor({state:'hidden'});
  assert.equal(await page.locator('.port.selected').getAttribute('data-id'),addedID);
  const addedInventory=await state(),addedPort=addedInventory.ports[addedID];
  assert.equal(addedResponse.request().postDataJSON().expected_configuration_revision,inventoryStart.configuration_revision);
  assert.equal(addedPort.name,'Browser added port');assert.equal(addedPort.speed,2500000000);assert.equal(addedPort.mtu,9000);
  assert.equal(addedPort.mode,'direct');assert.equal(addedPort.admin_up,true);assert.equal(addedPort.pvid,1);assert.equal(addedPort.authentication.control,'force-authorized');
  assert.deepEqual(addedPort.attachments,[]);
  for(const [id,port] of Object.entries(inventoryStart.ports)){
    assert.equal(addedInventory.ports[id].if_index,port.if_index);assert.equal(addedInventory.ports[id].bridge_port,port.bridge_port);
  }
  assert.ok(addedPort.if_index>Math.max(...Object.values(inventoryStart.ports).map(port=>port.if_index)));
  await attachFromPort(endpoint.id,addedID);
  const attachedInventory=await state();assert.ok(attachedInventory.endpoints[endpoint.id].sources[0].supplicant.has_password);
  await detail.getByRole('button',{name:'Configure port',exact:true}).click();
  await page.locator('dialog').getByRole('button',{name:'Delete port',exact:true}).click();
  await page.locator('dialog').getByText(/Attached endpoints will be disconnected/).waitFor();
  assert.ok((await page.locator('dialog').textContent()).includes(addedPort.name));
  assert.ok((await page.locator('dialog').textContent()).includes('supplicant profiles are kept'));
  // A real concurrent mutation invalidates the confirmation, without deleting anything.
  assert.equal((await page.request.post(new URL('/api/v1/clock/pause',fixtureURL).href,{headers:{'X-CSRF-Token':auth.csrf_token},data:{expected_configuration_revision:attachedInventory.configuration_revision}})).status(),200);
  const stalePortDelete=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/ports/'+addedID&&r.request().method()==='DELETE');
  await page.locator('dialog').getByRole('button',{name:'Delete port',exact:true}).click();
  const rejectedDelete=await stalePortDelete;assert.equal(rejectedDelete.status(),409);
  assert.equal(rejectedDelete.request().postDataJSON().expected_configuration_revision,attachedInventory.configuration_revision);
  await page.locator('dialog .form-error').filter({hasText:'Configuration changed while editing'}).waitFor();
  assert.deepEqual((await state()).ports,attachedInventory.ports);assert.equal((await state()).attachments[endpoint.id],addedID);
  await page.getByRole('button',{name:'Cancel',exact:true}).click();await clockRefresh();
  await detail.getByRole('button',{name:'Configure port',exact:true}).click();
  await page.locator('dialog').getByRole('button',{name:'Delete port',exact:true}).click();
  const deletePortResponse=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/ports/'+addedID&&r.request().method()==='DELETE');
  await page.locator('dialog').getByRole('button',{name:'Delete port',exact:true}).click();assert.equal((await deletePortResponse).status(),200);
  await page.locator('dialog[open]').waitFor({state:'hidden'});
  const deletedInventory=await state();assert.equal(deletedInventory.ports[addedID],undefined);
  assert.equal(deletedInventory.attachments[endpoint.id],undefined);assert.deepEqual(deletedInventory.endpoints,attachedInventory.endpoints);
  assert.equal(await page.locator('.port.selected').getAttribute('data-id'),Object.keys(deletedInventory.ports)[0]);
  for(const [id,port] of Object.entries(inventoryStart.ports)){
    assert.equal(deletedInventory.ports[id].if_index,port.if_index);assert.equal(deletedInventory.ports[id].bridge_port,port.bridge_port);
  }
  await page.locator('nav button[data-id=events]').click();await page.locator('#event-category').selectOption('System');
  await page.locator('#event-subject').fill(addedID);await page.locator('#event-text').fill('Port deleted');await page.locator('#event-follow').check();
  const deletedPortEvent=page.locator('#event-history .event-row').filter({hasText:'Port deleted'});
  await deletedPortEvent.locator(':scope > .event-main > details > summary').click();
  assert.equal(await deletedPortEvent.locator('dt').filter({hasText:/^Port ID$/}).locator('..').locator('dd').textContent(),String(addedPort.if_index));
  assert.equal(await deletedPortEvent.getByRole('button',{name:'View port',exact:true}).count(),0);
  // Fixture reduction leaves the final deletion to the ordinary UI.
  for(const id of Object.keys(deletedInventory.ports).slice(1)){
    assert.equal((await page.request.delete(portsURL+'/'+id,{headers:{'X-CSRF-Token':auth.csrf_token},data:{expected_configuration_revision:(await state()).configuration_revision}})).status(),200);
  }
  await page.locator('nav button[data-id=overview]').click();await clockRefresh();
  assert.equal(await page.locator('.port-grid button').count(),1);
  await detail.getByRole('button',{name:'Configure port',exact:true}).click();
  await page.locator('dialog').getByRole('button',{name:'Delete port',exact:true}).click();
  await page.locator('dialog').getByRole('button',{name:'Delete port',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});
  assert.deepEqual((await state()).ports,{});assert.deepEqual((await state()).attachments,{});
  assert.equal(await page.locator('.port-detail').count(),0);await page.getByText('No ports configured. Add a port to connect endpoints.',{exact:true}).waitFor();
  assert.equal(await page.getByRole('button',{name:'Add port',exact:true}).isEnabled(),true);
  await page.locator('nav button[data-id=endpoints]').click();await page.locator(`button[data-action=attachment][data-id="${endpoint.id}"]`).click();
  await page.locator('dialog').getByText('No ports available. Add a port before connecting an endpoint.',{exact:true}).waitFor();
  assert.equal(await page.locator('dialog').getByRole('button',{name:'Connect endpoint',exact:true}).isEnabled(),false);
  await page.locator('dialog').getByRole('button',{name:'Add port',exact:true}).click();
  assert.equal(await page.getByLabel('Name',{exact:true}).inputValue(),'');
  assert.equal(await page.getByLabel('Speed (bps)',{exact:true}).inputValue(),'1000000000');assert.equal(await page.getByLabel('MTU',{exact:true}).inputValue(),'1500');
  const restoreResponse=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/ports'&&r.request().method()==='POST');
  await page.locator('dialog').getByRole('button',{name:'Add port',exact:true}).click();assert.equal((await restoreResponse).status(),200);
  const restoredID=(await (await restoreResponse).json()).id;
  await page.locator('dialog[open]').waitFor({state:'hidden'});
  assert.equal(await page.locator('.port.selected').getAttribute('data-id'),restoredID);
  const restoredInventory=await state(),restoredPort=restoredInventory.ports[restoredID];
  assert.equal(restoredPort.name,`Ethernet${restoredPort.bridge_port}`);assert.ok(restoredPort.if_index>addedPort.if_index);
  assert.deepEqual(restoredInventory.attachments,{},'Add port must not imply endpoint connection');
  assert.deepEqual(restoredInventory.endpoints,attachedInventory.endpoints);
  await page.locator('nav button[data-id=settings]').click();await page.locator('button[data-action=reboot]').click();
  await page.locator('dialog').getByRole('button',{name:'Reboot switch',exact:true}).click();await page.locator('dialog[open]').waitFor({state:'hidden'});
  const inventoryBooted=await state();assert.deepEqual(Object.keys(inventoryBooted.ports),[restoredID]);
  assert.deepEqual(inventoryBooted.endpoints,restoredInventory.endpoints);assert.deepEqual(inventoryBooted.attachments,{});
  await page.locator('nav button[data-id=overview]').click();await attachFromPort(endpoint.id,restoredID);
  assert.equal((await state()).attachments[endpoint.id],restoredID);
  await page.setViewportSize({width:390,height:844});
  const inventoryBounds=await page.locator('.port-card button[data-action=new-port],.port-heading button').evaluateAll(controls=>controls.map(control=>{const box=control.getBoundingClientRect();return {x:box.x,width:box.width,height:box.height,visible:getComputedStyle(control).visibility==='visible'};}));
  console.log('Port inventory mobile bounds:',JSON.stringify(inventoryBounds));
  if(inventoryBounds.some(box=>!box.visible||box.width<=0||box.height<=0||box.x<0||box.x+box.width>390))console.log('Port inventory layout:',await page.evaluate(()=>({innerWidth,scrollX,scrollWidth:document.documentElement.scrollWidth,rects:[...document.querySelectorAll('.sidebar,main,.port-heading')].map(el=>({selector:el.className||el.tagName,rect:el.getBoundingClientRect().toJSON()}))})));
  assert.equal(inventoryBounds.length,4);for(const box of inventoryBounds)assert.ok(box.visible&&box.width>0&&box.height>0&&box.x>=0&&box.x+box.width<=390);
  await screenshot('port-inventory-mobile.png');await page.setViewportSize({width:1440,height:1100});
  await page.locator('nav button[data-id=radius]').click();
  console.log('Port inventory browser passed: canceled/stale confirmations, create-and-select, physical deletion/disconnection with copied profiles retained, recorded historical identity, zero-port Add/disabled Connect, fresh indexes, durable reboot and normal reconnection.');
  const final=await state();assert.equal(final.snmp.enabled,false);assert.equal(final.switch.identity.sys_object_id,null);
  await page.waitForFunction(()=>!document.querySelector('#toast').classList.contains('show'));
  await screenshot('settings.png');
  await page.setViewportSize({width:390,height:844});
  for(const destination of ['snmp','radius','certificates','settings']){
    await page.locator(`nav button[data-id=${destination}]`).click();
    assert.equal(await page.locator(`nav button[data-id=${destination}]`).getAttribute('aria-current'),'page');
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    if(destination==='radius'){
      for(const body of await radiusCard.locator(':scope > .card > .detail-body').all())assert.equal(await body.isVisible(),true);
      // Sample one rendered tree: periodic refresh can detach a control between
      // the locator query and a later boundingBox protocol call.
      const controlBounds=await radiusCard.locator('.card-head button,#radius-servers button').evaluateAll(controls=>controls.map(control=>{const box=control.getBoundingClientRect();return {x:box.x,width:box.width,height:box.height,visible:getComputedStyle(control).visibility==='visible'};}));
      assert.ok(controlBounds.length>0);
      for(const box of controlBounds)assert.ok(box.visible&&box.width>0&&box.height>0&&box.x>=0&&box.x+box.width<=390);
      await screenshot('radius-mobile.png');
    }
    if(destination==='certificates'){
      for(const body of await certCard.locator(':scope > .card > .detail-body').all())assert.equal(await body.isVisible(),true);
      const controlBounds=await certCard.locator('.card-head button').evaluateAll(controls=>controls.map(control=>{const box=control.getBoundingClientRect();return {x:box.x,width:box.width,height:box.height,visible:getComputedStyle(control).visibility==='visible'};}));
      assert.ok(controlBounds.length>0);
      for(const box of controlBounds)assert.ok(box.visible&&box.width>0&&box.height>0&&box.x>=0&&box.x+box.width<=390);
      await screenshot('certificates-mobile.png');
    }
  }
  await page.locator('nav button[data-id=overview]').click();
  assert.equal(await isOpen(),false);
  await simulationSummary.focus();await page.keyboard.press('Space');
  assert.equal(await isOpen(),true);
  const panel=await page.locator('.simulation-panel').boundingBox();
  assert.ok(panel&&panel.x>=0&&panel.x+panel.width<=390&&panel.y>=0&&panel.y+panel.height<=844);
  await page.getByRole('button',{name:'+1s',exact:true}).waitFor();
  await page.getByRole('button',{name:'Advance simulation',exact:true}).waitFor();
  const mobileBefore=await state();
  await page.getByRole('button',{name:'+1s',exact:true}).click();
  await page.waitForFunction(async before=>(await (await fetch('/api/v1/state')).json()).simulation_ms===before+1000,mobileBefore.simulation_ms);
  await page.keyboard.press('Escape');assert.equal(await isOpen(),false);
  await screenshot('mobile.png');
  if(errors.length)throw new Error(errors.join('\n'));
  if(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth))throw new Error('Mobile page overflows viewport');
  console.log('Browser smoke passed: setup, pause, endpoint creation, attachment, learning, port edit, settings, mobile layout; no page errors.');
  await page.setViewportSize({width:1440,height:1100});
  await page.getByRole('button',{name:'Sign out',exact:true}).click();
  await page.getByRole('heading',{name:'Sign in',exact:true}).waitFor();
  assert.equal(await page.locator('[name=setup_token]').count(),0);
  assert.equal((await page.request.post(new URL('/api/v1/auth/setup',page.url()).href,{data:{password:'not-a-reset'}})).status(),409);
  await page.getByLabel('Administrator password').fill(process.env.SWITCHLAB_TEST_PASSWORD);
  await page.getByRole('button',{name:'Sign in'}).click();
  await page.getByRole('heading',{name:'Switch overview',exact:true}).waitFor();
  console.log('Credential browser checks passed: optional filters, version-only fields and payloads, blank-secret edits, protocol changes, short-password login and setup closure.');
  await require('./browser/refresh-order.cjs')({page});
  await require('./browser/management.cjs')({page,browser,fixtureURL,password:process.env.SWITCHLAB_TEST_PASSWORD});
  await require('./browser/quick-setup.cjs')({page});
  await require('./browser/topology.cjs')({page,screenshot});
  await require('./browser/ux-polish.cjs')({page,screenshot});
  await require('./browser/csr.cjs')({page,screenshot});
  assert.deepEqual(api429s,[],`Unexpected non-auth HTTP 429 rate-limit responses: ${JSON.stringify(api429s)}`);
  console.log(`Total browser /api/ requests: ${apiRequestCount} (0 non-auth 429s)`);
  if(errors.length)throw new Error(errors.join('\n'));
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exit(1);});

