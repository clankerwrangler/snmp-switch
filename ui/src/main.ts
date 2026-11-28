import './style.css';

type PortAuthentication = {control:'force-authorized'|'auto'|'force-unauthorized';method:string;host_mode:string;fallback_no_supplicant:boolean;fallback_reject:boolean};
type AuthSession = {id:string;port_id:string;mac:string;method:string;vid:number;source:string;started_ms:number;last_activity_ms:number|null;in_packets:number;in_octets:number;lease_deadline_ms:number|null;idle_deadline_ms:number|null;reauthentication_deadline_ms:number|null};
type AccessResponse = {nas_code:number;attributes:{name:string;status:'absent'|'present'|'invalid';value?:number}[];omitted:{name:string;count:number}[]};
type AuthClient = {port_id:string;mac:string;status:string;reason?:string;method?:string;session_id?:string;response?:AccessResponse|null};
type Source = {id?:string;mac:string;tag:number|'untagged';initial_delay_ms:number;interval_ms:number;octets:number;supplicant?:any};
type Endpoint = {id:string;name:string;active:boolean;sources:Source[];metadata:Record<string,string>};
type Port = {authentication:PortAuthentication;id:string;name:string;alias:string;bridge_port:number;if_index:number;admin_up:boolean;mode:string;shared_partner:boolean;forced_down:boolean;speed:number;mtu:number;pvid:number;admitted:number[];untagged:number[];forbidden:number[];link_notifications:boolean;carrier:boolean;operational_up:boolean;attachments:string[];learned_count:number;counters:Record<string,number>};
type AdvanceOperation = {id:string;status:string;start_ms:number;target_ms:number;reached_ms:number;waiting_reason:string|null};
type State = {configuration_status:{unsaved:boolean;startup_revision:number};radius:any;advance:AdvanceOperation|null;authentication_sessions:AuthSession[];authentication_clients:AuthClient[];revision:number;configuration_revision:number;simulation_ms:number;uptime:number;paused:boolean;ports:Record<string,Port>;endpoints:Record<string,Endpoint>;vlans:Record<string,{vid:number;name:string;fdb_id:number}>;attachments:Record<string,string>;fdb:any[];switch:any;snmp:any;snmp_status:any;credentials:Record<string,any>;groups:Record<string,any>;targets:Record<string,any>;views:Record<string,any>;counters:any;warning:string|null;fixed_ports:{snmp:number|null;coa:number|null}};
type ManagementAuth = {authenticated:boolean;setup_required?:boolean;csrf_token:string|null;provider:'local-admin'|'local-viewer'|null;role:'admin'|'viewer'|null;permissions:string[];providers?:string[]};
let state:State, csrf='', page='overview', selected='', events:any[]=[], search='', ready=false;
let role:ManagementAuth['role']=null, permissions=new Set<string>(), sessionEpoch=0;
let quickSetupCredential:string|undefined;
const can=(permission:string)=>ready&&permissions.has(permission);
const readActions=new Set(['nav','select-port','event-port','event-client','event-endpoint','event-latest','event-next','event-previous']);
const simulationActions=new Set(['pause','resume','advance1','advance','cancel-advance']);
function actionAllowed(action:string){return action==='logout'?ready:can(action==='export'?'scenario:export':readActions.has(action)?'state:read':action==='viewer-access'?'security:write':simulationActions.has(action)?'simulation:write':'configuration:write');}
function clearSession(){ready=false;csrf='';role=null;permissions.clear();sessionEpoch++;quickSetupCredential=undefined;dismissForm();app.replaceChildren();}
function acceptSession(auth:ManagementAuth){
  const changed=csrf!==auth.csrf_token||role!==auth.role||JSON.stringify([...permissions])!==JSON.stringify(auth.permissions);
  if(changed){clearSession();csrf=auth.csrf_token??'';role=auth.role;permissions=new Set(auth.permissions);}
  ready=auth.authenticated;
}

const disconnecting=new Set<string>();
const app=document.querySelector<HTMLDivElement>('#app')!;
const dialog=document.querySelector<HTMLDialogElement>('#dialog')!;
const esc=(s:unknown)=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]!));
const values=<T>(o:Record<string,T>)=>Object.values(o);
const destinationLabel=(t:any)=>`${t.address.includes(':')?'['+t.address+']':t.address}:${t.port}`;
const duration=(ms:number)=>`${Math.floor(ms/3600000).toString().padStart(2,'0')}:${Math.floor(ms/60000%60).toString().padStart(2,'0')}:${Math.floor(ms/1000%60).toString().padStart(2,'0')}`;
const pill=(label:string,style='')=>`<span class="pill ${style}">${esc(label)}</span>`;
const button=(label:string,action:string,id='',style='')=>!actionAllowed(action)?'':`<button id="control-${esc(action)}-${esc(id||'new')}" class="${style}" data-action="${action}" data-id="${esc(id)}">${label}</button>`;
const input=(label:string,name:string,value:unknown='',type='text',extra='')=>`<label>${label}<input name="${name}" type="${type}" value="${esc(value)}" ${extra}></label>`;
const check=(label:string,name:string,value:boolean)=>`<label class="check"><input name="${name}" type="checkbox" ${value?'checked':''}>${label}</label>`;
const select=(label:string,name:string,options:string)=>`<label>${label}<select name="${name}">${options}</select></label>`;
const opt=(value:unknown,label:unknown,chosen=false)=>`<option value="${esc(value)}" ${chosen?'selected':''}>${esc(label)}</option>`;
const blank=(title:string,detail:string,action='')=>`<div class="empty"><div class="empty-icon">⌁</div><h3>${title}</h3><p>${detail}</p>${action}</div>`;

async function api(path:string,method='GET',data?:unknown){
  if(method!=='GET'&&!path.startsWith('/auth/')){
    const permission=path.startsWith('/management/')?'security:write':path.startsWith('/clock/')?'simulation:write':'configuration:write';
    if(!can(permission))throw Error('Your session does not allow this change.');
  }
  const epoch=sessionEpoch,response=await fetch('/api/v1'+path,{method,credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:data===undefined?undefined:JSON.stringify(data)});
  const json=await response.json();
  if(!response.ok){
    if(response.status===401&&epoch===sessionEpoch&&!path.startsWith('/auth/'))recoverAuthentication();
    if(response.status===409&&path==='/management/viewer')throw Error('Viewer access changed. Close and reopen this dialog, then try again.');
    throw Error(typeof json.detail==='string'?json.detail:JSON.stringify(json.detail));
  }
  return json;
}
function toast(message:string,error=false){const el=document.querySelector<HTMLDivElement>('#toast')!;el.textContent=message;el.className=error?'show error':'show';setTimeout(()=>el.className='',4500);}
// Polls, writes and dialog closes all refresh, and their reads can finish in any order.
// Show a read only if no read that started later has been shown: an older read must
// never replace state shown after a change.
let refreshStarted=0,refreshShown=0;
async function refresh(){
  const epoch=sessionEpoch,started=++refreshStarted,next=await api('/state'),history=await api('/events?limit=2000');
  if(!ready||epoch!==sessionEpoch||started<refreshShown)return;
  refreshShown=started;state=next;events=history.events;render();
}
async function write(path:string,method:string,data:any={},revision?:number){
  const current=revision??state.configuration_revision;
  const result=await api(path,method,{...data,expected_configuration_revision:current});
  await refresh();return result;
}
function dismissForm(){const f=dialog.querySelector('form');dialog.close();f?.reset();dialog.replaceChildren();}
type FormCommit=(path:string,method:string,data?:any,expectedRevision?:number)=>Promise<any>;
function form(title:string,content:string,save:(f:HTMLFormElement,commit:FormCommit,submitter:HTMLElement|null)=>Promise<void|string>,label='Apply',revision=state.configuration_revision){
  if(!can('configuration:write')&&!can('simulation:write')&&!can('security:write'))throw Error('Your session does not allow this change.');
  const epoch=sessionEpoch;
  dialog.innerHTML=`<form><div class="dialog-head"><div class="eyebrow">SWITCH LAB</div><h2>${title}</h2><button type="button" class="close" aria-label="Close dialog">×</button></div><div class="dialog-body">${content}</div><p class="form-error" role="alert"></p><footer><button type="button" class="cancel">Cancel</button><button class="primary" type="submit">${label}</button></footer></form>`;
  dialog.querySelector('.close')!.addEventListener('click',dismissForm);dialog.querySelector('.cancel')!.addEventListener('click',dismissForm);dialog.oncancel=e=>{e.preventDefault();dismissForm();};
  dialog.querySelector('form')!.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget as HTMLFormElement;const submits=[...f.querySelectorAll<HTMLButtonElement>('[type=submit]')];if(submits.some(button=>button.disabled))return;submits.forEach(button=>button.disabled=true);
    const current=()=>ready&&epoch===sessionEpoch&&dialog.open&&dialog.contains(f);
    const commit:FormCommit=async(path,method,data,expectedRevision=revision)=>{if(current()){const result=await write(path,method,data,expectedRevision);if(current())return result;}};
    try{if(!current())return;const message=await save(f,commit,e.submitter);if(current()){dismissForm();render();toast(message??(label.startsWith('Save')?'Changes saved':'Changes applied'));}}catch(err){if(current())f.querySelector('.form-error')!.textContent=(err as Error).message;}finally{submits.forEach(button=>button.disabled=false);}};
  const currentForm=dialog.querySelector('form')!;dialog.addEventListener('close',()=>{if(!dialog.open&&dialog.contains(currentForm)){currentForm.reset();dialog.replaceChildren();}},{once:true});dialog.showModal();
}
const data=(f:HTMLFormElement)=>Object.fromEntries(new FormData(f));

let authentication:Promise<void>|undefined;
function authenticate(forceSignIn=false){
  if(!authentication)authentication=showAuthentication(forceSignIn).finally(()=>authentication=undefined);
  return authentication;
}
function recoverAuthentication(){
  clearSession();const epoch=sessionEpoch;
  // A failed initial refresh still owns the authentication promise. Let it settle
  // before showing sign-in; do not recursively retry an authenticated state read.
  void Promise.resolve(authentication).catch(()=>{}).then(()=>{
    if(!ready&&epoch===sessionEpoch)return authenticate(true);
  }).catch(e=>toast(e.message,true));
}
async function showAuthentication(forceSignIn=false){
  const epoch=sessionEpoch,auth:ManagementAuth=await api('/auth/status');
  if(epoch!==sessionEpoch)return;
  if(auth.authenticated&&!forceSignIn){acceptSession(auth);await refresh();return;}
  clearSession();
  app.innerHTML=`<div class="auth-shell"><div class="auth-art"><div class="brand">▦ <strong>switch<span>lab</span></strong></div><div><h1>Switch Lab</h1><div class="art-ports">${Array.from({length:24},(_,i)=>`<i class="${i%3===0?'on':''}"></i>`).join('')}</div></div><small>VENDOR-NEUTRAL · NO PACKET FORWARDING</small></div><div class="auth-form"><div class="eyebrow">${auth.setup_required?'FIRST-RUN SETUP':'LOCAL ACCESS'}</div><h2>${auth.setup_required?'Create administrator':'Sign in'}</h2><form>${auth.setup_required?'':select('Account','provider',opt('local-admin','Local administrator',true)+(auth.providers?.includes('local-viewer')?opt('local-viewer','Local viewer'):''))}<div id="login-password">${input('Administrator password','password','','password',`required maxlength="1024" autocomplete="${auth.setup_required?'new-password':'current-password'}"`)}</div><p class="form-error" role="alert"></p><button class="primary" type="submit">${auth.setup_required?'Create administrator':'Sign in'} <span>→</span></button></form></div></div>`;
  const f=app.querySelector('form')!,provider=f.querySelector<HTMLSelectElement>('[name=provider]');
  provider?.addEventListener('change',()=>{
    f.querySelector('#login-password')!.innerHTML=input(provider.value==='local-viewer'?'Viewer password':'Administrator password','password','','password','required maxlength="1024" autocomplete="current-password"');
    f.querySelector('.form-error')!.textContent='';
  });
  f.onsubmit=async e=>{
    e.preventDefault();const submit=f.querySelector<HTMLButtonElement>('[type=submit]')!;if(submit.disabled)return;
    const payload=data(f),epoch=sessionEpoch;submit.disabled=true;if(provider)provider.disabled=true;
    try{
      const result:ManagementAuth=await api(auth.setup_required?'/auth/setup':'/auth/login','POST',payload);
      if(!app.contains(f)||epoch!==sessionEpoch)return;
      f.reset();acceptSession({...result,authenticated:true});page='overview';search='';await refresh();
    }catch(err){if(app.contains(f)){f.querySelector<HTMLInputElement>('[name=password]')!.value='';f.querySelector('.form-error')!.textContent=(err as Error).message;}}
    finally{submit.disabled=false;if(provider)provider.disabled=false;}
  };
}

const simulation=()=>document.querySelector<HTMLDetailsElement>('#simulation');
function closeSimulation(focus=false){const el=simulation();if(el?.open){el.open=false;if(focus)el.querySelector<HTMLElement>('summary')!.focus();}}
function render(){
  if(!ready||dialog.open)return;
  const openDetails=[...document.querySelectorAll<HTMLDetailsElement>('.port-detail details[open], #event-history details[open], .event-list details[open]')].map(el=>el.id);
  const disclosure=simulation(),open=disclosure?.open;
  const focus=disclosure?.contains(document.activeElement)||document.activeElement?.closest('#radius-config,.port-detail,nav,.configuration-actions,#event-history,.event-list')?document.activeElement?.id:undefined;
  const position={x:scrollX,y:scrollY};
  const reading=page==='events'&&!historyView.follow?[...document.querySelectorAll<HTMLElement>('#event-history [data-event-id]')].find(el=>el.getBoundingClientRect().bottom>0):undefined;
  const anchor=reading?{id:reading.dataset.eventId,top:reading.getBoundingClientRect().top}:undefined;
  const ports=values(state.ports),eps=values(state.endpoints),up=ports.filter(p=>p.operational_up).length;
  if(!state.ports[selected])selected=ports[0]?.id??'';
  const navigation=[['overview','▦','Switch overview'],['endpoints','◈','Endpoint library'],['vlans','▤','VLANs'],['fdb','≋','MAC address table'],['interfaces','⇄','Interfaces'],['events','◷','Event history'],['snmp','⇆','SNMP'],['radius','◉','RADIUS'],['settings','⚙','Settings']];
  app.innerHTML=`<div class="shell"><aside class="sidebar"><a class="brand" href="/">▦ <strong>switch<span>lab</span></strong></a><div class="workspace"><span class="live-dot"></span><div>${esc(state.switch.name)}<small>Single-switch workspace</small></div></div><div class="nav-label">WORKSPACE</div><nav>${navigation.map(([id,icon,label])=>`<button id="nav-${id}" data-action="nav" data-id="${id}" aria-current="${page===id?'page':'false'}" class="${page===id?'active':''}"><span>${icon}</span>${label}${id==='endpoints'?`<b>${eps.length}</b>`:''}</button>`).join('')}</nav><div class="sidebar-bottom"><div class="session-role">${role==='viewer'?'Local viewer · Read only':'Local administrator'}</div><div class="mini-status">${pill(state.snmp_status.listener_ready?'SNMP online':'SNMP setup',state.snmp_status.listener_ready?'green':'amber')}<p>Generic switch emulator<br>No Ethernet forwarding</p></div>${button('↗ Export scenario','export')}${button('↙ Import scenario','import')}${button('Sign out','logout')}</div></aside><main><header><div class="breadcrumb">Workspace <span>/</span> ${navigation.find(x=>x[0]===page)?.[2]}</div><div class="header-controls"><div class="top-status"><span class="live-dot"></span> API connected <span class="divider"></span> v0.1.0</div><details id="simulation" ${open?'open':''}><summary id="simulation-summary">Simulation</summary><div class="simulation-panel"><div class="simulation-time"><code>${duration(state.simulation_ms)}</code><span>${state.paused?'Paused':'Running'}</span></div><div class="actions"><button id="simulation-toggle" data-action="${state.paused?'resume':'pause'}" ${state.paused&&state.advance?.status==='waiting'?'disabled':''}>${state.paused?'▶ Resume':'Ⅱ Pause'}</button><button id="simulation-second" data-action="advance1" ${state.advance?.status==='waiting'?'disabled':''}>+1s</button><button id="simulation-advance" data-action="advance" ${state.advance?.status==='waiting'?'disabled':''}>Advance…</button></div>${state.advance?.status==='waiting'?`<div class="advance-progress" role="status"><p>Reached ${duration(state.advance.reached_ms)} / ${duration(state.advance.target_ms)}<small>Waiting for ${esc(state.advance.waiting_reason)}</small></p><button id="simulation-cancel" data-action="cancel-advance" data-id="${esc(state.advance.id)}">Cancel remaining advance</button></div>`:''}</div></details></div></header><div class="page"><div class="page-heading"><div><div class="eyebrow">NETWORK SIMULATION</div><h1>${navigation.find(x=>x[0]===page)?.[2]}</h1></div><div class="configuration-actions"><span id="configuration-status" role="status">${state.configuration_status.unsaved?'Unsaved changes':'Saved'}</span><button id="save-configuration" data-action="save-configuration" ${!state.configuration_status.unsaved?'disabled':''}>Save configuration</button></div></div>
  ${!state.switch.identity.sys_object_id?`<div class="notice"><span>◉</span><div><strong>SNMP disabled: configure a system object ID</strong><small>Set a system object ID and enable read or write access.</small></div>${button(can('configuration:write')?'Configure SNMP →':'View SNMP →','nav','snmp','text-button')}</div>`:''}
  ${state.snmp_status.documentation_identity?'<div class="notice warning">Documentation-only identity selected. This example value is not an assigned operational identity.</div>':''}
  ${state.warning?`<div class="notice warning">${esc(state.warning)}</div>`:''}
  ${state.counters.notification_drops||state.counters.learning_discards?`<div class="notice warning">Capacity warning: ${state.counters.notification_drops} notifications dropped; ${state.counters.learning_discards} learning attempts rejected.</div>`:''}
  ${page==='overview'?overview(ports,eps,up):page==='endpoints'?endpoints():page==='vlans'?vlans():page==='fdb'?fdb():page==='interfaces'?interfaces():page==='events'?eventHistory():page==='snmp'?snmpSettings():page==='radius'?radiusSettings():generalSettings()}
  <div class="page-foot"><span><span class="live-dot"></span> State revision ${state.revision}</span><span>Management uptime ${duration(state.uptime*10)}</span></div></div></main></div>`;
  // Literal controls and helper-created controls share the same permission owner.
  for(const control of app.querySelectorAll<HTMLElement>('[data-action]'))if(!actionAllowed(control.dataset.action!))control.remove();
  for(const id of openDetails){const el=document.getElementById(id) as HTMLDetailsElement|null;if(el)el.open=true;}
  if(focus)document.getElementById(focus)?.focus({preventScroll:true});
  const row=anchor?document.querySelector<HTMLElement>(`#event-history [data-event-id="${anchor.id}"]`):undefined;
  window.scrollTo(position.x,row?position.y+row.getBoundingClientRect().top-anchor!.top:position.y);
}
function overview(ports:Port[],eps:Endpoint[],up:number){const p=state.ports[selected];return `<div class="stats">${[['PORTS UP',`${up}`,`of ${ports.length} configured ports`],['ATTACHED ENDPOINTS',`${Object.keys(state.attachments).length}`,`${eps.length} saved in library`],['LEARNED MAC ADDRESSES',`${state.fdb.length}`,`capacity ${state.switch.fdb_limit.toLocaleString()}`],['CONFIGURED VLANS',`${Object.keys(state.vlans).length}`,`BRIDGE-MIB: VLAN ${state.switch.legacy_vlan}`]].map(([label,v,detail])=>`<div class="stat"><label>${label}</label><strong>${v}</strong><small>${detail}</small></div>`).join('')}</div><div class="overview-columns"><section class="card port-card"><div class="card-head"><div><h2>Port map</h2><p>${ports.length} × configured Ethernet ports</p></div><div class="actions"><span class="legend"><i></i> Up <i class="down"></i> Down</span>${button('+ Add port','new-port')}</div></div><div class="switch-chassis"><div class="chassis-label"><b>${esc(state.switch.name)}</b><span>BRIDGE ${esc(state.switch.base_mac)}</span></div><div class="port-grid">${ports.map(p=>`<button aria-label="Port ${p.bridge_port}, ${p.operational_up?'up':'down'}" data-action="select-port" data-id="${p.id}" class="port ${p.operational_up?'up':''} ${p.forced_down?'fault':''} ${selected===p.id?'selected':''}"><span class="port-number">${String(p.bridge_port).padStart(2,'0')}</span><div class="jack"><i></i><b></b></div><small>${p.mode==='shared'?'SHARED':'DIRECT'}</small></button>`).join('')}</div>${ports.length?'':'<p class="muted">No ports configured. Add a port to connect endpoints.</p>'}<div class="chassis-foot"><span>● SYSTEM</span><span>MANAGEMENT SIMULATION</span><span>${state.paused?'Ⅱ PAUSED':'● RUNNING'}</span></div></div></section>${p?portDetails(p):''}<section class="card"><div class="card-head compact"><h2>Recent activity</h2>${button('View history →','nav','events','text-button')}</div>${events.length?eventTable(events.slice(-4).reverse()):blank('No recent activity','Add an endpoint and attach it to a port.')}</section></div>`;}
function portDetails(p:Port){const fact=(label:string,value:unknown)=>`<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;return `<section class="card port-detail" aria-label="Selected port details"><div class="card-head port-heading"><div><div class="eyebrow">PORT ${String(p.bridge_port).padStart(2,'0')}</div><h2>${esc(p.name)}</h2><div class="port-meta">ifIndex ${p.if_index} · ${p.speed/1e9} Gbit/s · ${p.learned_count} learned MAC address${p.learned_count===1?'':'es'}</div></div><div class="actions">${pill(p.operational_up?'Link up':'Link down',p.operational_up?'green':'')}${button('Configure port','edit-port',p.id)}${button('Delete port','delete-port',p.id,'danger')}</div></div><div class="detail-body"><div class="port-properties"><section class="port-fact-group"><h3>Link</h3><dl>${fact('Admin / carrier',`${p.admin_up?'Enabled':'Disabled'} / ${p.carrier?'Present':'Absent'}`)}${fact('Mode',p.mode)}${p.mode==='shared'?fact('Shared link partner',p.shared_partner?'Present':'Absent'):''}${fact('Forced link fault',p.forced_down?'Active':'Off')}</dl></section><section class="port-fact-group"><h3>Configured VLANs</h3><dl>${fact('Port VLAN ID (PVID)',p.pvid)}${fact('Allowed VLANs (configured)',p.admitted.join(', '))}${fact('Untagged VLANs',p.untagged.join(', ')||'—')}${fact('Forbidden VLANs',p.forbidden.join(', ')||'—')}</dl></section></div><section class="port-attachments"><div class="subsection-head"><h3>Attached endpoints <span class="count">${p.attachments.length}</span></h3>${button('+ Attach endpoint','attach-port',p.id)}</div>${p.attachments.map(id=>`<div class="attached"><div><b>${esc(state.endpoints[id].name)}</b><small>${state.endpoints[id].sources.length} traffic source${state.endpoints[id].sources.length===1?'':'s'} · ${state.endpoints[id].active?'Traffic enabled':'Traffic disabled'}</small></div><div>${button('Edit','edit-endpoint',id)}${button('Supplicant profiles','supplicants',id)}<button data-action="detach" data-id="${esc(id)}" aria-label="Disconnect ${esc(state.endpoints[id].name)}" ${disconnecting.has(id)?'disabled':''}>Disconnect</button></div></div>`).join('')||'<p class="muted">No endpoint attached.</p>'}</section><section class="port-authentication">${authenticationDetail(p)}</section></div></section>`;}
function responseAttributes(response:AccessResponse|null){if(!response)return '';return `<p>RADIUS response: ${esc(response.nas_code===2?'Access-Accept':response.nas_code===3?'Access-Reject':String(response.nas_code))}</p><dl class="facts">${response.attributes.map((a:any)=>`<div><dt>${esc(a.name)}</dt><dd>${a.status==='present'?esc(a.value):esc(a.status)}</dd></div>`).join('')}${response.omitted.map((a:any)=>`<div><dt>${esc(a.name)}</dt><dd>Present × ${esc(a.count)}; value omitted</dd></div>`).join('')}</dl>`;}
function authenticationHistory(p:Port,mac:string,portEvents:HistoryEvent[]){const rows=portEvents.filter(e=>!e.mac||e.mac===mac).slice(-20).reverse();return `<details id="auth-history-${esc(p.id)}-${esc(mac)}"><summary id="auth-history-toggle-${esc(p.id)}-${esc(mac)}">Authentication history (${rows.length} events)</summary>${eventTable(rows,`client-${p.id}-${mac}`)}</details>`;}
const accessControlLabel=(value:string)=>({'force-authorized':'Force authorized',auto:'Auto (authentication required)','force-unauthorized':'Force unauthorized'} as Record<string,string>)[value]??value;
const hostModeLabel=(value:string)=>({'single-host':'Single-host','multi-host':'Multi-host','multi-auth':'Multi-auth'} as Record<string,string>)[value]??value;
const authenticationMethodLabel=(value:string)=>({dot1x:'802.1X',mab:'MAB','dot1x-mab':'802.1X with MAB fallback',tls:'EAP-TLS',peap:'PEAP-MSCHAPv2'} as Record<string,string>)[value]??value;
function authenticationDetail(p:Port){
  const sessions=state.authentication_sessions.filter(s=>s.port_id===p.id);
  const clients=state.authentication_clients.filter(c=>c.port_id===p.id);
  const clientsByMac=new Map(clients.map(c=>[c.mac,c]));
  const sessionsByMac=new Map(sessions.map(s=>[s.mac,s]));
  const portAccessEvents=events.filter(e=>e.port_id===p.id&&eventCategory(e)==='Access');
  const accountingBySession=new Map<string,number>();
  if(state.radius.accounting.enabled){for(const r of state.radius.accounting_status.records){accountingBySession.set(r.session_id,(accountingBySession.get(r.session_id)??0)+1);}}
  const addresses=[...new Set([...p.attachments.flatMap(id=>state.endpoints[id].sources.map(s=>s.mac)),...clients.map(c=>c.mac),...sessions.map(s=>s.mac)])];
  const policy=p.authentication;

  return `<div class="subsection-head"><div><h3>Port access</h3></div><div class="access-policy">${pill(accessControlLabel(policy.control))}${pill(hostModeLabel(policy.host_mode))}${pill(authenticationMethodLabel(policy.method))}</div></div>${addresses.length?`<div class="table-wrap"><table class="authentication-clients"><thead><tr><th>Client MAC</th><th>Access</th><th>Method / reason</th><th>Effective VLAN</th><th>Session</th><th>Admitted packets</th></tr></thead><tbody>${addresses.map(mac=>{
    const client=clientsByMac.get(mac),session=sessionsByMac.get(mac)??(policy.host_mode==='multi-host'?sessions[0]:undefined);
    const status=policy.control==='force-authorized'?'Force authorized':policy.control==='force-unauthorized'?'Force unauthorized':session?'Authorized':client?.status??'Waiting';
    return `<tr data-client-mac="${esc(mac)}"><td data-label="Client MAC"><code>${esc(mac)}</code></td><td data-label="Access">${pill(status,policy.control==='force-authorized'||session?'green':'')}</td><td data-label="Method / reason">${esc(authenticationMethodLabel(session?.method??client?.method??'—'))}<small>${esc(client?.reason??'')}</small>${client?.response?`<details id="current-response-${esc(p.id)}-${esc(mac)}"><summary id="current-response-toggle-${esc(p.id)}-${esc(mac)}">Returned RADIUS attributes</summary>${responseAttributes(client.response)}</details>`:''}${authenticationHistory(p,mac,portAccessEvents)}</td><td data-label="Effective VLAN">${session?`${session.vid}<small>${esc(session.source==='radius'?'RADIUS-assigned':session.source==='port-default'?'Port default (PVID)':session.source)}</small>`:policy.control==='force-authorized'?`${p.pvid}<small>Port default (PVID)</small>`:'—'}</td><td data-label="Session">${session?`<code>${esc(session.id)}</code><small>Started ${duration(session.started_ms)}${session.mac!==mac?' · Shared service':''}</small><small>${session.lease_deadline_ms===null?'':`Session timeout at ${duration(session.lease_deadline_ms)} (simulation time) · `}${session.idle_deadline_ms===null?'':`Idle timeout at ${duration(session.idle_deadline_ms)} (simulation time)`}</small>${session.mac===mac?`<div class="session-actions">${button('Reauthenticate','radius-reauthenticate',session.id)}${button('Restart authentication','radius-restart',session.id)}</div>`:''}`:'—'}</td><td data-label="Admitted packets">${session?`${session.in_packets}<small>Accounting: ${!state.radius.accounting.enabled?'disabled':`${accountingBySession.get(session.id)??0} queued`}</small>`:'—'}</td></tr>`;
  }).join('')}</tbody></table></div>`:'<p class="muted">No client sources on this port.</p>'}`;
}
function sourceConditions(e:Endpoint,sessionByPortMac:Map<string,AuthSession>,firstSessionByPort:Map<string,AuthSession>,portSets:Map<string,{admitted:Set<number>;forbidden:Set<number>}>){const pid=state.attachments[e.id];if(!pid)return '';const p=state.ports[pid];const sets=portSets.get(pid)!;const invalid=e.sources.filter(s=>{const session=p.authentication.control==='auto'?(sessionByPortMac.get(`${pid}\0${s.mac}`)??(p.authentication.host_mode==='multi-host'?firstSessionByPort.get(pid):undefined)):undefined;const vid=session?.vid??(s.tag==='untagged'?p.pvid:s.tag);return !state.vlans[String(vid)]||sets.forbidden.has(vid)||(session?s.tag!=='untagged'&&s.tag!==vid:!sets.admitted.has(vid));});return invalid.length?pill(`${invalid.length} rejected VLAN source${invalid.length>1?'s':''}`,'amber'):'';}
function endpoints(){const all=values(state.endpoints),needle=search.toLowerCase(),eps=needle?all.filter(e=>`${e.name} ${e.sources.map(s=>s.mac).join(' ')}`.toLowerCase().includes(needle)):all;const sessionByPortMac=new Map<string,AuthSession>(),firstSessionByPort=new Map<string,AuthSession>();for(const s of state.authentication_sessions){sessionByPortMac.set(`${s.port_id}\0${s.mac}`,s);if(!firstSessionByPort.has(s.port_id))firstSessionByPort.set(s.port_id,s);}const portSets=new Map(values(state.ports).map(p=>[p.id,{admitted:new Set(p.admitted),forbidden:new Set(p.forbidden)}]));return `<section class="card"><div class="card-head"><div><h2>Endpoint library <span class="count">${all.length}</span></h2></div><div class="actions"><input id="search" placeholder="Search name or MAC…" aria-label="Search endpoints" value="${esc(search)}">${button('+ New endpoint','new-endpoint','','primary')}</div></div>${eps.length?`<div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Source MAC addresses</th><th>Activity</th><th>Attachment</th><th></th></tr></thead><tbody>${eps.map(e=>`<tr><td><b>${esc(e.name)}</b></td><td>${e.sources.slice(0,3).map(s=>`<div class="source-line"><code>${esc(s.mac)}</code>${pill(s.tag==='untagged'?'untagged':`VLAN ${s.tag}`)}</div>`).join('')||'<span class="muted">No sources</span>'}${e.sources.length>3?`<small>+${e.sources.length-3} more sources</small>`:''}${sourceConditions(e,sessionByPortMac,firstSessionByPort,portSets)}</td><td>${pill(e.active?'Traffic enabled':'Traffic disabled',e.active?'green':'')}</td><td>${can('configuration:write')?(state.attachments[e.id]?button(esc(state.ports[state.attachments[e.id]].name),'attachment',e.id,'text-button'):button('Attach →','attachment',e.id,'text-button')):state.attachments[e.id]?button(esc(state.ports[state.attachments[e.id]].name),'event-port',state.attachments[e.id],'text-button'):'Disconnected'}</td><td class="row-actions">${button('Edit','edit-endpoint',e.id)}${button('Supplicant profiles','supplicants',e.id)}${button('Clone','clone',e.id)}${button('×','delete-endpoint',e.id,'danger')}</td></tr>`).join('')}</tbody></table></div>`:blank('No endpoints configured','Create an endpoint with one or more MAC sources, then connect it to a port.',button('+ Create endpoint','new-endpoint','','primary'))}</section>`;}
function vlans(){const admitted=new Map<number,number[]>(),untagged=new Map<number,number[]>(),forbidden=new Map<number,number[]>(),learned=new Map<number,number>();for(const p of values(state.ports)){for(const vid of p.admitted){const a=admitted.get(vid);if(a)a.push(p.bridge_port);else admitted.set(vid,[p.bridge_port]);}for(const vid of p.untagged){const a=untagged.get(vid);if(a)a.push(p.bridge_port);else untagged.set(vid,[p.bridge_port]);}for(const vid of p.forbidden){const a=forbidden.get(vid);if(a)a.push(p.bridge_port);else forbidden.set(vid,[p.bridge_port]);}}for(const r of state.fdb)learned.set(r.vid,(learned.get(r.vid)??0)+1);return `<section class="card"><div class="card-head"><div><h2>VLAN inventory</h2></div>${button('+ Add VLAN','new-vlan','','primary')}</div><div class="table-wrap"><table><thead><tr><th>VLAN</th><th>Name</th><th>FDB ID</th><th>Member ports (configured)</th><th>Untagged ports</th><th>Forbidden ports</th><th>Learned</th><th></th></tr></thead><tbody>${values(state.vlans).sort((a,b)=>a.vid-b.vid).map(v=>`<tr><td>${pill(String(v.vid),v.vid===1?'green':'')}</td><td><b>${esc(v.name)}</b>${v.vid===1?'<small>Permanent default</small>':''}</td><td><code>${v.fdb_id}</code></td><td>${admitted.get(v.vid)?.join(', ')||'—'}</td><td>${untagged.get(v.vid)?.join(', ')||'—'}</td><td>${forbidden.get(v.vid)?.join(', ')||'—'}</td><td>${learned.get(v.vid)??0}</td><td class="row-actions">${button('Rename','edit-vlan',String(v.vid))}${v.vid!==1?button('Delete','delete-vlan',String(v.vid),'danger'):''}</td></tr>`).join('')}</tbody></table></div></section>`;}
function fdb(){return `<section class="card"><div class="card-head"><div><h2>MAC address table <span class="count">${state.fdb.length}</span></h2><p>MAC aging time: ${state.switch.aging_seconds}s · BRIDGE-MIB scope: VLAN ${state.switch.legacy_vlan}</p></div>${button('Clear dynamic MAC entries…','clear')}</div>${state.fdb.length?`<div class="table-wrap"><table><thead><tr><th>MAC address</th><th>VID</th><th>FDB ID</th><th>Bridge port</th><th>ifIndex</th><th>Last observed</th><th>Expires in</th></tr></thead><tbody>${[...state.fdb].sort((a,b)=>a.vid-b.vid||a.mac.localeCompare(b.mac)).map(r=>`<tr><td><code>${esc(r.mac)}</code></td><td>${pill(String(r.vid))}</td><td>${r.fdb_id}</td><td>${r.bridge_port}</td><td>${r.if_index}</td><td><code>${duration(r.last_seen_ms)}</code></td><td><code>${(r.remaining_ms/1000).toFixed(1)}s</code></td></tr>`).join('')}</tbody></table></div>`:blank('Waiting for source activity','Enable simulated traffic and attach the endpoint to an up port with an allowed VLAN. Learning starts after its initial delay.',button('Open endpoint library →','nav','endpoints','primary'))}</section>`;}
function interfaces(){return `<section class="card"><div class="card-head"><div><h2>Interface counters</h2></div></div><div class="table-wrap"><table><thead><tr><th>Interface</th><th>ifIndex / bridge port</th><th>Admin</th><th>Operational</th><th>In octets</th><th>In unicast</th><th>In discards</th><th>Out octets</th></tr></thead><tbody>${values(state.ports).map(p=>`<tr><td>${button(esc(p.name),can('configuration:write')?'edit-port':'event-port',p.id,'text-button')}</td><td><code>${p.if_index} / ${p.bridge_port}</code></td><td>${p.admin_up?'Up':'Down'}</td><td>${pill(p.operational_up?'Up':'Down',p.operational_up?'green':'')}</td><td>${p.counters.in_octets.toLocaleString()}</td><td>${p.counters.in_ucast.toLocaleString()}</td><td>${p.counters.in_discards.toLocaleString()}</td><td>0</td></tr>`).join('')}</tbody></table></div></section>`;}
type HistoryEvent = {id:number;kind:string;simulation_ms:number;revision?:number;uptime?:number;[key:string]:any};
const eventCategories=['System','Connectivity','Access','Switching','SNMP'];
const historyView={category:'',subject:'',text:'',outcome:'',follow:true,ceiling:0,floor:0,page:0,group:true};
const eventTime=(ms:number)=>`${duration(ms)}.${String(Math.floor(ms%1000)).padStart(3,'0')}`;
function eventCategory(e:HistoryEvent){
  if(e.kind==='snmp-set'||e.kind==='notification'||e.kind==='coldStart')return 'SNMP';
  if(['attach','detach','linkUp','linkDown'].includes(e.kind))return 'Connectivity';
  if(/^(authentication|pae)-/.test(e.kind)||['dynamic-coa','dynamic-disconnect','accounting','accounting-warning'].includes(e.kind))return 'Access';
  if(['mac-learn','mac-move','mac-age','fdb-clear','admission-rejected','learning-capacity','invalidated-work'].includes(e.kind))return 'Switching';
  return 'System';
}
const eventNames:Record<string,string>={
  'snmp-set':'SNMP SET applied','port-create':'Port added','port-delete':'Port deleted','port-edit':'Port settings applied','switch-edit':'Switch settings applied',
  'configuration-saved':'Configuration saved','boot':'Switch booted','scenario-import':'Scenario imported',
  'endpoint-created':'Endpoint created','endpoint-edit':'Endpoint updated','endpoint-delete':'Endpoint deleted',
  'attach':'Endpoint connected','detach':'Endpoint disconnected','linkUp':'Link up','linkDown':'Link down',
  'vlan-create':'VLAN created','vlan-edit':'VLAN settings applied','vlan-delete':'VLAN deleted',
  'mac-learn':'MAC address learned','mac-move':'MAC address moved','mac-age':'MAC address aged out',
  'fdb-clear':'Dynamic MAC entries cleared','admission-rejected':'Traffic not admitted','learning-capacity':'MAC table capacity reached',
  'invalidated-work':'Stale traffic work discarded','pause':'Simulation paused','resume':'Simulation resumed',
  'authentication-started':'Authentication started','authentication-authorized':'Access authorized',
  'authentication-failed':'Authentication failed','authentication-ended':'Session ended','authentication-blocked':'Authentication blocked',
  'authentication-discovery':'Waiting for supplicant','authentication-no-supplicant':'No supplicant response',
  'authentication-method-fallback':'MAB fallback started','authentication-work-limit':'Authentication work limit reached',
  'authentication-reauthenticate':'Reauthentication requested','authentication-restart':'Authentication restarted',
  'authentication-logoff':'Client logged off','pae-initialize':'Port authentication initialized','pae-reauthenticate':'Reauthentication requested',
  'dynamic-coa':'Authorization changed','accounting':'RADIUS accounting','accounting-warning':'Accounting warning',
  'notification':'Trap delivery','coldStart':'coldStart notification','source-supplicant-save':'Supplicant profile saved',
  'radius-settings':'RADIUS settings applied','snmp-settings':'SNMP settings applied',
};
function eventSummary(e:HistoryEvent){if(e.kind==='attach'&&e.before_port_id&&e.after_port_id&&e.before_port_id!==e.after_port_id)return 'Endpoint moved';return eventNames[e.kind]??e.kind.replaceAll('-',' ');}
function eventOutcome(e:HistoryEvent){return e.status??({'authentication-authorized':'authorized','authentication-failed':'failed','authentication-blocked':'blocked','authentication-started':'pending','authentication-discovery':'pending','authentication-ended':'ended','snmp-set':'applied'} as Record<string,string>)[e.kind]??'';}
function historyPause(){if(historyView.follow){historyView.ceiling=events.at(-1)?.id??0;historyView.floor=events[0]?.id??0;historyView.follow=false;}}
function eventPort(id:string,index?:number){if(Number.isInteger(index))return String(index);const p=state.ports[id];return p?`${p.if_index} (current)`:'unavailable';}
function eventEndpoint(e:HistoryEvent){if(e.endpoint_name!==undefined)return e.endpoint_name;const endpoint=state.endpoints[e.endpoint_id];return endpoint?`${endpoint.name} (current)`:'Endpoint removed';}
function eventDestination(e:HistoryEvent){if(e.destination!==undefined)return e.destination;const target=state.targets[e.target_id];return target?`${destinationLabel(target)} (current)`:'Destination unavailable';}
function eventServer(e:HistoryEvent){if(e.server_label!==undefined)return e.server_label;const server=state.radius.accounting.targets.find((target:any)=>target.id===e.target_id);return server?`${server.label} (current)`:'Server unavailable';}
function eventResource(e:HistoryEvent){
  const kind=e.kind.replace(/-(save|delete)$/,'');
  const resources:Record<string,[string,any]>={
    credential:['Credential',state.credentials[e.resource_id]],group:['Group',state.groups[e.resource_id]],view:['View',state.views[e.resource_id]],target:['Destination',state.targets[e.resource_id]],
    'radius-server':['Authentication server',state.radius.servers.find((s:any)=>s.id===e.resource_id)],
    'accounting-target':['Accounting server',state.radius.accounting.targets.find((s:any)=>s.id===e.resource_id)],
    'dynamic-sender':['Dynamic authorization client',state.radius.dynamic_authorization.senders.find((s:any)=>s.id===e.resource_id)],
    'radius-material':['Certificate',state.radius.materials[e.resource_id]],'radius-template':['Supplicant template',state.radius.templates[e.resource_id]],
  };
  const [role,record]=resources[kind]??['Record',undefined];
  const label=e.resource_label!==undefined?e.resource_label:record?`${kind==='target'?destinationLabel(record):kind==='view'?record.name:record.label} (current)`:null;
  return {role,label:label??`${role} unavailable`};
}
function eventConnection(e:HistoryEvent,key:'before'|'after',summary=false){const id=e[key+'_port_id'];return id===undefined?'Not recorded':id===null?'Disconnected':`${summary?'Port ':''}${eventPort(id,e[key+'_if_index'])}`;}
function eventSubject(e:HistoryEvent){
  const parts:string[]=[];
  if(e.port_id||e.if_index!==undefined)parts.push(`Port ${eventPort(e.port_id,e.if_index)}`);
  if(e.endpoint_id)parts.push(eventEndpoint(e));
  if(e.before_port_id!==undefined||e.after_port_id!==undefined)parts.push(`${eventConnection(e,'before',true)} → ${eventConnection(e,'after',true)}`);
  if(e.mac||e.source_mac)parts.push(e.mac??e.source_mac);
  if(e.vid!==undefined&&e.vid!==null)parts.push(`VLAN ${e.vid}`);
  if(e.target_id)parts.push(`Destination ${e.kind==='accounting'?eventServer(e):eventDestination(e)}`);
  if(e.resource_id)parts.push(`Record ${eventResource(e).label}`);
  if(!parts.length&&e.session_id)parts.push(`Session ${e.session_id}`);
  return parts.join(' · ')||'Switch';
}
const eventDetailLabels:Record<string,string>={id:'Event ID',kind:'Event type',revision:'Transaction revision',uptime:'Management uptime (centiseconds)',mac:'Client MAC',vid:'VLAN',session_id:'Session ID',attempt_id:'Attempt ID',record_id:'Accounting record ID',notification_id:'Notification event ID',reason:'Reason',status:'Status',method:'Method',source:'VLAN source',assignments:'SET assignments',accounting_type:'Accounting type',count:'Count',late:'Late start',test:'Test notification',mab_fallback:'MAB fallback',limit:'Capacity',admin:'Administrative state',before:'Previous link state',after:'Link state',nas_code:'RADIUS response code'};
const eventFieldLabels:Record<string,string>={admin_up:'Port enabled',shared_partner:'Shared link partner',forced_down:'Forced link fault',pvid:'Port VLAN ID',admitted:'Allowed VLANs',untagged:'Untagged VLANs',forbidden:'Forbidden VLANs',link_notifications:'Link notifications'};
function eventDetails(e:HistoryEvent,scope:string){
  const fields=Object.entries(eventDetailLabels).filter(([key])=>e[key]!==undefined).map(([key,label])=>`<div><dt>${label}</dt><dd>${esc(e[key]===null?'None':e[key])}</dd></div>`);
  const subjectField=(label:string,value:string)=>fields.push(`<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`);
  if(e.port_id||e.if_index!==undefined)subjectField('Port ID',eventPort(e.port_id,e.if_index));
  if(e.endpoint_id)subjectField('Endpoint ID',eventEndpoint(e));
  if(e.source_id){const source=state.endpoints[e.endpoint_id]?.sources.find(s=>s.id===e.source_id);subjectField('Source ID',e.source_mac??(source?`${source.mac} (current)`:'Source unavailable'));}
  if(e.before_port_id!==undefined)subjectField('Previous port ID',eventConnection(e,'before'));
  if(e.after_port_id!==undefined)subjectField('Connected port ID',eventConnection(e,'after'));
  if(e.target_id)subjectField('Destination ID',e.kind==='accounting'?eventServer(e):eventDestination(e));
  if(e.resource_id)subjectField('Record ID',eventResource(e).label);
  if(Array.isArray(e.fields))fields.push(`<div><dt>Changed fields</dt><dd>${e.fields.map((f:unknown)=>esc(f)).join(', ')}</dd></div>`);
  for(const [key,label] of Object.entries(eventFieldLabels)){
    const change=e.changes?.[key];
    if(change&&Object.hasOwn(change,'before')&&Object.hasOwn(change,'after'))fields.push(`<div><dt>${label}</dt><dd>${esc(Array.isArray(change.before)?change.before.join(', '):change.before)} → ${esc(Array.isArray(change.after)?change.after.join(', '):change.after)}</dd></div>`);
  }
  const actions=[];
  for(const [key,label] of [['before_port_id','View previous port'],['after_port_id','View connected port']])if(e[key]&&state.ports[e[key]])actions.push(`<button id="event-${key}-link-${scope}-${e.id}" data-action="event-port" data-id="${esc(e[key])}" class="text-button">${label}</button>`);
  if(e.port_id&&state.ports[e.port_id])actions.push(`<button id="event-port-link-${scope}-${e.id}" data-action="event-port" data-id="${esc(e.port_id)}" class="text-button">View port</button>`);
  if(e.port_id&&e.mac&&state.ports[e.port_id])actions.push(`<button id="event-client-link-${scope}-${e.id}" data-action="event-client" data-id="${esc(e.port_id)}" data-mac="${esc(e.mac)}" class="text-button">View client on port</button>`);
  if(e.endpoint_id&&state.endpoints[e.endpoint_id])actions.push(`<button id="event-endpoint-link-${scope}-${e.id}" data-action="event-endpoint" data-id="${esc(e.endpoint_id)}" class="text-button">View endpoint</button>`);
  return `<div class="event-details"><dl class="facts">${fields.join('')}</dl>${e.response?`<details id="event-response-${scope}-${e.id}"><summary id="event-response-toggle-${scope}-${e.id}">Returned RADIUS attributes</summary>${responseAttributes(e.response)}</details>`:''}${actions.length?`<div class="actions">${actions.join('')}</div>`:''}</div>`;
}
function eventGroups(rows:HistoryEvent[],group:boolean){
  const result:HistoryEvent[][]=[];
  for(const e of rows){
    const prior=result.at(-1)?.at(-1);
    // Group only adjacent original events with the same known operation/context.
    const repeat=group&&prior&&prior.id===e.id+1&&['mac-learn','mac-age','notification','accounting'].includes(e.kind)&&e.revision!==undefined;
    const identity=(v:HistoryEvent)=>JSON.stringify([v.kind,v.revision,v.port_id,v.mac,v.vid,v.reason,v.status,v.session_id,v.attempt_id,v.record_id,v.notification_id,v.target_id,v.if_index,v.before_if_index,v.after_if_index,v.endpoint_name,v.source_mac,v.resource_label,v.destination,v.server_label]);
    if(repeat&&identity(prior!)===identity(e))result.at(-1)!.push(e);else result.push([e]);
  }
  return result;
}
function eventTable(rows:HistoryEvent[],scope='recent',group=false):string{
  const groups=eventGroups(rows,group);
  return rows.length?`<div class="event-list" role="list">${groups.map(items=>{const e=items[0],outcome=eventOutcome(e),reset=['boot','scenario-import'].includes(e.kind);return `<article class="event-row ${reset?'event-reset':''}" role="listitem" data-event-id="${e.id}" data-category="${eventCategory(e)}"><div class="event-time"><time>${eventTime(e.simulation_ms)}</time><small>Simulation time</small>${reset?'<strong>Timeline reset</strong>':''}</div><div class="event-main"><details id="event-${scope}-${e.id}" class="event-disclosure"><summary id="event-toggle-${scope}-${e.id}"><span><b>${esc(eventSummary(e))}${items.length>1?` × ${items.length}`:''}</b><small>${esc(eventSubject(e))}</small>${e.reason?`<span class="event-reason">${esc(e.reason)}</span>`:''}</span></summary>${eventDetails(e,scope)}${items.length>1?`<details id="event-repeat-${scope}-${e.id}"><summary id="event-repeat-toggle-${scope}-${e.id}">${items.length} original events · ${eventTime(items.at(-1)!.simulation_ms)}–${eventTime(e.simulation_ms)}</summary>${eventTable(items,scope+'-original',false)}</details>`:''}</details></div><div class="event-outcome"><span class="event-category">${eventCategory(e)}</span>${outcome?pill(outcome,/failed|dropped|blocked/.test(outcome)?'amber':/sent|delivered|authorized|applied/.test(outcome)?'green':''):''}</div></article>`;}).join('')}</div>`:'<p class="empty-events">No matching retained events.</p>';
}
function eventHistory(){
  if(historyView.follow)historyView.ceiling=events.at(-1)?.id??0;
  const available=events.filter(e=>e.id<=historyView.ceiling).reverse();
  const filtered=available.filter(e=>(!historyView.category||eventCategory(e)===historyView.category)&&(!historyView.subject||[e.port_id,e.before_port_id,e.after_port_id,e.endpoint_id,e.mac,e.target_id,e.resource_id,e.session_id,eventSubject(e)].join(' ').toLowerCase().includes(historyView.subject.toLowerCase()))&&(!historyView.outcome||eventOutcome(e)===historyView.outcome)&&(!historyView.text||[eventSummary(e),e.kind,eventSubject(e),e.reason,eventOutcome(e),e.id,e.revision].join(' ').toLowerCase().includes(historyView.text.toLowerCase())));
  const pages=Math.max(1,Math.ceil(filtered.length/50));historyView.page=Math.min(historyView.page,pages-1);
  const rows=filtered.slice(historyView.page*50,(historyView.page+1)*50);
  const fresh=events.filter(e=>e.id>historyView.ceiling).length;
  const outcomes=[...new Set(events.map(eventOutcome).filter(Boolean))].sort();
  return `<section class="card" id="event-history"><div class="card-head"><div><h2>Event history</h2><p>${events.length} retained${events.length?` · #${events[0].id}–#${events.at(-1).id}`:''}</p></div><div class="actions"><label class="check"><input id="event-follow" type="checkbox" ${historyView.follow?'checked':''}>Follow</label>${!historyView.follow?button(fresh?`${fresh} new event${fresh===1?'':'s'}`:'Show latest','event-latest'):''}</div></div><div class="event-filters"><label>Category<select id="event-category">${opt('','All categories',!historyView.category)+eventCategories.map(c=>opt(c,c,c===historyView.category)).join('')}</select></label><label>Subject<input id="event-subject" placeholder="Port, endpoint or MAC…" value="${esc(historyView.subject)}"></label><label>Search<input id="event-text" placeholder="Event or reason…" value="${esc(historyView.text)}"></label><label>Outcome<select id="event-outcome">${opt('','All outcomes',!historyView.outcome)+outcomes.map(c=>opt(c,c,c===historyView.outcome)).join('')}</select></label><label class="check"><input id="event-group" type="checkbox" ${historyView.group?'checked':''}>Group repeats</label></div>${!historyView.follow&&events.length&&events[0].id>historyView.floor?'<p role="status" class="event-retention">Earlier events are no longer retained.</p>':''}${eventTable(rows,'history',historyView.group)}<div class="event-pagination"><span>${filtered.length} matching · Page ${historyView.page+1} of ${pages}</span><div class="actions"><button id="event-previous" data-action="event-previous" ${historyView.page===0?'disabled':''}>Newer</button><button id="event-next" data-action="event-next" ${historyView.page===pages-1?'disabled':''}>Older</button></div></div></section>`;
}
const defaultAccess=()=>({polling:{enabled:false,view_id:'all',networks:[] as string[]},writing:{enabled:false,view_id:null as string|null,networks:[] as string[]}});
const policyOf=(c:any)=>c?.version==='3'?state.groups[c.group_id]:c;
const accessMode=(p:any)=>p?.polling.enabled?(p.writing.enabled?'read-write':'read'):(p?.writing.enabled?'write':'none');
const accessLabel=(p:any)=>({'none':'None (traps only)','read':'Read','read-write':'Read/write','write':'Write only'}[accessMode(p)]!);
function listenerStatus(){
  const s=state.snmp_status;
  const ordinary=['ready','initializing','credentials_required','set_access_required','identity_required','disabled'];
  const error=[s.reason,s.writing_reason].find(x=>x&&!ordinary.includes(x));
  if(s.listener_ready)return error?`Listening · ${error}`:'Listening';
  if(!state.switch.identity.sys_object_id)return 'Identity required';
  if(!state.snmp.enabled)return 'Disabled';
  if(error)return error;
  if(s.reason==='credentials_required'&&s.writing_reason==='set_access_required')return 'Incoming access required';
  return 'Initializing';
}
const securityLevels=['noAuthNoPriv','authNoPriv','authPriv'];
const securityLabels:Record<string,string>={noAuthNoPriv:'No auth or encryption',authNoPriv:'Authenticated plaintext',authPriv:'Auth + encryption'};
const authProtocols:Record<string,string>={md5:'MD5 (legacy)',sha1:'SHA-1 (legacy)',sha224:'SHA-224',sha256:'SHA-256',sha384:'SHA-384',sha512:'SHA-512'};
const privProtocols:Record<string,string>={des:'DES (legacy)',aes128:'AES-128',aes192:'AES-192 (extension)',aes256:'AES-256 (extension)'};
const securityOptions=(current:string)=>securityLevels.map(v=>opt(v,`${v} — ${securityLabels[v]}`,v===current)).join('');
function credentialSecurity(c:any){
  if(c.security_level==='noAuthNoPriv')return securityLabels.noAuthNoPriv;
  const auth=authProtocols[c.auth_protocol??'sha256'];
  return c.security_level==='authPriv'?`${auth} · ${privProtocols[c.priv_protocol??'aes128']}`:`${auth} · No encryption (plaintext)`;
}
function credentialSection(version:string){
  const users=version==='3',rows=values(state.credentials).filter(c=>c.version===version);
  return `<section class="card"><div class="card-head"><div><h2>${users?'SNMPv3 users':'SNMPv2c communities'}</h2></div>${button(users?'+ User':'+ Community',users?'user':'credential')}</div><div class="detail-body">${rows.map(c=>`<div class="setting-row"><div><b>${esc(c.label)}</b><small>${users?`${esc(c.username)} · ${esc(credentialSecurity(c))} · `:''}${c.enabled?'enabled':'disabled'}</small><small>${users?`${esc(state.groups[c.group_id]?.label??'No group')} · `:''}${esc(accessLabel(policyOf(c)))}</small></div><div>${button('Edit','credential',c.id)}${button('Delete','delete-credential',c.id,'danger')}</div></div>`).join('')||`<p class="muted">No ${users?'users':'communities'} configured.</p>`}</div></section>`;
}
function generalSettings(){const s=state.switch;return `<div class="settings-grid"><section class="card"><div class="card-head"><div><h2>Switch settings</h2></div>${button('Edit','switch-settings')}</div><div class="detail-body">${[['System name',s.name],['Contact',s.contact||'—'],['Location',s.location||'—'],['Bridge base MAC',s.base_mac],['MAC aging time',`${s.aging_seconds}s`],['Dynamic FDB capacity',s.fdb_limit]].map(([label,value])=>`<div class="kv"><span>${esc(label)}</span><b>${esc(value)}</b></div>`).join('')}</div></section><section class="card"><div class="card-head"><div><h2>Management reboot</h2><p>Clear dynamic MAC entries, counters and simulation time.</p></div></div><div class="detail-body"><p class="hint">Saved switch settings are restored; clients and attachments are retained.</p>${button('Reboot switch…','reboot','','danger')}</div></section>${can('security:write')?`<section class="card" id="viewer-access"><div class="card-head"><h2>Local viewer access</h2></div><div class="detail-body"><p class="hint">Optional read-only access to this switch.</p>${button('Manage viewer access','viewer-access')}</div></section>`:''}</div>`;}
async function editViewerAccess(){
  const epoch=sessionEpoch,viewer=await api('/management/viewer');
  if(!can('security:write')||epoch!==sessionEpoch||page!=='settings'||dialog.open)return;
  form('Local viewer access',`${check('Enable viewer sign-in','enabled',viewer.enabled)}${input(viewer.password_configured?'New viewer password (blank = unchanged)':'Viewer password','password','','password','maxlength="1024" autocomplete="new-password"')}<p class="hint">Viewers can browse and export, but cannot change the switch. Saving changes signs out current viewers. Disabling access retains the saved password.</p>`,async f=>{
    const d=data(f),payload={expected_generation:viewer.generation,enabled:!!d.enabled,...(d.password?{password:d.password}:{})};
    f.querySelector<HTMLInputElement>('[name=password]')!.value='';
    await api('/management/viewer','PUT',payload);
    return 'Viewer access saved';
  },'Save viewer access');
  const enabled=dialog.querySelector<HTMLInputElement>('[name=enabled]')!,password=dialog.querySelector<HTMLInputElement>('[name=password]')!;
  const required=()=>password.required=enabled.checked&&!viewer.password_configured;
  enabled.addEventListener('change',required);required();
}

function snmpSettings(){const s=state.switch;return `<div class="settings-grid">${!state.snmp_status.listener_ready||quickSetupCredential?`<section id="snmp-quick-setup" class="card"><div class="card-head"><div><h2>Quick setup</h2></div>${button('Set up SNMP','quick-setup','','primary')}</div><div class="detail-body"><p class="hint">Sets the system object ID, adds a read-only v2c community, enables the listener and saves the configuration in one step. Use the detailed sections below for SNMPv3, write access or views.</p></div></section>`:''}<section class="card"><div class="card-head"><div><h2>SNMP identity</h2></div>${button('Edit','identity')}</div><div class="detail-body"><div class="kv"><span>System object ID (sysObjectID)</span><code>${esc(s.identity.sys_object_id??'Not configured')}</code></div><div class="kv"><span>Description</span><b>${esc(s.identity.sys_descr)}</b></div><div class="kv"><span>BRIDGE-MIB VLAN</span><b>${s.legacy_vlan}</b></div><div class="kv"><span>Notification queue capacity</span><b>${s.queue_limit}</b></div></div></section><section class="card"><div class="card-head"><div><h2>SNMP service</h2></div>${button('Configure','snmp')}</div><div class="detail-body"><div class="kv"><span>Listener status</span>${pill(listenerStatus(),state.snmp_status.listener_ready?'green':'amber')}</div><div class="kv"><span>Trap transport</span>${pill(state.snmp_status.notifications_ready?'ready':'not ready',state.snmp_status.notifications_ready?'green':'amber')}</div><div class="kv"><span>Listener</span><code>${esc(state.snmp.host)}:${state.fixed_ports.snmp??state.snmp.port}/udp</code></div><div class="kv"><span>Engine ID</span><code>${esc(state.snmp_status.engine_id??'Not initialized')}</code></div><div class="kv"><span>Engine boots</span><b>${state.snmp_status.engine_boots??'—'}</b></div></div></section>${credentialSection('2c')}${credentialSection('3')}<section class="card"><div class="card-head"><div><h2>SNMPv3 groups</h2></div>${button('+ Group','group')}</div><div class="detail-body">${values(state.groups).map(g=>`<div class="setting-row"><div><b>${esc(g.label)}</b><small>${esc(accessLabel(g))} · minimum ${esc(g.minimum_security_level)}</small><small>${values(state.credentials).filter(c=>c.version==='3'&&c.group_id===g.id).length} members</small></div><div>${button('Edit','group',g.id)}${button('Delete','delete-group',g.id,'danger')}</div></div>`).join('')||'<p class="muted">No groups configured.</p>'}</div></section><section class="card"><div class="card-head"><div><h2>Trap destinations</h2></div>${button('+ Destination','target')}</div><div class="detail-body">${values(state.targets).map(t=>`<div class="setting-row"><div><b>${esc(destinationLabel(t))}</b><small>${esc(t.types.join(', '))}</small></div><div>${button('Test','test-target',t.id)}${button('Edit','target',t.id)}${button('×','delete-target',t.id,'danger')}</div></div>`).join('')||'<p class="muted">No trap destinations configured.</p>'}</div></section><section class="card"><div class="card-head"><div><h2>OID views</h2></div>${button('+ View','view')}</div><div class="detail-body">${values(state.views).map(v=>`<div class="setting-row"><div><b>${esc(v.name)}</b><small class="mono">${esc(v.includes.join(', '))}</small></div><div>${button('Edit','view',v.id)}${button('×','delete-view',v.id,'danger')}</div></div>`).join('')}</div></section></div>`;}


function radiusSettings(){const r=state.radius;return `<div id="radius-config" class="settings-grid radius-config"><section id="radius-access" class="card"><div class="card-head"><div><h2>RADIUS access</h2></div>${button('Settings','radius-settings')}</div><div class="detail-body">${!r.eap_capability.available?`<p class="hint">EAP helper: ${esc(r.eap_capability.reason)}. Requires the managed helper on Linux.</p>`:''}${!r.nas_identity_ready?'<p class="hint warning">The switch name cannot be used as a NAS identifier. Set an explicit 1–253-byte UTF-8 identifier.</p>':''}<section id="radius-servers"><div class="subsection-head"><h3>Authentication servers (${r.servers.length})</h3><div class="actions">${button('+ Server','radius-server')}</div></div>${r.servers.map((s:any,i:number)=>`<div class="setting-row"><div><b>${i+1}. ${esc(s.label)}</b><small>${esc(s.address)}:${s.port} · ${s.enabled?esc(r.server_status[s.id]?.status??'Not checked'):'Disabled'}</small></div><div>${button('Edit','radius-server',s.id)}${button('Delete','radius-server-delete',s.id,'danger')}</div></div>`).join('')||'<p class="muted">No authentication servers configured.</p>'}</section></div></section><section id="radius-templates" class="card"><div class="card-head"><h2>Supplicant templates (${Object.keys(r.templates).length})</h2><span class="actions">${button('+ Template','radius-template')}</span></div><div class="detail-body">${values<any>(r.templates).map(t=>`<div class="setting-row"><div><b>${esc(t.label)}</b><small>${esc(authenticationMethodLabel(t.profile.method))} · Revision ${t.revision}</small></div><div>${button('Edit','radius-template',t.id)}${button('Delete','radius-template-delete',t.id,'danger')}</div></div>`).join('')}</div></section>${certificateSection()}${radiusServiceSettings()}</div>`;}
function radiusServiceSettings(){const r=state.radius,a=r.accounting,d=r.dynamic_authorization;return `<section id="radius-accounting" class="card"><div class="card-head"><h2>Accounting · ${a.enabled?'Enabled':'Disabled'}</h2><span class="actions">${button('Configure','accounting-settings')}${button('+ Server','accounting-target')}</span></div><div class="detail-body"><p class="hint">${r.accounting_status.queued} queued · ${Object.values<number>(r.accounting_status.drops).reduce((a,b)=>a+b,0)} dropped.</p>${a.targets.map((target:any,i:number)=>`<div class="setting-row"><div><b>${i+1}. ${esc(target.label)}</b><small>${esc(target.address)}:${target.port} · ${target.enabled?'Enabled':'Disabled'}</small></div><div>${button('Edit','accounting-target',target.id)}${button('Delete','accounting-target-delete',target.id,'danger')}</div></div>`).join('')}</div></section><section id="radius-dynamic" class="card"><div class="card-head"><h2>Dynamic authorization clients (CoA / Disconnect) · ${r.dynamic_status.ready?'Listening':d.enabled?'Not ready':'Disabled'}</h2><span class="actions">${button('Configure','dynamic-settings')}${button('+ Client','dynamic-sender')}</span></div><div class="detail-body"><p class="hint">${esc(d.host)}:${state.fixed_ports.coa??d.port}· ${r.dynamic_status.cached} replay decisions · ${r.dynamic_status.pending} pending.${!r.dynamic_status.clock_safe?' DAS is waiting for the real clock to reach its replay-safety watermark.':''}${r.dynamic_status.reason?' '+esc(r.dynamic_status.reason):''}</p>${d.senders.map((sender:any)=>`<div class="setting-row"><div><b>${esc(sender.label)}</b><small>${esc(sender.address)} · ${sender.enabled?'Enabled':'Disabled'}</small></div><div>${button('Edit','dynamic-sender',sender.id)}${button('Delete','dynamic-sender-delete',sender.id,'danger')}</div></div>`).join('')}</div></section>`;}
function editAccountingSettings(){const a=state.radius.accounting;form('Accounting settings',`${check('Enable accounting','enabled',a.enabled)}${select('Interim updates','interim_mode',opt('server','Use valid server interval',a.interim_seconds===null)+opt('off','Disabled',a.interim_seconds===0)+opt('local','Local override',a.interim_seconds!==null&&a.interim_seconds>0))}${input('Local interim interval (simulation seconds)','interim_seconds',a.interim_seconds&&a.interim_seconds>0?a.interim_seconds:60,'number','min="60" max="1000000"')}<div class="form-grid">${input('RADIUS response timeout (real seconds)','response_timeout_seconds',a.response_timeout_seconds,'number','min="1" max="60" required')}${input('Attempts per server','attempts',a.attempts,'number','min="1" max="10" required')}${input('Retry backoff base (real seconds)','retry_backoff_seconds',a.retry_backoff_seconds,'number','min="0" max="30" required')}</div><p class="hint">Queued records expire after 300 real seconds.</p>`,async (f,commit)=>{const d=data(f);await commit('/radius/accounting','PATCH',{enabled:!!d.enabled,interim_seconds:d.interim_mode==='server'?null:d.interim_mode==='off'?0:Number(d.interim_seconds),response_timeout_seconds:Number(d.response_timeout_seconds),attempts:Number(d.attempts),retry_backoff_seconds:Number(d.retry_backoff_seconds)});});}
function editDynamicSettings(){const d=state.radius.dynamic_authorization;form('CoA / Disconnect settings',`${check('Enable CoA and Disconnect listener','enabled',d.enabled)}<div class="form-grid">${input('Bind IP address','host',d.host,'text','required')}${fixedPortField('coa',d.port,'SWITCHLAB_COA_PORT')}</div><p class="hint">Requires Message-Authenticator and Event-Timestamp within 300 real seconds. Configure each client's IP address and shared secret separately.</p>`,async (f,commit)=>{const v=data(f);await commit('/radius/dynamic','PATCH',{enabled:!!v.enabled,host:v.host,...(state.fixed_ports.coa?{}:{port:Number(v.port)})});});}
// In Docker the container-side port is fixed and .env picks the host port; natively it is set here.
function fixedPortField(service:'snmp'|'coa',port:number,variable:string){const fixed=state.fixed_ports[service];return fixed?`<div class="kv"><span>UDP port</span><span><code>${fixed}</code> in the container · host port: <code>${variable}</code> in .env</span></div>`:input('UDP port','port',port,'number','min="1" max="65535" required');}
function editDynamicSender(id?:string){const s=state.radius.dynamic_authorization.senders.find((s:any)=>s.id===id);form(s?'Edit dynamic authorization client':'Add dynamic authorization client',`${input('Label','label',s?.label??'','text','required maxlength="80"')}${input('Client IP address','address',s?.address??'','text','required')}${input(s?'Shared secret (blank = unchanged)':'Shared secret','secret','','password',s?'':'required')}${check('Enabled','enabled',s?.enabled??true)}<p class="hint">Use the source IP received by this listener.</p>`,async (f,commit)=>{const d=data(f);await commit('/radius/dynamic/senders','POST',{...(id?{id}:{}),label:d.label,address:d.address,secret:d.secret,enabled:!!d.enabled});});}
function editRadiusSettings(){const r=state.radius;form('RADIUS authentication settings',`<div class="form-grid">${input('NAS identifier override (optional)','nas_identifier',r.nas_identifier??'')}${input('Advertised NAS IPv4 address (optional)','nas_ip_address',r.nas_ip_address??'')}${input('RADIUS response timeout (real seconds)','response_timeout_seconds',r.response_timeout_seconds,'number','min="1" max="60"')}${input('Attempts per server','attempts',r.attempts,'number','min="1" max="10"')}${input('EAP authentication timeout (real seconds)','exchange_timeout_seconds',r.exchange_timeout_seconds,'number','min="1" max="60"')}${input('Authentication retry delay (simulation seconds)','failed_cycle_retry_seconds',r.failed_cycle_retry_seconds,'number','min="1" max="86400"')}${input('Supplicant discovery timeout (simulation seconds)','discovery_seconds',r.discovery_seconds,'number','min="1" max="3600"')}${input('Periodic reauthentication (simulation seconds, 0 = off)','reauthentication_seconds',r.reauthentication_seconds,'number','min="0" max="1000000"')}${input('Local idle timeout (simulation seconds, 0 = off)','inactivity_seconds',r.inactivity_seconds,'number','min="0" max="1000000"')}${select('MAB username/password case','mab_case',opt('lower','Lowercase',r.mab_case==='lower')+opt('upper','Uppercase',r.mab_case==='upper'))}${select('MAB username/password separator','mab_separator',opt('','None',r.mab_separator==='')+opt(':','Colon',r.mab_separator===':')+opt('-','Hyphen',r.mab_separator==='-'))}${select('Station ID case','station_case',opt('lower','Lowercase',r.station_case==='lower')+opt('upper','Uppercase',r.station_case==='upper'))}${select('Station ID separator','station_separator',opt('','None',r.station_separator==='')+opt(':','Colon',r.station_separator===':')+opt('-','Hyphen',r.station_separator==='-'))}</div><p class="hint">Blank NAS identifier uses the switch name.</p>`,async (f,commit)=>{const d=data(f),body:any={};for(const k of ['response_timeout_seconds','attempts','exchange_timeout_seconds','failed_cycle_retry_seconds','discovery_seconds','reauthentication_seconds','inactivity_seconds'])body[k]=Number(d[k]);for(const k of ['mab_case','mab_separator','station_case','station_separator'])body[k]=d[k];body.nas_identifier=d.nas_identifier===''?null:d.nas_identifier;body.nas_ip_address=d.nas_ip_address===''?null:d.nas_ip_address;await commit('/radius/settings','PATCH',body);});}
function editRadiusServer(id?:string,accounting=false){const r=state.radius,list=accounting?r.accounting.targets:r.servers,s=list.find((s:any)=>s.id===id);form(s?(accounting?'Edit accounting server':'Edit authentication server'):(accounting?'Add accounting server':'Add authentication server'),`<div class="form-grid">${input('Label','label',s?.label??'','text','required maxlength="80"')}${input('Server IP address','address',s?.address??'','text','required')}${input('UDP port','port',s?.port??(accounting?1813:1812),'number','min="1" max="65535" required')}${input('Local source IP address (optional)','source_address',s?.source_address??'')}${input(s?'Shared secret (blank = unchanged)':'Shared secret','secret','','password',s?'':'required')}${input('Position in ordered list','position',s?list.findIndex((v:any)=>v.id===id)+1:list.length+1,'number','min="1" max="16"')}</div>${check('Enabled','enabled',s?.enabled??true)}<p class="hint">In Docker bridge mode, the local source IP must exist inside the container. Leave blank for automatic source selection.</p>`,async (f,commit)=>{const d=data(f);await commit(accounting?'/radius/accounting/targets':'/radius/servers','POST',{...(id?{id}:{}),label:d.label,address:d.address,port:Number(d.port),source_address:d.source_address===''?null:d.source_address,secret:d.secret,enabled:!!d.enabled,position:Number(d.position)-1});});}
function materialUsage(id:string){return {templates:values<any>(state.radius.templates).filter(t=>t.profile.trust_id===id||t.profile.client_identity_id===id).length,copies:values(state.endpoints).flatMap(e=>e.sources).filter(s=>s.supplicant?.trust_id===id||s.supplicant?.client_identity_id===id).length};}
function certificateSection(){return `<section id="radius-materials" class="card certificate-section" aria-label="Certificates"><div class="card-head"><div><h2>Certificates</h2></div>${button('+ Add certificate','radius-material')}</div><div class="detail-body certificate-groups">${(['ca','client'] as const).map(kind=>`<div class="certificate-group"><h3>${kind==='ca'?'CA certificates':'Client certificates'}</h3>${values<any>(state.radius.materials).filter(m=>m.kind===kind).map(m=>{const uses=materialUsage(m.id);return `<div class="setting-row"><div><b>${esc(m.label)}</b><small>${kind==='ca'?'CA trust bundle':'Certificate + private key'}</small><small>${uses.templates} ${uses.templates===1?'template':'templates'} · ${uses.copies} copied source profiles</small></div><div class="row-buttons">${button('Edit','radius-material',m.id)}${button('Delete','radius-material-delete',m.id,'danger')}</div></div>`;}).join('')||'<p class="muted">None added.</p>'}</div>`).join('')}</div></section>`;}
function pemInput(label:string,name:string,limit:number){return `<div class="pem-input" data-pem="${name}">${select(label+' input',name+'_input',opt('file','Choose PEM file',true)+opt('paste','Paste PEM text'))}<label data-file>${label} file<input name="${name}_file" type="file" accept=".pem,.crt,.cer,.key,text/plain,application/x-pem-file"></label><label data-paste hidden>${label} PEM<textarea name="${name}" rows="5" maxlength="${limit}" spellcheck="false" autocomplete="off"></textarea></label><small class="hint">${Math.floor(limit/1024)} KiB maximum. PEM format.</small></div>`;}
function pemDraft(f:HTMLFormElement,name:string,limit:number):File|string{const mode=f.querySelector<HTMLSelectElement>(`[name=${name}_input]`)!.value;if(mode==='paste'){const value=(f.elements.namedItem(name) as HTMLTextAreaElement).value;if(new TextEncoder().encode(value).length>limit)throw Error('PEM input exceeds its size limit.');return value;}const file=(f.elements.namedItem(name+'_file') as HTMLInputElement).files?.[0];if(!file)return '';if(!file.size)throw Error('PEM file is empty.');if(file.size>limit)throw Error('PEM file exceeds its size limit.');return file;}
async function pemValue(draft:File|string){if(typeof draft==='string')return draft;try{return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await draft.arrayBuffer());}catch{throw Error('Could not read the PEM file as UTF-8 text. Choose it again or paste PEM text.');}}
function editRadiusMaterial(id?:string){const m=id?state.radius.materials[id]:undefined;form(m?'Edit certificate':'Add certificate',`${input('Label','label',m?.label??'','text','required maxlength="80"')}${m?`<p>${m.kind==='ca'?'CA trust bundle':'Client certificate and private key'}</p>`:select('Certificate purpose','kind',opt('ca','CA trust certificate / bundle',true)+opt('client','Client certificate and private key'))}${m?'<p class="hint">Leave replacement inputs blank to keep saved contents.</p>':''}${pemInput('Certificate / chain','certificate',262144)}<div id="client-key-fields" ${m?.kind==='client'?'':'hidden'}>${pemInput('Private key','private_key',65536)}${input(m?'Key password (blank = unchanged)':'Key password (optional)','key_password','','password')}${check('Key has no password','clear_key_password',false)}</div><p class="hint">Save the certificate, then select it in a supplicant profile.</p>`,async (f,commit)=>{const d=data(f),kind=m?.kind??d.kind;const certificateDraft=pemDraft(f,'certificate',262144),keyDraft=kind==='client'?pemDraft(f,'private_key',65536):'';const certificate=await pemValue(certificateDraft),privateKey=await pemValue(keyDraft);if(!m&&!certificate)throw Error('Choose or paste a certificate.');if(!m&&kind==='client'&&!privateKey)throw Error('Choose or paste the matching private key.');const body:any={...(id?{id}:{}),kind,label:d.label};if(certificate)body.certificate=certificate;if(kind==='client'){if(privateKey)body.private_key=privateKey;if(d.clear_key_password)body.key_password=null;else if(d.key_password!=='')body.key_password=d.key_password;}await commit('/radius/materials','POST',body);},'Save changes');const f=dialog.querySelector('form')!;for(const group of f.querySelectorAll<HTMLElement>('.pem-input')){const mode=group.querySelector<HTMLSelectElement>('select')!;mode.addEventListener('change',()=>{group.querySelector<HTMLElement>('[data-file]')!.hidden=mode.value!=='file';group.querySelector<HTMLElement>('[data-paste]')!.hidden=mode.value!=='paste';});}f.querySelector<HTMLSelectElement>('[name=kind]')?.addEventListener('change',e=>{f.querySelector<HTMLElement>('#client-key-fields')!.hidden=(e.target as HTMLSelectElement).value!=='client';});}

function supplicantFields(profile:any,method:string){if(method==='none')return '';const r=state.radius;return `<div class="form-grid">${input(method==='peap'?'Outer identity':'EAP identity','identity',profile?.identity??'','text','required')}${select('CA trust certificate','trust_id',opt('','Select a CA certificate',!profile?.trust_id)+values<any>(r.materials).filter(m=>m.kind==='ca').map(m=>opt(m.id,m.label,m.id===profile?.trust_id)).join(''))}${input('Expected server DNS name','server_name',profile?.server_name??'','text','required')}${method==='tls'?select('Client certificate','client_identity_id',opt('','Select a client certificate',!profile?.client_identity_id)+values<any>(r.materials).filter(m=>m.kind==='client').map(m=>opt(m.id,m.label,m.id===profile?.client_identity_id)).join('')):`${input('Inner username','username',profile?.username??'','text','required')}${input(profile?.has_password?'Password (blank = unchanged or template copy)':'Password','password',profile?.password??'','password')}`}</div>${!values<any>(r.materials).some(m=>m.kind==='ca')||method==='tls'&&!values<any>(r.materials).some(m=>m.kind==='client')?'<p class="hint">Add the required CA or client certificate in RADIUS → Certificates before saving this profile.</p>':''}`;}
function profileData(f:HTMLFormElement){const d=data(f);return {method:d.method,identity:d.identity,trust_id:d.trust_id,server_name:d.server_name,...(d.method==='tls'?{client_identity_id:d.client_identity_id}:{username:d.username,password:d.password})};}
function wireProfileFields(profile:any){const method=dialog.querySelector<HTMLSelectElement>('[name=method]')!;let draft={...profile,password:''};method.addEventListener('change',()=>{const current=data(dialog.querySelector('form')!);draft={...draft,...current,password:'',...(method.value==='tls'?{client_identity_id:''}:{})};dialog.querySelector('#profile-fields')!.innerHTML=supplicantFields(draft,method.value);});}
function editRadiusTemplate(id?:string){const t=id?state.radius.templates[id]:undefined,p=t?.profile;form(t?'Edit supplicant template':'Add supplicant template',`${input('Template label','label',t?.label??'','text','required maxlength="80"')}${select('Supplicant type','method',opt('tls','EAP-TLS',p?.method!=='peap')+opt('peap','PEAP-MSCHAPv2',p?.method==='peap'))}<div id="profile-fields">${supplicantFields(p,p?.method??'tls')}</div><p class="hint">Saving a template affects future copies, not existing clients.</p>`,async (f,commit)=>{await commit('/radius/templates','POST',{...(id?{id}:{}),label:data(f).label,profile:profileData(f)});},'Save changes');wireProfileFields(p);}
function editSupplicant(eid:string,sid?:string){const e=state.endpoints[eid],s=e.sources.find(s=>s.id===sid)??e.sources[0];if(!s){toast('Add a source to this endpoint first.',true);return;}const profile=s.supplicant;form('Supplicant profiles · '+esc(s.mac),`${select('Traffic source','source_id',e.sources.map(s2=>opt(s2.id,s2.mac,s2.id===s.id)).join(''))}${select('Copy from template (optional)','template_id',opt('','Keep/edit this copy')+values<any>(state.radius.templates).map(t=>opt(t.id,`${t.label} · revision ${t.revision}`)).join(''))}${select('Supplicant type','method',opt('none','No supplicant',!profile)+opt('tls','EAP-TLS',profile?.method==='tls')+opt('peap','PEAP-MSCHAPv2',profile?.method==='peap'))}<div id="profile-fields">${supplicantFields(profile,profile?.method??'none')}</div>${check('Restart authentication after saving','restart',false)}<p class="hint">Save keeps current access. Restart ends the selected client/shared service without bouncing the link. Template copies retain their credentials until changed.</p>`,async (f,commit)=>{const d=data(f);const body:any={source_id:s.id,restart:!!d.restart,profile:d.method==='none'?null:profileData(f)};if(d.template_id&&d.method!=='none')body.template_id=d.template_id;await commit(`/endpoints/${encodeURIComponent(eid)}/supplicant`,'POST',body);},'Save changes');wireProfileFields(profile);dialog.querySelector<HTMLSelectElement>('[name=source_id]')!.addEventListener('change',e2=>{const id=(e2.target as HTMLSelectElement).value;dialog.close();editSupplicant(eid,id);});dialog.querySelector<HTMLSelectElement>('[name=template_id]')!.addEventListener('change',e2=>{const id=(e2.target as HTMLSelectElement).value;const selected=id?state.radius.templates[id].profile:profile;dialog.querySelector<HTMLSelectElement>('[name=method]')!.value=selected?.method??'none';dialog.querySelector('#profile-fields')!.innerHTML=supplicantFields(selected,selected?.method??'none');});}
function radiusSessionAction(id:string,action:string){const session=state.authentication_sessions.find(s=>s.id===id);if(!session)return;const p=state.ports[session.port_id];form(action==='restart'?'Restart authentication':'Reauthenticate session',`<p>${esc(session.mac)} on ${esc(p.name)}${p.authentication.host_mode==='multi-host'?' supplies the shared service for this port':''}.</p><p>${action==='restart'?'The current service ends and its temporary authorization is removed.':'Still-valid access remains during the renewal.'} Physical carrier is unchanged.</p>`,async (_f,commit)=>{await commit(`/radius/sessions/${encodeURIComponent(id)}`,'POST',{action});},action==='restart'?'Restart authentication':'Reauthenticate');}
function addPort(){form('Add port',`${input('Name (optional)','name','','text','maxlength="255" placeholder="Automatic Ethernet name"')}<div class="form-grid">${input('Speed (bits/s)','speed',1000000000,'number','min="1" max="400000000000" required')}${input('MTU','mtu',1500,'number','min="64" max="9216" required')}</div>`,async (f,commit)=>{const d=data(f),result=await commit('/ports','POST',{...(d.name?{name:d.name}:{}),speed:Number(d.speed),mtu:Number(d.mtu)});if(result){selected=result.id;page='overview';}return 'Port added';},'Add port');}
function editPort(id:string){
  const p=state.ports[id];let untaggedEdited=false;
  const parseVlans=(value:FormDataEntryValue)=>String(value).trim()?String(value).split(',').map(x=>Number(x.trim())):[];
  form(`Configure ${esc(p.name)}`,`<div class="form-grid">${input('Name','name',p.name)}${input('Alias','alias',p.alias)}${select('Attachment mode','mode',opt('direct','Direct · one endpoint',p.mode==='direct')+opt('shared','Shared · explicit partner',p.mode==='shared'))}${select('Port VLAN ID (PVID)','pvid',values(state.vlans).map(v=>opt(v.vid,`${v.vid} · ${v.name}`,p.pvid===v.vid)).join(''))}${input('Allowed VLANs (configured, comma-separated)','admitted',p.admitted.join(', '))}${input('Untagged VLANs (comma-separated, optional)','untagged',p.untagged.join(', '))}${input('Forbidden VLANs (comma-separated, optional)','forbidden',p.forbidden.join(', '))}${input('Speed (bits/s)','speed',p.speed,'number','min="1"')}${input('MTU','mtu',p.mtu,'number','min="64" max="9216"')}</div><div class="form-grid">${select('Port access control','auth_control',opt('force-authorized','Force authorized',p.authentication.control==='force-authorized')+opt('auto','Auto (authentication required)',p.authentication.control==='auto')+opt('force-unauthorized','Force unauthorized',p.authentication.control==='force-unauthorized'))}${select('Authentication method','auth_method',opt('dot1x','802.1X only',p.authentication.method==='dot1x')+opt('mab','MAB only',p.authentication.method==='mab')+opt('dot1x-mab','802.1X with MAB fallback',p.authentication.method==='dot1x-mab'))}${select('Authentication host mode','auth_host_mode',opt('single-host','Single-host',p.authentication.host_mode==='single-host')+opt('multi-auth','Multi-auth (per-MAC authentication)',p.authentication.host_mode==='multi-auth')+opt('multi-host','Multi-host (one authenticated owner)',p.authentication.host_mode==='multi-host'))}</div><div class="checks">${check('MAB fallback after no supplicant response','auth_no_supplicant',p.authentication.fallback_no_supplicant)}${check('MAB fallback after RADIUS Access-Reject','auth_reject',p.authentication.fallback_reject)}${check('Enable port','admin_up',p.admin_up)}${check('Force link down','forced_down',p.forced_down)}${check('Shared link partner present','shared_partner',p.shared_partner)}${check('Send standard link notifications','link_notifications',p.link_notifications)}</div><p class="hint">PVID and untagged VLANs must be allowed; forbidden VLANs cannot be allowed. Changing PVID updates its previous untagged membership unless you edit Untagged VLANs explicitly. Untagged and forbidden lists may be empty.</p>`,async (f,commit)=>{
    const d=data(f),payload:any={name:d.name,alias:d.alias,mode:d.mode,pvid:Number(d.pvid),admitted:parseVlans(d.admitted),forbidden:parseVlans(d.forbidden),speed:Number(d.speed),mtu:Number(d.mtu),admin_up:!!d.admin_up,forced_down:!!d.forced_down,shared_partner:!!d.shared_partner,link_notifications:!!d.link_notifications,authentication:{control:d.auth_control,method:d.auth_method,host_mode:d.auth_host_mode,fallback_no_supplicant:!!d.auth_no_supplicant,fallback_reject:!!d.auth_reject}};
    if(untaggedEdited)payload.untagged=parseVlans(d.untagged);
    await commit(`/ports/${id}`,'PATCH',payload);
  });
  const pvid=dialog.querySelector<HTMLSelectElement>('[name=pvid]')!,untagged=dialog.querySelector<HTMLInputElement>('[name=untagged]')!;
  untagged.addEventListener('input',()=>{untaggedEdited=true;});
  pvid.addEventListener('change',()=>{
    if(!untaggedEdited){const next=Number(pvid.value);untagged.value=(next===p.pvid?p.untagged:[...new Set([...p.untagged.filter(v=>v!==p.pvid),next])].sort((a,b)=>a-b)).join(', ');}
  });
}
function sourceRow(s?:Source){return `<div class="source-row" data-source-id="${esc(s?.id??'')}">${input('MAC address','mac',s?.mac??'','text','required placeholder="02:00:00:00:00:10"')}${input('VLAN tag / untagged','tag',s?.tag??'untagged')}${input('Initial delay (ms)','delay',s?.initial_delay_ms??1000,'number','min="1" required')}${input('Interval (ms)','interval',s?.interval_ms??30000,'number','min="1" required')}${input('Frame size (bytes)','octets',s?.octets??64,'number','min="64" max="9216" required')}<button type="button" class="remove-source danger" aria-label="Remove source">×</button></div>`;}
function editEndpoint(id?:string){const e=id?state.endpoints[id]:undefined;form(e?'Edit endpoint':'Create endpoint',`${input('Display name','name',e?.name??'','text','required maxlength="255"')}${check('Generate simulated traffic','active',e?.active??true)}<div class="section-label">TRAFFIC SOURCES</div><div id="source-rows">${e?e.sources.map(s=>sourceRow(s)).join(''):sourceRow()}</div><button type="button" id="add-source">+ Add source</button><label class="metadata">Metadata (JSON object, optional)<textarea name="metadata" rows="3">${esc(JSON.stringify(e?.metadata??{},null,2))}</textarea></label>`,async (f,commit)=>{const d=data(f);const sources=[...f.querySelectorAll<HTMLElement>('.source-row')].map(row=>{const v=(name:string)=>row.querySelector<HTMLInputElement>(`[name=${name}]`)!.value;const source:any={mac:v('mac'),tag:v('tag')==='untagged'?'untagged':Number(v('tag')),initial_delay_ms:Number(v('delay')),interval_ms:Number(v('interval')),octets:Number(v('octets'))};if(row.dataset.sourceId)source.id=row.dataset.sourceId;return source;});await commit(id?`/endpoints/${id}`:'/endpoints',id?'PATCH':'POST',{name:d.name,active:!!d.active,metadata:JSON.parse(String(d.metadata)),sources});},e?'Save endpoint':'Create endpoint');
  dialog.querySelector('#add-source')!.addEventListener('click',()=>dialog.querySelector('#source-rows')!.insertAdjacentHTML('beforeend',sourceRow()));
}
function attachment(id?:string,port?:string){if(!values(state.ports).length){form('Attach endpoint','<p>No ports available. Add a port before connecting an endpoint.</p><button type="button" id="attachment-add-port">Add port</button>',async()=>{},'Connect endpoint');dialog.querySelector<HTMLButtonElement>('[type=submit]')!.disabled=true;dialog.querySelector('#attachment-add-port')!.addEventListener('click',addPort);return;}const eps=values(state.endpoints);if(!eps.length){editEndpoint();return;}form('Attach or move endpoint',`${select('Endpoint','endpoint',eps.map(e=>opt(e.id,e.name,e.id===id)).join(''))}${select('Destination port','port',values(state.ports).map(p=>opt(p.id,`${p.name} · ${p.mode} · ${p.attachments.length} attached`,p.id===(port??state.attachments[id??'']))).join(''))}<p class="hint">Direct ports accept one endpoint.</p>${id&&state.attachments[id]?'<button type="submit" formnovalidate id="detach" class="danger">Disconnect endpoint</button>':''}`,async (f,commit,submitter)=>{if(submitter?.id==='detach'){await commit(`/endpoints/${id}/attachment`,'DELETE');return 'Endpoint disconnected';}const d=data(f);await commit(`/endpoints/${d.endpoint}/attachment`,'PUT',{port_id:d.port});},'Connect endpoint');
  const detach=dialog.querySelector('#detach');if(detach){const footer=dialog.querySelector('footer')!;footer.append(detach);footer.style.flexWrap='wrap';} // Connect stays first for implicit Enter; all actions fit narrow dialogs.
}
function editSwitchSettings(){const s=state.switch;form('Switch settings',`<div class="form-grid">${input('System name','name',s.name)}${input('Contact','contact',s.contact)}${input('Location','location',s.location)}${input('Bridge base MAC','base_mac',s.base_mac)}${input('MAC aging time (simulation seconds)','aging_seconds',s.aging_seconds,'number','min="10" max="1000000"')}${input('Dynamic FDB capacity','fdb_limit',s.fdb_limit,'number','min="1" max="100000"')}</div>`,async (f,commit)=>{const d=data(f);await commit('/switch','PATCH',{name:d.name,contact:d.contact,location:d.location,base_mac:d.base_mac,aging_seconds:Number(d.aging_seconds),fdb_limit:Number(d.fdb_limit)});});}
// Quick setup applies changes in order. A retry edits the community created by this dialog.
function quickSetup(){const s=state.switch;let revision=state.configuration_revision;
  let credentialId=quickSetupCredential&&state.credentials[quickSetupCredential]?quickSetupCredential:undefined;
  form('Quick SNMP setup',`<div class="form-grid">${input('System object ID (sysObjectID)','oid',s.identity.sys_object_id??'','text','required placeholder="Full numeric OID"')}${input('Read-only community','community','','password','required autocomplete="new-password"')}</div><p class="hint">The system object ID identifies this device to SNMP managers. It must be a full numeric OID under a Private Enterprise Number your organization has registered with IANA, followed by a device number of your choice.</p>`,async (f,commit)=>{
    const d=data(f);
    const apply=async(name:string,path:string,method:string,body:unknown)=>{
      try{const result=await commit(path,method,body,revision);if(result)revision=result.configuration_revision;return result;}
      catch(err){throw Error(`${name}: ${(err as Error).message}`);}
    };
    if(!await apply('System object ID','/switch','PATCH',{identity:{sys_descr:s.identity.sys_descr,sys_object_id:String(d.oid).trim()}}))return;
    const credential=await apply('Community',credentialId?`/snmp/credentials/${encodeURIComponent(credentialId)}`:'/snmp/credentials',credentialId?'PUT':'POST',{label:'Read-only community',version:'2c',community:d.community,enabled:true,polling:{enabled:true,view_id:'all',networks:[]},writing:{enabled:false,view_id:null,networks:[]}});
    if(!credential)return;
    quickSetupCredential=credentialId=credential.id;
    if(!await apply('Enable SNMP','/snmp/settings','PATCH',{enabled:true}))return;
    const status=await api('/snmp/status');
    if(!status.ready){
      const message=status.reason==='listener_bind_failed'
        ? 'Could not bind the SNMP listener. Free the UDP port and retry, or check the listen address and port under SNMP service → Configure.'
        : `SNMP listener is not ready (${status.reason}). Check SNMP service and retry.`;
      throw Error(`Enable SNMP: ${message} Nothing was saved to startup configuration.`);
    }
    if(!await apply('Save configuration','/switch/save','POST',{}))return;
    quickSetupCredential=undefined;
    return 'SNMP is set up and saved';
  },'Set up SNMP');
}
function editIdentity(){const s=state.switch;form('SNMP identity',`<div class="form-grid">${input('System object ID (sysObjectID)','oid',s.identity.sys_object_id??'','text','placeholder="Full numeric OID"')}${input('System description','descr',s.identity.sys_descr)}${select('BRIDGE-MIB VLAN','legacy_vlan',values(state.vlans).map(v=>opt(v.vid,`${v.vid} · ${v.name}`,v.vid===s.legacy_vlan)).join(''))}${input('Notification queue capacity','queue_limit',s.queue_limit,'number','min="1" max="10000"')}</div><p class="hint">Enter a full numeric OID. Leaving it blank disables SNMP listening and trap sends.</p>`,async (f,commit)=>{const d=data(f);await commit('/switch','PATCH',{identity:{sys_descr:d.descr,sys_object_id:d.oid||null},legacy_vlan:Number(d.legacy_vlan),queue_limit:Number(d.queue_limit)});});}
function credentialData(d:Record<string,FormDataEntryValue>){
  const payload:any={label:d.label,version:d.version};
  if(d.version==='2c'){if(d.community)payload.community=d.community;}
  else{payload.username=d.username;payload.security_level=d.security_level;if(d.auth_protocol)payload.auth_protocol=d.auth_protocol;if(d.priv_protocol)payload.priv_protocol=d.priv_protocol;if(d.auth_key)payload.auth_key=d.auth_key;if(d.priv_key)payload.priv_key=d.priv_key;}
  return payload;
}
function credentialProtocol(container:HTMLElement,version:string,c?:any){
  if(version==='2c'){container.innerHTML=input('Community','community','','password','autocomplete="new-password"');return;}
  container.innerHTML=`${input('Username','username',c?.username??'')}${select('Security level','security_level',securityOptions(c?.security_level??'authPriv'))}<div class="credential-keys"><div data-security="auth" class="form-grid">${select('Authentication algorithm','auth_protocol',Object.entries(authProtocols).map(([v,label])=>opt(v,label,v===(c?.auth_protocol??'sha256'))).join(''))}<div class="credential-secret"></div></div><div data-security="priv" class="form-grid">${select('Encryption algorithm','priv_protocol',Object.entries(privProtocols).map(([v,label])=>opt(v,label,v===(c?.priv_protocol??'aes128'))).join(''))}<div class="credential-secret"></div></div><p class="hint security-warning" role="status"></p></div>`;
  const level=container.querySelector<HTMLSelectElement>('[name=security_level]')!;
  const auth=container.querySelector<HTMLSelectElement>('[name=auth_protocol]')!,priv=container.querySelector<HTMLSelectElement>('[name=priv_protocol]')!;
  const warning=container.querySelector<HTMLElement>('.security-warning')!;
  const showWarning=()=>{
    const notices=[];
    if(level.value==='noAuthNoPriv')notices.push('No authentication or encryption. SNMP data is sent in plaintext.');
    else if(level.value==='authNoPriv')notices.push('No encryption. Authenticated SNMP data is sent in plaintext.');
    const legacy=[];
    if(level.value!=='noAuthNoPriv'&&['md5','sha1'].includes(auth.value))legacy.push(auth.value==='md5'?'MD5':'SHA-1');
    if(level.value==='authPriv'&&priv.value==='des')legacy.push('DES');
    if(legacy.length)notices.push(`${legacy.join(' and ')} ${legacy.length===1?'is':'are'} legacy; use only for compatibility.`);
    warning.textContent=notices.join(' ');warning.hidden=!notices.length;
  };
  const renderKeys=()=>{
    for(const [use,active,label] of [['auth',level.value!=='noAuthNoPriv','Authentication passphrase'],['priv',level.value==='authPriv','Privacy passphrase']] as const){
      const section=container.querySelector<HTMLElement>(`[data-security=${use}]`)!;
      section.hidden=!active;section.querySelector<HTMLSelectElement>('select')!.disabled=!active;
      section.querySelector('.credential-secret')!.innerHTML=active?input(label,`${use}_key`,'','password','autocomplete="new-password"'):'';
    }
    showWarning();
  };
  auth.addEventListener('change',showWarning);priv.addEventListener('change',showWarning);
  level.addEventListener('change',renderKeys);renderKeys();
}
function accessEditor(container:HTMLElement,policy:any){
  const saved=policy??defaultAccess();
  container.innerHTML=select('Access','access_mode',['none','read','read-write','write'].map(m=>opt(m,{'none':'None (traps only)','read':'Read','read-write':'Read/write','write':'Write only'}[m],m===accessMode(saved))).join(''))+
    (['polling','writing'] as const).map(use=>{
      const p=saved[use],label=use==='polling'?'Read':'Write',views=values(state.views);
      const options=(use==='writing'?opt('','Select a view',p.view_id===null):'')+(p.view_id!==null&&!views.some(v=>v.id===p.view_id)?opt(p.view_id,'Missing view',true):'')+views.map(v=>opt(v.id,v.name,v.id===p.view_id)).join('');
      return `<div data-access-section="${use}" class="form-grid">${select(`${label} view`,`${use}_view`,options)}${input(`${label} source networks (optional)`,`${use}_networks`,p.networks.join(', '))}</div>`;
    }).join('')+'<p class="hint">Empty source networks allow any source IP.</p>';
  const mode=container.querySelector<HTMLSelectElement>('[name=access_mode]')!;
  const active=(use:string)=>use==='polling'?['read','read-write'].includes(mode.value):['write','read-write'].includes(mode.value);
  const show=()=>container.querySelectorAll<HTMLElement>('[data-access-section]').forEach(el=>el.style.display=active(el.dataset.accessSection!)?'':'none');
  mode.addEventListener('change',show);show();
  return ()=>{
    const result:any={};
    for(const use of ['polling','writing'] as const){
      const before=saved[use],enabled=active(use),patch:any={};
      if(enabled!==before.enabled)patch.enabled=enabled;
      if(enabled){
        const value=container.querySelector<HTMLSelectElement>(`[name=${use}_view]`)!.value;
        const view_id=use==='writing'?(value||null):value;
        const networks=container.querySelector<HTMLInputElement>(`[name=${use}_networks]`)!.value.split(',').map(v=>v.trim()).filter(Boolean);
        if(view_id!==before.view_id)patch.view_id=view_id;
        if(JSON.stringify(networks)!==JSON.stringify(before.networks))patch.networks=networks;
      }
      if(Object.keys(patch).length)result[use]=patch;
    }
    return result;
  };
}
function editCredential(id?:string,initialVersion='2c'){
  const c=id?state.credentials[id]:undefined,consumers=c?values(state.targets).filter(t=>t.credential_id===id):[];
  let readAccess=()=>({});
  form(c?'Edit credential':initialVersion==='3'?'Add user':'Add community',`${c?`<p>Trap destinations: ${esc(consumers.map(destinationLabel).join(', ')||'none')}.</p>`:''}<div class="form-grid">${input('Label','label',c?.label??'','text','required')}${select('SNMP version','version',opt('2c','v2c',(c?.version??initialVersion)==='2c')+opt('3','v3',(c?.version??initialVersion)==='3'))}</div><div id="credential-protocol" class="form-grid"></div><div id="credential-access"></div>${check('Credential enabled','enabled',c?.enabled??true)}<p class="hint">Blank secret fields preserve existing secrets when editing the same SNMP version.</p>`,async (f,commit)=>{
    const d=data(f),payload:any={...credentialData(d),enabled:!!d.enabled};
    const converting=!!c&&d.version!==c.version;
    if(d.version==='3'){
      const choice=String(d.group_choice);
      if(converting&&choice==='')throw Error('Choose incoming access for the protocol change.');
      if(choice==='keep')payload.access_transfer='keep';
      else if(converting&&choice==='none')payload.access_transfer='none';
      else{
        const group_id=choice==='none'?null:choice.slice(6);
        if(converting||!c||group_id!==c.group_id)payload.group_id=group_id;
      }
    }else if(converting){
      if(!d.access_transfer)throw Error('Choose incoming access for the protocol change.');
      payload.access_transfer=d.access_transfer;
    }else Object.assign(payload,readAccess());
    await commit(id?`/snmp/credentials/${id}`:'/snmp/credentials',id?'PUT':'POST',payload);
  });
  const protocol=dialog.querySelector<HTMLDivElement>('#credential-protocol')!,version=dialog.querySelector<HTMLSelectElement>('[name=version]')!,access=dialog.querySelector<HTMLDivElement>('#credential-access')!;
  function renderAccess(){
    const converting=!!c&&version.value!==c.version;
    if(version.value==='3'){
      const selected=converting?'':c?.group_id?`group:${c.group_id}`:'none';
      access.innerHTML=select('Group','group_choice',(converting?opt('','Choose incoming access',true)+opt('keep','Keep current access (create group)'):'')+opt('none','None (traps only)',selected==='none')+values(state.groups).map(g=>opt(`group:${g.id}`,`${g.label} · ${accessLabel(g)} · minimum ${g.minimum_security_level}`,selected===`group:${g.id}`)).join(''))+'<p class="hint" id="group-profile-hint"></p>';
      const group=access.querySelector<HTMLSelectElement>('[name=group_choice]')!;
      group.required=converting;
      const hint=()=>{
        const profile=protocol.querySelector<HTMLSelectElement>('[name=security_level]')!.value,g=state.groups[group.value.slice(6)],levels=['noAuthNoPriv','authNoPriv','authPriv'];
        access.querySelector('#group-profile-hint')!.textContent=g&&levels.indexOf(profile)<levels.indexOf(g.minimum_security_level)?"This user's security level does not meet the group's minimum; incoming management is unavailable.":group.value==='keep'?'Creates a group from the saved community access.':'No group means no incoming access.';
      };
      group.addEventListener('change',hint);protocol.onchange=hint;hint();
    }else{
      protocol.onchange=null;
      if(converting){
        access.innerHTML=select('Incoming access','access_transfer',opt('','Choose incoming access',true)+opt('keep','Keep current access')+opt('none','None (traps only)'))+'<p class="hint">Keeping access copies the group policy into this community. Access can become usable even if the old user did not meet the group minimum.</p>';
        access.querySelector<HTMLSelectElement>('[name=access_transfer]')!.required=true;
      }else readAccess=accessEditor(access,c);
    }
  }
  const renderProtocol=()=>{credentialProtocol(protocol,version.value,c?.version===version.value?c:undefined);renderAccess();};
  version.addEventListener('change',renderProtocol);renderProtocol();
}
function editGroup(id?:string){
  const g=id?state.groups[id]:undefined,members=values(state.credentials).filter(c=>c.version==='3'&&c.group_id===id);
  let readAccess=()=>({});
  form(g?'Edit group':'Add group',`${input('Label','label',g?.label??'','text','required')}${select('Minimum security level','minimum_security_level',securityOptions(g?.minimum_security_level??'authPriv'))}<div id="group-access"></div><p>Members: ${esc(members.map(c=>`${c.label} (${c.security_level}${c.enabled?'':', disabled'})`).join(', ')||'none')}.</p><p class="hint" id="group-members-hint"></p><p class="hint">Changes apply to every member; each user keeps its configured security level.</p>`,async (f,commit)=>{
    const d=data(f);await commit(id?`/snmp/groups/${id}`:'/snmp/groups',id?'PUT':'POST',{label:d.label,minimum_security_level:d.minimum_security_level,...readAccess()});
  });
  readAccess=accessEditor(dialog.querySelector<HTMLDivElement>('#group-access')!,g);
  const minimum=dialog.querySelector<HTMLSelectElement>('[name=minimum_security_level]')!;
  const showMismatch=()=>{
    const levels=['noAuthNoPriv','authNoPriv','authPriv'],below=members.filter(c=>levels.indexOf(c.security_level)<levels.indexOf(minimum.value));
    dialog.querySelector('#group-members-hint')!.textContent=below.length?`Below selected minimum: ${below.map(c=>c.label).join(', ')}. These users cannot use this group's incoming access.`:'';
  };
  minimum.addEventListener('change',showMismatch);showMismatch();
}
function editTarget(id?:string){
  const t=id?state.targets[id]:undefined,initial=t?state.credentials[t.credential_id]:undefined;
  form(t?'Edit trap destination':'Add trap destination',`<div class="form-grid">${input('Destination IP address','address',t?.address??'127.0.0.1','text','required')}${input('UDP port','port',t?.port??162,'number','min="1" max="65535"')}${select('SNMP version','version',opt('2c','v2c',initial?.version!=='3')+opt('3','v3',initial?.version==='3'))}${select('Credential','credential_mode',opt('existing','Select existing')+opt('new','Create new'))}</div><div id="target-credential"></div>${input('Local source IP address (optional)','source_address',t?.source_address??'')}<div class="checks">${check('Destination enabled','enabled',t?.enabled??true)}${['coldStart','linkUp','linkDown'].map(kind=>check(kind,kind,t?.types.includes(kind)??true)).join('')}</div>`,async (f,commit)=>{
    const d=data(f);const payload:any={address:d.address,port:Number(d.port),source_address:d.source_address||null,enabled:!!d.enabled,types:['coldStart','linkUp','linkDown'].filter(k=>d[k])};
    if(d.credential_mode==='new')payload.new_credential=credentialData(d);else payload.credential_id=d.credential_id;
    await commit(id?`/notifications/targets/${id}`:'/notifications/targets',id?'PUT':'POST',payload);
  });
  const version=dialog.querySelector<HTMLSelectElement>('[name=version]')!,mode=dialog.querySelector<HTMLSelectElement>('[name=credential_mode]')!,fields=dialog.querySelector<HTMLDivElement>('#target-credential')!;
  function renderChoice(){
    const choices=values(state.credentials).filter(c=>c.version===version.value);
    if(!choices.length)mode.value='new';
    if(mode.value==='existing')fields.innerHTML=select('Saved credential','credential_id',choices.map(c=>opt(c.id,`${c.label}${c.enabled?'':' (disabled)'}`,c.id===t?.credential_id)).join(''));
    else{
      fields.innerHTML=`${input('Label','label','','text','required')}<div class="inline-protocol form-grid"></div><p class="hint">New communities have no incoming access; new users have no group.</p>`;
      // This fragment is recreated on every version/mode change; unsaved keys are not carried over.
      credentialProtocol(fields.querySelector<HTMLDivElement>('.inline-protocol')!,version.value);
    }
  }
  mode.addEventListener('change',renderChoice);version.addEventListener('change',renderChoice);renderChoice();
}

app.addEventListener('change',e=>{const el=e.target as HTMLInputElement;if(el.id==='event-follow'){if(el.checked){historyView.follow=true;historyView.page=0;window.scrollTo(0,0);}else historyPause();render();}else if(el.id==='event-group'){historyPause();historyView.group=el.checked;render();}else if(el.id==='event-category'||el.id==='event-outcome'){historyPause();historyView[el.id==='event-category'?'category':'outcome']=el.value;historyView.page=0;render();}});
app.addEventListener('input',e=>{const el=e.target as HTMLInputElement;if(el.id==='event-subject'||el.id==='event-text'){historyPause();historyView[el.id==='event-subject'?'subject':'text']=el.value;historyView.page=0;const pos=el.selectionStart;render();const next=document.getElementById(el.id) as HTMLInputElement;next.focus();next.setSelectionRange(pos,pos);}});
app.addEventListener('click',e=>{if(page==='events'&&(e.target as HTMLElement).closest('.event-list summary')){historyPause();const follow=document.querySelector<HTMLInputElement>('#event-follow');if(follow)follow.checked=false;}});
window.addEventListener('scroll',()=>{if(page==='events'&&historyView.follow&&scrollY>350){historyPause();const follow=document.querySelector<HTMLInputElement>('#event-follow');if(follow)follow.checked=false;}},{passive:true});
document.addEventListener('click',e=>{if(!simulation()?.contains(e.target as Node))closeSimulation();});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&simulation()?.open){e.preventDefault();closeSimulation(true);}});
app.addEventListener('input',e=>{if((e.target as HTMLElement).id==='search'){search=(e.target as HTMLInputElement).value;const pos=(e.target as HTMLInputElement).selectionStart;render();const el=document.querySelector<HTMLInputElement>('#search')!;el.focus();el.setSelectionRange(pos,pos);}});
dialog.addEventListener('click',e=>{const target=(e.target as HTMLElement).closest('.remove-source');if(target)target.closest('.source-row')?.remove();});
dialog.addEventListener('close',()=>{if(ready)void refresh();});
app.addEventListener('click',async e=>{const target=(e.target as HTMLElement).closest<HTMLElement>('[data-action]');if(!target)return;const a=target.dataset.action!,id=target.dataset.id!;if(!actionAllowed(a)){e.preventDefault();return;}try{
  if(a==='nav'){closeSimulation();page=id;search='';render();}
  else if(a==='event-port'){selected=id;page='overview';render();document.querySelector('.port-detail')?.scrollIntoView({block:'start'});}
  else if(a==='event-client'){selected=id;page='overview';render();const row=document.querySelector<HTMLElement>(`[data-client-mac="${CSS.escape(target.dataset.mac??'')}"]`);(row??document.querySelector('.port-detail'))?.scrollIntoView({block:'center'});}
  else if(a==='event-endpoint'){page='endpoints';search=state.endpoints[id]?.name??'';render();}
  else if(a==='event-latest'){historyView.follow=true;historyView.page=0;window.scrollTo(0,0);render();}
  else if(a==='event-next'||a==='event-previous'){historyPause();historyView.page+=a==='event-next'?1:-1;render();}
  else if(a==='select-port'){selected=id;render();}
  else if(a==='new-port')addPort();
  else if(a==='delete-port'){const p=state.ports[id];form(`Delete ${esc(p.name)}`,`<p>Delete port <b>${esc(p.name)}</b> (ifIndex ${p.if_index}) permanently? Attached endpoints will be disconnected; their library entries, sources and supplicant profiles are kept.</p>`,async (_f,commit)=>{await commit(`/ports/${id}`,'DELETE');return 'Port deleted';},'Delete port');}
  else if(a==='new-endpoint')editEndpoint();else if(a==='edit-endpoint')editEndpoint(id);else if(a==='edit-port')editPort(id);
  else if(a==='attachment')attachment(id);else if(a==='attach-port')attachment(undefined,id);
  else if(a==='detach'){if(disconnecting.has(id))return;disconnecting.add(id);render();try{await write(`/endpoints/${id}/attachment`,'DELETE');toast('Endpoint disconnected');}finally{disconnecting.delete(id);render();}}
  else if(a==='viewer-access')await editViewerAccess();
  else if(a==='switch-settings')editSwitchSettings();else if(a==='identity')editIdentity();else if(a==='quick-setup')quickSetup();else if(a==='credential')editCredential(id||undefined);else if(a==='user')editCredential(undefined,'3');else if(a==='group')editGroup(id||undefined);else if(a==='target')editTarget(id||undefined);
  else if(a==='accounting-settings')editAccountingSettings();
  else if(a==='accounting-target')editRadiusServer(id||undefined,true);
  else if(a==='dynamic-settings')editDynamicSettings();
  else if(a==='dynamic-sender')editDynamicSender(id||undefined);
  else if(a==='accounting-target-delete'||a==='dynamic-sender-delete'){form(a==='accounting-target-delete'?'Delete accounting server':'Delete dynamic authorization client','<p>Queued work using this configuration is canceled; other grants are retained.</p>',async (_f,commit)=>{await commit(a==='accounting-target-delete'?`/radius/accounting/targets/${encodeURIComponent(id)}`:`/radius/dynamic/senders/${encodeURIComponent(id)}`,'DELETE',{});},'Delete');}
  else if(a==='radius-settings')editRadiusSettings();
  else if(a==='radius-server')editRadiusServer(id||undefined);
  else if(a==='radius-material')editRadiusMaterial(id||undefined);
  else if(a==='radius-template')editRadiusTemplate(id||undefined);
  else if(a==='supplicants')editSupplicant(id);
  else if(a==='radius-restart'||a==='radius-reauthenticate')radiusSessionAction(id,a==='radius-restart'?'restart':'reauthenticate');
  else if(a==='radius-server-delete'||a==='radius-material-delete'||a==='radius-template-delete'){const family=a==='radius-server-delete'?'servers':a==='radius-material-delete'?'materials':'templates';form('Delete RADIUS record','<p>Existing references must be removed first. Other records and credentials are retained.</p>',async (_f,commit)=>{await commit(`/radius/${family}/${encodeURIComponent(id)}`,'DELETE',{});},'Delete');}
  else if(a==='pause'||a==='resume')await write('/clock/'+a,'POST');
  else if(a==='cancel-advance'){await write(`/clock/advance/${id}/cancel`,'POST');toast('Remaining advance canceled');}
  else if(a==='advance1'){if(!state.paused)throw Error('Pause the clock before manual advancement.');const result=await write('/clock/advance','POST',{duration_ms:1000});if(result.advance?.status==='waiting')toast('Advance waiting for authentication');}
  else if(a==='advance'){if(!state.paused)throw Error('Pause the clock before manual advancement.');closeSimulation(true);form('Advance simulation time',input('Duration (milliseconds)','duration',1000,'number','min="1" max="86400000"'),async (f,commit)=>{const result=await commit('/clock/advance','POST',{duration_ms:Number(data(f).duration)});return result?.advance?.status==='waiting'?'Advance waiting for authentication':'Advance completed';},'Advance time');}
  else if(a==='clone')form('Clone endpoint',`${input('Display name','name',state.endpoints[id].name+' copy')}${check('Preserve MACs for duplication testing','preserve_macs',false)}`,async (f,commit)=>{const d=data(f);await commit(`/endpoints/${id}/clone`,'POST',{name:d.name,preserve_macs:!!d.preserve_macs});},'Clone endpoint');
  else if(a==='new-vlan'||a==='edit-vlan')form(a==='new-vlan'?'Add VLAN':'Rename VLAN',`${a==='new-vlan'?input('VLAN ID','vid','','number','min="1" max="4094" required'):''}${input('Name','name',state.vlans[id]?.name??'')}`,async (f,commit)=>{const d=data(f);await commit(a==='new-vlan'?'/vlans':`/vlans/${id}`,a==='new-vlan'?'POST':'PATCH',a==='new-vlan'?{vid:Number(d.vid),name:d.name}:{name:d.name});});
  else if(a==='delete-vlan'){const p=await api(`/vlans/${id}/deletion-preview`);form(`Delete VLAN ${id}`,`<p>These ingress PVIDs fall back to VLAN 1:</p><p><b>${esc(p.fallback_ports.join(', ')||'None')}</b></p><p>Membership is removed from:</p><p><b>${esc(p.membership_ports.join(', ')||'None')}</b></p><p class="hint">Only learning in the deleted FDB is removed. Explicit endpoint tags remain unchanged.</p>`,async (_f,commit)=>{await commit(`/vlans/${id}`,'DELETE',{});},'Delete VLAN',p.configuration_revision);}
  else if(a==='delete-endpoint'||a==='delete-credential'||a==='delete-target'||a==='delete-view'||a==='delete-group'){const route=({'delete-endpoint':'endpoints','delete-credential':'snmp/credentials','delete-target':'notifications/targets','delete-view':'snmp/views','delete-group':'snmp/groups'} as any)[a];form('Delete saved record','<p>This removes the selected configuration record. Referenced credentials, groups, views, and attached endpoints must be disconnected first.</p>',async (_f,commit)=>{await commit(`/${route}/${id}`,'DELETE',{});},'Delete record');}
  else if(a==='clear')form('Clear dynamic MAC entries',`${select('Port scope','port',opt('','All ports')+values(state.ports).map(p=>opt(p.id,p.name)).join(''))}${select('VLAN scope','vid',opt('','All VLANs')+values(state.vlans).map(v=>opt(v.vid,`${v.vid} · ${v.name}`)).join(''))}<p class="hint">Matching entries are removed. Traffic-enabled sources can relearn after their initial delay.</p>`,async (f,commit)=>{const d=data(f);await commit('/fdb/clear','POST',{port_id:d.port||null,vid:d.vid?Number(d.vid):null});},'Clear matching entries');
  else if(a==='snmp')form('SNMP listener',`${check('Enable SNMP','enabled',state.snmp.enabled)}<div class="form-grid">${input('Listen IP address','host',state.snmp.host)}${fixedPortField('snmp',state.snmp.port,'SWITCHLAB_SNMP_PORT')}${input('Maximum response varbinds','max_varbinds',state.snmp.max_varbinds,'number','min="1" max="1000"')}</div><p class="hint">The listener starts when enabled with identity and an enabled community or user with read or write access. New Docker configurations use 0.0.0.0; native configurations use 127.0.0.1. Saved addresses are retained.</p>`,async (f,commit)=>{const d=data(f);await commit('/snmp/settings','PATCH',{enabled:!!d.enabled,host:d.host,...(state.fixed_ports.snmp?{}:{port:Number(d.port)}),max_varbinds:Number(d.max_varbinds)});});
  else if(a==='view'){const v=state.views[id];form(v?'Edit OID view':'Add OID view',`${input('Name','name',v?.name??'')}${input('Included numeric OID prefixes (comma-separated)','includes',v?.includes.join(', ')??'1')}`,async (f,commit)=>{const d=data(f);await commit(id?`/snmp/views/${id}`:'/snmp/views',id?'PUT':'POST',{...(id?{id}:{}),name:d.name,includes:String(d.includes).split(',').map(v=>v.trim())});});}
  else if(a==='test-target'){await write(`/notifications/targets/${id}/test`,'POST');toast('Test coldStart queued. See event history for send status.');}
  else if(a==='save-configuration'){const revision=state.configuration_revision;(target as HTMLButtonElement).disabled=true;try{await write('/switch/save','POST',{},revision);toast('Configuration saved');}finally{if(target.isConnected)(target as HTMLButtonElement).disabled=!state.configuration_status.unsaved;}}
  else if(a==='reboot')form('Reboot switch','<p>Discard unsaved switch settings and restore saved configuration. Reset dynamic MAC entries, counters, uptime and source delays. Clients, connections and clock mode are retained.</p>',async (_f,commit)=>{await commit('/switch/reboot','POST',{});},'Reboot switch');
  else if(a==='export'){const scenario=await api('/scenarios/export');const url=URL.createObjectURL(new Blob([JSON.stringify(scenario,null,2)],{type:'application/json'}));const link=document.createElement('a');link.href=url;link.download='switchlab-scenario.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  else if(a==='import')form('Import lab scenario',`<label>Scenario JSON<input name="file" type="file" accept=".json" required></label><p class="hint">Use an export from this switch. Import replaces the scenario but preserves deployment identity, credentials and trap destinations.</p>`,async (f,commit)=>{const file=(f.querySelector('[name=file]') as HTMLInputElement).files![0];if(file.size>8*1024*1024)throw Error('File exceeds 8 MiB');await commit('/scenarios/import','POST',{scenario:JSON.parse(await file.text())});},'Apply scenario');
  else if(a==='logout'){await api('/auth/logout','POST',{});clearSession();await authenticate();}
}catch(err){toast((err as Error).message,true);}});

void authenticate().catch(e=>toast(e.message,true));
// Applied switch settings are lost on restart unless saved; warn before leaving with them unsaved.
addEventListener('beforeunload',e=>{if(ready&&state?.configuration_status?.unsaved&&can('configuration:write')){e.preventDefault();e.returnValue='';}});
let polling=false;
setInterval(()=>{
  if(!ready||polling)return;polling=true;
  void (async()=>{
    const epoch=sessionEpoch,auth:ManagementAuth=await api('/auth/status');
    if(epoch!==sessionEpoch)return;
    if(!auth.authenticated){recoverAuthentication();return;}
    acceptSession(auth);
    if(!dialog.open&&document.activeElement?.tagName!=='INPUT')await refresh();
  })().catch(e=>toast(e.message,true)).finally(()=>polling=false);
},1500);

