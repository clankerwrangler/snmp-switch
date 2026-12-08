import './style.css';
import {
  ENDPOINT_ICONS,
  ENDPOINT_ICON_OPTIONS,
  endpointIconSvg,
  uiIcon,
  type EndpointIconKind,
  type UiIconName,
} from './icons';
import {
  DEFAULT_LLDP_TX_TLVS,
  LLDP_PORT_ID_SUBTYPES,
  LLDP_TLV_GROUPS,
  LLDP_TLV_KEYS,
  activeLldpTlvPreset,
  applyLldpModeChange,
  applyLldpTlvPreset,
  applyManualLldpToggle,
  bulkLldpSectionVisibility,
  initialLldpDisclosureState,
  normalizeLldpTxTlvs,
  portIdSubtypeMeta,
  portIdSubtypeShortLabel,
  resolveAutoLldpPortId,
  resolveLldpPortDesc,
  resolveLldpPortId,
  type LldpMode,
  type LldpPortIdSubtype,
  type LldpTlvPreset,
  type LldpTxTlvs,
} from './lldp';

type PortAuthentication = {control:'force-authorized'|'auto'|'force-unauthorized';method:string;host_mode:string;fallback_no_supplicant:boolean;fallback_reject:boolean};
type DecodedVsaSubAttr = {vendor_type:number;vendor_length:number;name:string;value:string|number;display_value:string;raw_hex:string;sensitive:boolean};
type DecodedRadiusAttr = {type?:number;name:string;value?:string|number;display_value?:string;raw_hex?:string;sensitive?:boolean;supported?:boolean;status?:'absent'|'present'|'invalid';vendor_id?:number;vendor_name?:string;vsa_format?:'tlv'|'raw';vendor_attributes?:DecodedVsaSubAttr[]};
type AccessResponse = {nas_code:number;nas_code_name?:string;attributes:DecodedRadiusAttr[];request_attributes?:DecodedRadiusAttr[];omitted?:{name:string;count:number}[]};
type AuthSession = {id:string;port_id:string;mac:string;method:string;vid:number;source:string;started_ms:number;last_activity_ms:number|null;in_packets:number;in_octets:number;lease_deadline_ms:number|null;idle_deadline_ms:number|null;reauthentication_deadline_ms:number|null;response?:AccessResponse|null};
type AuthClient = {port_id:string;mac:string;status:string;reason?:string;method?:string;session_id?:string;response?:AccessResponse|null};
type Source = {id?:string;mac:string;tag:number|'untagged';initial_delay_ms:number;interval_ms:number;octets:number;ip_address?:string|null;target_ip?:string|null;supplicant?:any};
type Endpoint = {id:string;name:string;active:boolean;sources:Source[];metadata:Record<string,string>};
type PortLink = {link_id:string;peer_switch_id:string;peer_switch_name:string;peer_port_id:string;peer_port_name:string;speed_mbps:number;admin_up:boolean;stp_state:'forwarding'|'blocking'|'down';stp_blocked:boolean;lldp_neighbor:any|null};
type Port = {authentication:PortAuthentication;id:string;name:string;alias:string;bridge_port:number;if_index:number;admin_up:boolean;mode:string;shared_partner:boolean;forced_down:boolean;speed:number;mtu:number;pvid:number;admitted:number[];untagged:number[];forbidden:number[];link_notifications:boolean;lldp_mode:LldpMode;lldp_notification_enable?:boolean;lldp_port_id_subtype?:LldpPortIdSubtype;lldp_port_id_override?:string|null;lldp_port_desc_override?:string|null;lldp_tx_tlvs?:LldpTxTlvs;carrier:boolean;operational_up:boolean;attachments:string[];link:PortLink|null;learned_count:number;counters:Record<string,number>};
type LldpNeighbor = {local_port_id:string;local_port_name:string;local_bridge_port:number;peer_switch_id:string;peer_port_id:string;rem_index:number;chassis_mac:string;port_id_subtype?:LldpPortIdSubtype;port_id_subtype_code?:number;port_id?:string;port_id_hex?:string;port_name:string;port_desc:string;sys_name:string;sys_descr:string;sys_cap_supported?:string[];sys_cap_enabled?:string[];management_ip:string|null;port_vlan_id?:number|null;vlan_names?:{vid:number;name:string}[];max_frame_size?:number|null};
type L3Interface = {vid:number;ip_address:string;kind:'management'|'svi';label:string};
type ArpEntry = {id:string|null;ip_address:string;mac:string;vid:number;port_id:string;port_name:string;bridge_port:number;if_index:number;entry_type:'static'|'dynamic';last_seen_ms:number|null;remaining_ms:number|null};
type EndpointCommStatus = {state:'resolved'|'unresolved';target_ip:string;target_kind?:string;target_switch_id?:string;target_switch_name?:string;target_mac?:string;routed?:boolean;gateway_switch_id?:string;gateway_switch_name?:string;hops?:number;reason?:string;detail:string;last_attempt_ms?:number};
type LinkVlanWarning = {summary:string;details:string[];mismatched_vlans:number[];untrunked_active_vlans:number[];only_a_vlans:number[];only_b_vlans:number[];native_mismatch:[number,number]|null};
type TopologySwitch = {id:string;name:string;description:string;powered_on:boolean;base_mac:string;management_ip:string|null;effective_management_ip:string|null;l3_interfaces?:L3Interface[];lldp_enabled:boolean;sys_object_id:string|null;snmp:any;snmp_status:any;has_snmp_access?:boolean;has_radius_settings?:boolean;has_custom_vlans?:boolean;port_count:number;ports_up:number;vlan_count:number;endpoint_count:number;fdb_count:number;arp_count:number;lldp_neighbor_count:number;stp_root_switch_id:string|null;is_stp_root:boolean;revision:number;configuration_revision:number;unsaved:boolean;uptime:number};
type TopologyLink = {id:string;a_switch_id:string;a_port_id:string;a_switch_name:string;a_port_name:string;b_switch_id:string;b_port_id:string;b_switch_name:string;b_port_name:string;speed_mbps:number;admin_up:boolean;stp_blocked:boolean;label:string;operational_up:boolean;stp_state:'forwarding'|'blocking'|'down';auto_stp_blocked:boolean;lldp_a_sees_b:boolean;lldp_b_sees_a:boolean;vlan_warning?:LinkVlanWarning|null};
type TopologyEndpointAttachment = {switch_id:string;switch_name:string;port_id:string;port_name:string};
type AdvanceOperation = {id:string;status:string;start_ms:number;target_ms:number;reached_ms:number;waiting_reason:string|null};
type TopologyState = {switches:TopologySwitch[];links:TopologyLink[];endpoint_attachments?:Record<string,TopologyEndpointAttachment>;endpoint_communications?:Record<string,EndpointCommStatus>;paused:boolean;simulation_ms:number;revision:number;configuration_revision:number;advance?:AdvanceOperation|null;fixed_ports?:{snmp:number|null;coa:number|null};endpoints?:Record<string,Endpoint>;radius?:{materials?:Record<string,any>;templates?:Record<string,any>;certificate_authorities?:Record<string,any>};warning?:string|null};
type State = {switch_id:string;powered_on:boolean;configuration_status:{unsaved:boolean;startup_revision:number};radius:any;advance:AdvanceOperation|null;authentication_sessions:AuthSession[];authentication_clients:AuthClient[];lldp_neighbors:LldpNeighbor[];lldp_stats:Record<string,number>;topology_summary:{switch_count:number;link_count:number};revision:number;configuration_revision:number;simulation_ms:number;uptime:number;paused:boolean;ports:Record<string,Port>;endpoints:Record<string,Endpoint>;vlans:Record<string,{vid:number;name:string;fdb_id:number;svi_ip?:string|null}>;attachments:Record<string,string>;fdb:any[];arp:ArpEntry[];l3_interfaces:L3Interface[];endpoint_communications:Record<string,EndpointCommStatus>;switch:any;snmp:any;snmp_status:any;credentials:Record<string,any>;groups:Record<string,any>;targets:Record<string,any>;views:Record<string,any>;counters:any;warning:string|null;fixed_ports:{snmp:number|null;coa:number|null}};
type ManagementAuth = {authenticated:boolean;setup_required?:boolean;csrf_token:string|null;provider:'local-admin'|'local-viewer'|null;role:'admin'|'viewer'|null;permissions:string[];providers?:string[]};
type DiscoveredCaTemplate = {
  id:string;
  name:string;
  display_name:string;
  schema_version?:number|null;
  enrollee_supplies_subject?:boolean|null;
  client_auth?:boolean|null;
  requires_manager_approval?:boolean|null;
};
type DiscoveredEnterpriseCa = {
  name:string;
  dns_hostname?:string|null;
  template_count?:number;
  has_ca_certificate?:boolean;
};
type TlsPeerInfo = {subject:string;issuer:string;san_dns:string[];san_ips:string[];self_signed:boolean;issued_by_ca:boolean|null;matches_host:boolean|null};
type DiscoveredCaInfo = {
  kind?:'adcs_certsrv'|'adcs_rpc';
  ca_type:'enterprise'|'standalone';
  ad_domain?:string|null;
  templates:DiscoveredCaTemplate[];
  ca_certificate?:{subject:string;issuer:string;not_before:string;not_after:string;sha256_fingerprint:string;chain_length:number}|null;
  tls_peer?:TlsPeerInfo|null;
  discovered_cas?:DiscoveredEnterpriseCa[];
  resolved_ca_name?:string|null;
  rpc_reachable?:boolean|null;
};
const emptyTopology=():TopologyState=>({switches:[],links:[],endpoint_attachments:{},endpoint_communications:{},paused:false,simulation_ms:0,revision:0,configuration_revision:0,advance:null,fixed_ports:{snmp:null,coa:null},endpoints:{},radius:{materials:{},templates:{},certificate_authorities:{}},warning:null});
let state:State|null=null, topology:TopologyState=emptyTopology(), activeSwitch:string|null=null, switchEpoch=0, csrf='', page='overview', selected='', events:any[]=[], search='', ready=false;
const CA_DISCOVERY_CACHE_KEY='switchlab:ca-discovery';
const THEME_KEY='switchlab:theme';
type ThemeMode='light'|'dark';
function readStoredTheme():ThemeMode|null{
  try{
    const saved=localStorage.getItem(THEME_KEY);
    return saved==='light'||saved==='dark'?saved:null;
  }catch{return null;}
}
function systemTheme():ThemeMode{
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches?'dark':'light';
}
function currentTheme():ThemeMode{
  const attr=document.documentElement.dataset.theme;
  if(attr==='dark'||attr==='light')return attr;
  return readStoredTheme()??systemTheme();
}
function syncThemeButtons(){
  const dark=currentTheme()==='dark';
  const label=dark?'Switch to light mode':'Switch to dark mode';
  for(const btn of document.querySelectorAll<HTMLButtonElement>('[data-action="toggle-theme"]')){
    btn.innerHTML=uiIcon(dark?'sun':'moon');
    btn.setAttribute('aria-label',label);
    btn.dataset.tooltip=label;
  }
}
function applyTheme(theme:ThemeMode,persist=false){
  const root=document.documentElement;
  root.dataset.theme=theme;
  root.style.colorScheme=theme;
  const meta=document.querySelector('meta[name="theme-color"]');
  if(meta)meta.setAttribute('content',theme==='dark'?'#09090b':'#111113');
  if(persist){try{localStorage.setItem(THEME_KEY,theme);}catch{/* ignore storage unavailability */}}
  lastShellTemplate='';
  syncThemeButtons();
}
const discoveredCas=new Map<string,DiscoveredCaInfo>();
let discoveryCacheLoaded=false;
function normalizeDiscoveredTemplates(raw:any):DiscoveredCaTemplate[]{
  if(!Array.isArray(raw))return [];
  return raw
    .filter((t:any)=>t&&typeof t.id==='string'&&typeof t.name==='string')
    .map((t:any)=>({
      id:t.id,
      name:t.name,
      display_name:typeof t.display_name==='string'?t.display_name:t.name,
      ...(typeof t.schema_version==='number'?{schema_version:t.schema_version}:{}),
      ...(typeof t.enrollee_supplies_subject==='boolean'?{enrollee_supplies_subject:t.enrollee_supplies_subject}:{}),
      ...(typeof t.client_auth==='boolean'?{client_auth:t.client_auth}:{}),
      ...(typeof t.requires_manager_approval==='boolean'?{requires_manager_approval:t.requires_manager_approval}:{}),
    }));
}
function discoveryFromApiResponse(res:any):DiscoveredCaInfo{
  return {
    kind:res.kind==='adcs_rpc'?'adcs_rpc':'adcs_certsrv',
    ca_type:res.ca_type==='enterprise'?'enterprise':'standalone',
    ad_domain:typeof res.ad_domain==='string'&&res.ad_domain.trim()?res.ad_domain.trim().toLowerCase():null,
    templates:normalizeDiscoveredTemplates(res.templates),
    ca_certificate:res.ca_certificate??null,
    tls_peer:res.tls_peer??null,
    discovered_cas:Array.isArray(res.discovered_cas)?res.discovered_cas:[],
    resolved_ca_name:typeof res.resolved_ca_name==='string'&&res.resolved_ca_name.trim()?res.resolved_ca_name.trim():null,
    rpc_reachable:typeof res.rpc_reachable==='boolean'?res.rpc_reachable:null,
  };
}
function ensureDiscoveryCacheLoaded(){
  if(discoveryCacheLoaded)return;
  discoveryCacheLoaded=true;
  try{
    const raw=localStorage.getItem(CA_DISCOVERY_CACHE_KEY);
    if(!raw)return;
    const parsed=JSON.parse(raw);
    if(!parsed||typeof parsed!=='object')return;
    for(const [cid,entry] of Object.entries(parsed as Record<string,any>)){
      if(!cid||discoveredCas.has(cid))continue;
      if(!entry||(entry.ca_type!=='enterprise'&&entry.ca_type!=='standalone')||!Array.isArray(entry.templates))continue;
      discoveredCas.set(cid,{
        kind:entry.kind==='adcs_rpc'?'adcs_rpc':'adcs_certsrv',
        ca_type:entry.ca_type,
        ad_domain:typeof entry.ad_domain==='string'&&entry.ad_domain.trim()?entry.ad_domain.trim().toLowerCase():null,
        templates:normalizeDiscoveredTemplates(entry.templates),
        discovered_cas:Array.isArray(entry.discovered_cas)?entry.discovered_cas:[],
        resolved_ca_name:typeof entry.resolved_ca_name==='string'&&entry.resolved_ca_name.trim()?entry.resolved_ca_name.trim():null,
        rpc_reachable:typeof entry.rpc_reachable==='boolean'?entry.rpc_reachable:null,
      });
    }
  }catch{/* ignore malformed/unavailable storage */}
}
function persistDiscoveryCache(){
  try{
    const activeCas=labCas();
    const hasActive=Object.keys(activeCas).length>0;
    const out:Record<string,any>={};
    for(const [cid,info] of discoveredCas.entries()){
      if(hasActive&&!(cid in activeCas))continue;
      out[cid]={
        kind:info.kind,
        ca_type:info.ca_type,
        ad_domain:info.ad_domain??null,
        templates:info.templates,
        discovered_cas:info.discovered_cas??[],
        resolved_ca_name:info.resolved_ca_name??null,
        rpc_reachable:info.rpc_reachable??null,
      };
    }
    localStorage.setItem(CA_DISCOVERY_CACHE_KEY,JSON.stringify(out));
  }catch{/* ignore storage unavailability */}
}
function getDiscoveredCa(id:string):DiscoveredCaInfo|undefined{
  ensureDiscoveryCacheLoaded();
  const info=discoveredCas.get(id);
  if(!info)return undefined;
  const ca=labCas()[id];
  if(ca){
    const caKind=isCaRpc(ca)?'adcs_rpc':'adcs_certsrv';
    const infoKind=info.kind==='adcs_rpc'?'adcs_rpc':'adcs_certsrv';
    if(infoKind!==caKind)return undefined;
  }
  return info;
}
function setDiscoveredCa(id:string,info:DiscoveredCaInfo){
  ensureDiscoveryCacheLoaded();
  discoveredCas.set(id,info);
  persistDiscoveryCache();
}
function deleteDiscoveredCa(id:string){
  ensureDiscoveryCacheLoaded();
  discoveredCas.delete(id);
  persistDiscoveryCache();
}
function setActiveSwitch(id:string|null){activeSwitch=id;switchEpoch++;selected='';lastClickedPort='';selectedPorts.clear();}
const labRevision=()=>topology.configuration_revision??state?.configuration_revision??0;
const labStateRevision=()=>topology.revision??state?.revision??0;
const labPaused=()=>state?state.paused:topology.paused;
const labSimMs=()=>state?state.simulation_ms:topology.simulation_ms;
const labAdvance=()=>state?state.advance:(topology.advance??null);
const labEndpoints=():Record<string,Endpoint>=>topology.endpoints??state?.endpoints??{};
const labMaterials=():Record<string,any>=>topology.radius?.materials??state?.radius?.materials??{};
const labTemplates=():Record<string,any>=>topology.radius?.templates??state?.radius?.templates??{};
const labCas=():Record<string,any>=>topology.radius?.certificate_authorities??state?.radius?.certificate_authorities??{};
const labFixedPorts=()=>state?.fixed_ports??topology.fixed_ports??{snmp:null,coa:null};
let enrollmentSubjectWarning:{materialId:string;message:string}|null=null;
let role:ManagementAuth['role']=null, permissions=new Set<string>(), sessionEpoch=0;
let quickSetupCredential:string|undefined, quickSetupGroup:string|undefined;
let portView:'faceplate'|'counters'='faceplate';
let selectedPorts=new Set<string>(), lastClickedPort='', lastPortClickId='', lastPortClickAt=0;
let fieldSeq=0;
const revealedSecretBlocks=new Set<string>();
const SPEED_PRESETS:readonly [number,string][]=[[10e6,'10 Mbps'],[100e6,'100 Mbps'],[1e9,'1 Gbps'],[2.5e9,'2.5 Gbps'],[10e9,'10 Gbps'],[25e9,'25 Gbps'],[40e9,'40 Gbps'],[100e9,'100 Gbps']];
const MIB_CHIPS:readonly {label:string;oids:string[]}[]=[
  {label:'iso (1)',oids:['1']},
  {label:'mib-2 (1.3.6.1.2.1)',oids:['1.3.6.1.2.1']},
  {label:'IF-MIB (.2 / .31)',oids:['1.3.6.1.2.1.2','1.3.6.1.2.1.31']},
  {label:'IP-MIB / ARP (.4)',oids:['1.3.6.1.2.1.4']},
  {label:'BRIDGE-MIB (.17)',oids:['1.3.6.1.2.1.17']},
  {label:'Q-BRIDGE-MIB (.17.7)',oids:['1.3.6.1.2.1.17.7']},
  {label:'LLDP-MIB (1.0.8802.1.1.2)',oids:['1.0.8802.1.1.2']},
];
function matchIconText(raw:string):EndpointIconKind|null{
  const s=raw.trim().toLowerCase();
  if(!s)return null;
  if(s in ENDPOINT_ICONS)return s as EndpointIconKind;
  if(/laptop|notebook|macbook|thinkpad|chromebook|ultrabook/.test(s))return 'laptop';
  if(/voip|phone|telephone|handset|sip[-_ ]?phone|yealink|polycom|snom|grandstream|avaya/.test(s))return 'phone';
  if(/printer|laserjet|copier|plotter|scanner|(?:^|[^a-z])mfp(?:$|[^a-z])|xerox|ricoh|kyocera|brother/.test(s))return 'printer';
  if(/ip[-_ ]?cam|camera|cctv|surveillance|(?:^|[^a-z])nvr(?:$|[^a-z])|(?:^|[^a-z])cam(?:\d|$|[^a-z])/.test(s))return 'camera';
  if(/access[-_ ]?point|wlan|wi-?fi|wireless|(?:^|[^a-z])w?ap(?:\d|$|[^a-z])/.test(s))return 'ap';
  if(/server|hypervisor|esxi|proxmox|(?:^|[^a-z])(?:srv|nas|vm|db|radius|dhcp|dns)(?:\d|$|[^a-z])/.test(s))return 'server';
  if(/switch|router|gateway|firewall|uplink|bridge|(?:^|[^a-z])(?:sw|gw|fw)(?:\d|$|[^a-z])/.test(s))return 'switch';
  if(/workstation|desktop|computer|imac|terminal|thin[-_ ]?client|kiosk|stationonly|(?:^|[^a-z])pc(?:\d|$|[^a-z])/.test(s))return 'workstation';
  return null;
}
function inferEndpointIcon(e:Pick<Endpoint,'name'|'metadata'>):EndpointIconKind{
  const meta=e.metadata??{};
  const explicit=meta.icon?.trim().toLowerCase();
  if(explicit&&explicit in ENDPOINT_ICONS)return explicit as EndpointIconKind;
  const metaHints=['icon','device_type','deviceType','type','role','kind','category','profile','class','lldp_capabilities','lldp','vendor','model']
    .map(k=>meta[k]).filter(Boolean).join(' ');
  return matchIconText(metaHints)??matchIconText(e.name)??'endpoint';
}
const iconSvg=endpointIconSvg;
const kindIcon=(kind:EndpointIconKind,size:'sm'|'md'='md',muted=false)=>`<span class="ep-icon ep-icon-${size}${muted?' muted-icon':''}" data-icon-kind="${kind}" data-tooltip="${ENDPOINT_ICONS[kind].label}">${iconSvg(kind)}</span>`;
const endpointIcon=(e:Pick<Endpoint,'name'|'metadata'|'active'>,size:'sm'|'md'='md')=>kindIcon(inferEndpointIcon(e),size,e.active===false);
const can=(permission:string)=>ready&&permissions.has(permission);
const readActions=new Set(['nav','select-port','select-switch','event-port','event-client','event-endpoint','event-latest','event-next','event-previous','radius-material-manage-csr']);
const simulationActions=new Set(['pause','resume','advance1','advance','cancel-advance','clear','arp-clear']);
const securityActions=new Set(['viewer-access','radius-material-csr','radius-material-complete-csr','radius-material-enroll-csr','radius-material-check-enrollment','ca-edit','ca-test','ca-delete','copy-switch-settings']);
function actionAllowed(action:string){if(action==='toggle-theme')return true;return action==='logout'?ready:can(action==='export'?'scenario:export':readActions.has(action)?'state:read':securityActions.has(action)?'security:write':simulationActions.has(action)?'simulation:write':'configuration:write');}
const disconnecting=new Set<string>();
let lastShellTemplate='',pointerState:'idle'|'down'|'settling'='idle',pointerReleaseTimer:number|undefined,deferredRender=false,toastTimer:number|undefined;
let clockAnchor:{key:string;simMs:number;uptimeMs:number|null;at:number;paused:boolean;waiting:boolean}|null=null;
let displayedSimSec:number|null=null;
let displayedUptimeSec:number|null=null;
function resetClockAnchor(){clockAnchor=null;displayedSimSec=null;displayedUptimeSec=null;}
function syncClockAnchor(topo:TopologyState,next:State|null){
  const now=performance.now();
  const key=next?next.switch_id:'__lab__';
  const simMs=next?next.simulation_ms:topo.simulation_ms;
  const paused=next?next.paused:topo.paused;
  const uptimeMs=next?next.uptime*10:null;
  const waiting=(next?next.advance:topo.advance)?.status==='waiting';
  const prev=clockAnchor;
  if(!prev||prev.key!==key){
    displayedSimSec=null;displayedUptimeSec=null;
  }else{
    if(paused||waiting||simMs<prev.simMs){
      displayedSimSec=null;
    }else if(displayedSimSec!==null){
      const delta=simMs-displayedSimSec*1000;
      if(delta<-1500||delta>2000)displayedSimSec=null;
    }
    if(uptimeMs===null||prev.uptimeMs===null||uptimeMs<prev.uptimeMs){
      displayedUptimeSec=null;
    }else if(displayedUptimeSec!==null){
      const delta=uptimeMs-displayedUptimeSec*1000;
      if(delta<-1500||delta>2000)displayedUptimeSec=null;
    }
  }
  clockAnchor={key,simMs,uptimeMs,at:now,paused,waiting};
}
function displayedClockMs(){
  const key=state?state.switch_id:'__lab__';
  if(!clockAnchor||clockAnchor.key!==key)return {simMs:labSimMs(),uptimeMs:state?state.uptime*10:null};
  const elapsed=Math.max(0,performance.now()-clockAnchor.at);
  let simMs:number;
  if(clockAnchor.paused||clockAnchor.waiting){
    simMs=clockAnchor.simMs;
    displayedSimSec=Math.floor(simMs/1000);
  }else{
    const rawSimMs=clockAnchor.simMs+elapsed;
    let simSec=Math.floor(rawSimMs/1000);
    if(displayedSimSec!==null&&simSec<displayedSimSec&&displayedSimSec*1000-rawSimMs<=1500)simSec=displayedSimSec;
    displayedSimSec=simSec;
    simMs=simSec*1000;
  }
  let outUptimeMs:number|null=null;
  if(clockAnchor.uptimeMs!==null){
    const rawUptimeMs=clockAnchor.uptimeMs+elapsed;
    let uptimeSec=Math.floor(rawUptimeMs/1000);
    if(displayedUptimeSec!==null&&uptimeSec<displayedUptimeSec&&displayedUptimeSec*1000-rawUptimeMs<=1500)uptimeSec=displayedUptimeSec;
    displayedUptimeSec=uptimeSec;
    outUptimeMs=uptimeSec*1000;
  }
  return {simMs,uptimeMs:outUptimeMs};
}
function resetPointerTracking(){clearTimeout(pointerReleaseTimer);pointerReleaseTimer=undefined;pointerState='idle';deferredRender=false;}
function clearSession(){ready=false;csrf='';role=null;permissions.clear();state=null;setActiveSwitch(null);events=[];topology=emptyTopology();disconnecting.clear();revealedSecretBlocks.clear();discoveredCas.clear();discoveryCacheLoaded=false;enrollmentSubjectWarning=null;portView='faceplate';lastShellTemplate='';resetClockAnchor();resetPointerTracking();sessionEpoch++;quickSetupCredential=undefined;quickSetupGroup=undefined;dismissForm();app.replaceChildren();}
function acceptSession(auth:ManagementAuth){
  const changed=csrf!==auth.csrf_token||role!==auth.role||JSON.stringify([...permissions])!==JSON.stringify(auth.permissions);
  if(changed){clearSession();csrf=auth.csrf_token??'';role=auth.role;permissions=new Set(auth.permissions);}
  ready=auth.authenticated;
}

const app=document.querySelector<HTMLDivElement>('#app')!;
const dialog=document.querySelector<HTMLDialogElement>('#dialog')!;
const esc=(s:unknown)=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]!));
const values=<T>(o:Record<string,T>)=>Object.values(o);
const destinationLabel=(t:any)=>`${t.address.includes(':')?'['+t.address+']':t.address}:${t.port}`;
const duration=(ms:number)=>`${Math.floor(ms/3600000).toString().padStart(2,'0')}:${Math.floor(ms/60000%60).toString().padStart(2,'0')}:${Math.floor(ms/1000%60).toString().padStart(2,'0')}`;
const pill=(label:string,style='')=>`<span class="pill ${style}">${esc(label)}</span>`;
const button=(label:string,action:string,id='',style='')=>!actionAllowed(action)?'':`<button id="control-${esc(action)}-${esc(id||'new')}" class="${style}" data-action="${action}" data-id="${esc(id)}">${label}</button>`;
type IconBtnOpts={id?:string;cls?:string;tooltip?:string;text?:string;badge?:string;elId?:string;disabled?:boolean;pressed?:boolean;type?:'button'|'submit'};
function iconBtn(icon:UiIconName,action:string,label:string,opts:IconBtnOpts={}){
  if(!actionAllowed(action))return '';
  const id=opts.id??'';
  const elId=opts.elId??`control-${action}-${id||'new'}`;
  const tip=opts.tooltip??label;
  const classes=['icon-btn',opts.cls??'',opts.text?'icon-btn-labeled':'',opts.badge?'icon-btn-badge':''].filter(Boolean).join(' ');
  const inner=`${uiIcon(icon)}${opts.text?`<span>${esc(opts.text)}</span>`:''}${opts.badge?`<span class="btn-badge">${esc(opts.badge)}</span>`:''}`;
  return `<button type="${opts.type??'button'}" id="${esc(elId)}" class="${classes}" data-action="${esc(action)}" data-id="${esc(id)}" aria-label="${esc(label)}" data-tooltip="${esc(tip)}"${opts.pressed!==undefined?` aria-pressed="${opts.pressed}"`:''}${opts.disabled?' disabled':''}>${inner}</button>`;
}
const input=(label:string,name:string,value:unknown='',type='text',extra='')=>`<label>${label}<input name="${name}" type="${type}" value="${esc(value)}" ${extra}></label>`;
const secretInput=(label:string,name:string,extra='',hint='')=>{const id=`sec-${++fieldSeq}`;return `<div class="field-wrap"><label for="${id}">${label}</label><div class="secret-input"><input id="${id}" name="${name}" type="password" value="" ${extra}><button type="button" class="icon-btn secret-toggle" aria-label="Show secret" data-tooltip="Show" aria-pressed="false">${uiIcon('eye')}</button></div>${hint?`<small class="field-hint">${hint}</small>`:''}</div>`;};
const check=(label:string,name:string,value:boolean)=>`<label class="check"><input name="${name}" type="checkbox" ${value?'checked':''}>${label}</label>`;
const select=(label:string,name:string,options:string)=>`<label>${label}<select name="${name}">${options}</select></label>`;
const opt=(value:unknown,label:unknown,chosen=false,disabled=false)=>`<option value="${esc(value)}" ${chosen?'selected':''} ${disabled?'disabled':''}>${esc(label)}</option>`;
const blank=(title:string,detail:string,action='')=>`<div class="empty"><div class="empty-icon">${uiIcon('inbox','empty-svg')}</div><h3>${title}</h3><p>${detail}</p>${action}</div>`;

let tooltipEl:HTMLDivElement|null=null,tooltipAnchor:HTMLElement|null=null;
function ensureTooltip(){
  if(!tooltipEl){
    tooltipEl=document.createElement('div');
    tooltipEl.id='ui-tooltip';
    tooltipEl.setAttribute('role','tooltip');
    tooltipEl.setAttribute('aria-hidden','true');
    document.body.append(tooltipEl);
  }
  return tooltipEl;
}
function hideTooltip(){
  tooltipAnchor=null;
  if(!tooltipEl)return;
  tooltipEl.classList.remove('visible');
  tooltipEl.setAttribute('aria-hidden','true');
  if(tooltipEl.parentElement!==document.body)document.body.append(tooltipEl);
}
function showTooltip(anchor:HTMLElement){
  const text=anchor.dataset.tooltip?.trim();
  if(!text){hideTooltip();return;}
  tooltipAnchor=anchor;
  const tip=ensureTooltip();
  const host=anchor.closest('dialog')??document.body;
  if(tip.parentElement!==host)host.append(tip);
  tip.textContent=text;
  tip.style.left='0px';
  tip.style.top='0px';
  tip.classList.add('visible');
  tip.setAttribute('aria-hidden','false');
  const ar=anchor.getBoundingClientRect();
  const tr=tip.getBoundingClientRect();
  const margin=8,gap=7;
  let top=ar.top-tr.height-gap;
  if(top<margin)top=ar.bottom+gap;
  if(top+tr.height>window.innerHeight-margin)top=Math.max(margin,window.innerHeight-tr.height-margin);
  const idealLeft=ar.left+ar.width/2-tr.width/2;
  const left=Math.max(margin,Math.min(window.innerWidth-tr.width-margin,idealLeft));
  tip.style.left=`${Math.round(left)}px`;
  tip.style.top=`${Math.round(top)}px`;
}
document.addEventListener('pointerover',e=>{
  if((e as PointerEvent).pointerType==='touch')return;
  const el=(e.target as HTMLElement|null)?.closest<HTMLElement>('[data-tooltip]');
  if(el){if(el!==tooltipAnchor)showTooltip(el);}
  else if(tooltipAnchor)hideTooltip();
});
document.addEventListener('pointerout',e=>{
  if(!tooltipAnchor)return;
  const related=(e as PointerEvent).relatedTarget as HTMLElement|null;
  if(!related||!tooltipAnchor.contains(related))hideTooltip();
});
document.addEventListener('focusin',e=>{
  const el=(e.target as HTMLElement|null)?.closest<HTMLElement>('[data-tooltip]');
  if(el&&el.matches(':focus-visible'))showTooltip(el);
});
document.addEventListener('focusout',()=>hideTooltip());
document.addEventListener('pointerdown',()=>hideTooltip());
window.addEventListener('scroll',()=>hideTooltip(),{capture:true,passive:true});
window.addEventListener('resize',()=>hideTooltip(),{passive:true});
document.addEventListener('keydown',e=>{if(e.key==='Escape')hideTooltip();});
async function copyText(text:string,message='Copied to clipboard'){
  try{
    if(navigator.clipboard?.writeText){await navigator.clipboard.writeText(text);toast(message);return;}
  }catch{/* fallback below */}
  const area=document.createElement('textarea');
  area.value=text;area.setAttribute('readonly','');area.style.position='fixed';area.style.opacity='0';
  document.body.append(area);area.select();
  try{document.execCommand('copy');toast(message);}catch{toast('Copy failed — select and copy manually.',true);}finally{area.remove();}
}
function formatSpeed(bps:number){
  const preset=SPEED_PRESETS.find(([v])=>v===bps);
  if(preset)return preset[1];
  if(bps>=1e9)return `${+(bps/1e9).toFixed(2)} Gbit/s`;
  if(bps>=1e6)return `${+(bps/1e6).toFixed(2)} Mbit/s`;
  return `${bps.toLocaleString()} bit/s`;
}
function generateMac(){
  const used=new Set<string>();
  if(state?.switch?.base_mac)used.add(state.switch.base_mac.toLowerCase());
  for(const sw of topology.switches)used.add(sw.base_mac.toLowerCase());
  for(const ep of values(labEndpoints()))for(const s of ep.sources)used.add(s.mac.toLowerCase());
  for(const el of dialog.querySelectorAll<HTMLInputElement>('[name=mac]'))if(el.value)used.add(el.value.trim().toLowerCase());
  const bytes=new Uint8Array(6);
  for(let i=0;i<64;i++){
    crypto.getRandomValues(bytes);
    bytes[0]=0x02;
    const mac=[...bytes].map(b=>b.toString(16).padStart(2,'0')).join(':');
    if(!used.has(mac))return mac;
  }
  return '02:00:00:00:00:99';
}

function isLabScopedPath(path:string){
  if(path.startsWith('/auth/')||path.startsWith('/management/')||path.startsWith('/topology')||path.startsWith('/switches')||path.startsWith('/links')||path.startsWith('/clock/')||path.startsWith('/scenarios/'))return true;
  if(path==='/radius/materials'||path.startsWith('/radius/materials/')||path==='/radius/templates'||path.startsWith('/radius/templates/')||path==='/radius/cas'||path.startsWith('/radius/cas/'))return true;
  if(path==='/endpoints'||path.startsWith('/endpoints/')){
    return !/^\/endpoints\/[^/?]+\/(attachment|authentication)(\?|$)/.test(path);
  }
  return false;
}
function scopedPath(path:string){
  if(!activeSwitch||path.includes('switch_id=')||isLabScopedPath(path))return path;
  return path+(path.includes('?')?'&':'?')+'switch_id='+encodeURIComponent(activeSwitch);
}
function formatApiError(detail:unknown,fallback='Request failed.'):string{
  if(typeof detail==='string'){
    const msg=detail.replace(/^Value error,\s*/i,'').trim();
    return msg||fallback;
  }
  if(Array.isArray(detail)){
    const parts:string[]=[];
    for(const item of detail){
      let line='';
      if(typeof item==='string'){
        line=item.replace(/^Value error,\s*/i,'').trim();
      }else if(item&&typeof item==='object'){
        const rec=item as Record<string,unknown>;
        const rawMsg=typeof rec.message==='string'?rec.message:(typeof rec.msg==='string'?rec.msg:'');
        const msg=rawMsg.replace(/^Value error,\s*/i,'').trim();
        const rawField=typeof rec.field==='string'?rec.field:(Array.isArray(rec.loc)?rec.loc.map(String).join('.'):'');
        const field=rawField.replace(/^(?:body|query|path)(?:\.|$)/,'').trim();
        if(field&&msg)line=`${field}: ${msg}`;
        else if(msg)line=msg;
        else if(field)line=`Invalid ${field}`;
      }
      if(line&&!parts.includes(line))parts.push(line);
    }
    return parts.length?parts.join('; '):fallback;
  }
  if(detail&&typeof detail==='object'){
    const rec=detail as Record<string,unknown>;
    const rawMsg=typeof rec.message==='string'?rec.message:(typeof rec.msg==='string'?rec.msg:'');
    const msg=rawMsg.replace(/^Value error,\s*/i,'').trim();
    if(msg)return msg;
  }
  return fallback;
}
async function api(path:string,method='GET',data?:unknown){
  if(method!=='GET'&&!path.startsWith('/auth/')){
    const permission=path.startsWith('/management/')||path.startsWith('/radius/materials')||path.startsWith('/radius/templates')||path.startsWith('/radius/cas')||path.startsWith('/radius/settings')||path.includes('/copy-settings')?'security:write':path.startsWith('/clock/')?'simulation:write':'configuration:write';
    if(!can(permission))throw Error('Your session does not allow this change.');
  }
  const epoch=sessionEpoch,response=await fetch('/api/v1'+scopedPath(path),{method,credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:data===undefined?undefined:JSON.stringify(data)});
  const text=await response.text();
  let json:any=null;
  if(text){
    try{json=JSON.parse(text);}
    catch{if(response.ok)throw Error('Invalid server response.');}
  }
  if(!response.ok){
    if(response.status===401&&epoch===sessionEpoch&&!path.startsWith('/auth/'))recoverAuthentication();
    if(response.status===409&&path==='/management/viewer')throw Error('Viewer access changed. Close and reopen this dialog, then try again.');
    throw Error(formatApiError(json?.detail,text.trim()||`Request failed (${response.status}).`));
  }
  return json;
}
function toast(message:string,level:boolean|'warn'=false){const el=document.querySelector<HTMLDivElement>('#toast')!;el.textContent=message;el.className=level===true?'show error':level==='warn'?'show warn':'show';clearTimeout(toastTimer);toastTimer=window.setTimeout(()=>{el.className='';toastTimer=undefined;},level==='warn'?8500:4500);}
// Polls, writes and dialog closes all refresh, and their reads can finish in any order.
// Show a read only if no read that started later has been shown: an older read must
// never replace state shown after a change.
let refreshStarted=0,refreshShown=0;
async function refresh(fromPoll=false){
  const epoch=sessionEpoch,swEpoch=switchEpoch,started=++refreshStarted;
  let topo:TopologyState=await api('/topology');
  if(!ready||epoch!==sessionEpoch||swEpoch!==switchEpoch||started<refreshShown)return;
  let nextActive=activeSwitch;
  if(!nextActive||!topo.switches.some(sw=>sw.id===nextActive)){
    nextActive=topo.switches[0]?.id??null;
  }
  let nextState:State|null=null;
  let nextEvents:any[]=[];
  if(nextActive){
    const qs=`switch_id=${encodeURIComponent(nextActive)}`;
    try{
      const [st,history]=await Promise.all([api(`/state?${qs}`),api(`/events?limit=2000&${qs}`)]);
      nextState=st;nextEvents=history.events;
    }catch{
      topo=await api('/topology');
      if(!ready||epoch!==sessionEpoch||swEpoch!==switchEpoch||started<refreshShown)return;
      nextActive=topo.switches[0]?.id??null;
      if(nextActive){
        const qs2=`switch_id=${encodeURIComponent(nextActive)}`;
        const [st2,hist2]=await Promise.all([api(`/state?${qs2}`),api(`/events?limit=2000&${qs2}`)]);
        nextState=st2;nextEvents=hist2.events;
      }
    }
  }
  if(!ready||epoch!==sessionEpoch||swEpoch!==switchEpoch||started<refreshShown)return;
  refreshShown=started;activeSwitch=nextActive;state=nextState;events=nextEvents;topology=topo;syncClockAnchor(topo,nextState);render(fromPoll?'poll':'async');
}
async function write(path:string,method:string,data:any={},revision?:number){
  const current=revision??(isLabScopedPath(path)?labRevision():(state?.configuration_revision??labRevision()));
  const result=await api(path,method,{...data,expected_configuration_revision:current});
  await refresh();return result;
}
function dismissForm(){hideTooltip();const f=dialog.querySelector('form');dialog.close();f?.reset();dialog.replaceChildren();}
type FormCommit=(path:string,method:string,data?:any,expectedRevision?:number)=>Promise<any>;
type FormDangerAction={label:string;onClick:()=>void|Promise<void>};
function form(title:string,content:string,save:(f:HTMLFormElement,commit:FormCommit,submitter:HTMLElement|null)=>Promise<void|string>,label='Apply',revision=labRevision(),onCancel:()=>void=dismissForm,dangerAction?:FormDangerAction){
  if(!can('configuration:write')&&!can('simulation:write')&&!can('security:write'))throw Error('Your session does not allow this change.');
  hideTooltip();
  const epoch=sessionEpoch;
  const dangerBtn=dangerAction?`<button type="button" class="danger footer-danger">${esc(dangerAction.label)}</button>`:'';
  dialog.innerHTML=`<form><div class="dialog-head"><h2>${title}</h2><button type="button" class="close" aria-label="Close dialog" data-tooltip="Close dialog">${uiIcon('x')}</button></div><div class="dialog-body">${content}</div><p class="form-error" role="alert"></p><footer>${dangerBtn}<button type="button" class="cancel">Cancel</button><button class="primary" type="submit">${label}</button></footer></form>`;
  dialog.querySelector('.close')!.addEventListener('click',onCancel);dialog.querySelector('.cancel')!.addEventListener('click',onCancel);dialog.oncancel=e=>{e.preventDefault();onCancel();};
  if(dangerAction){const btn=dialog.querySelector<HTMLButtonElement>('.footer-danger')!;btn.addEventListener('click',async()=>{if(btn.disabled)return;btn.disabled=true;try{await dangerAction.onClick();}catch(err){toast((err as Error).message,true);}finally{if(btn.isConnected)btn.disabled=false;}});}
  dialog.querySelector('form')!.onsubmit=async e=>{e.preventDefault();const f=e.currentTarget as HTMLFormElement;const submits=[...f.querySelectorAll<HTMLButtonElement>('[type=submit]')];if(submits.some(button=>button.disabled))return;submits.forEach(button=>button.disabled=true);
    const current=()=>ready&&epoch===sessionEpoch&&dialog.open&&dialog.contains(f);
    const commit:FormCommit=async(path,method,data,expectedRevision=revision)=>{if(current()){const result=await write(path,method,data,expectedRevision);if(current())return result;}};
    try{if(!current())return;const message=await save(f,commit,e.submitter);if(current()){dismissForm();render();toast(message??(label.startsWith('Save')?'Changes saved':'Changes applied'));}}catch(err){if(current())f.querySelector('.form-error')!.textContent=(err as Error).message;}finally{submits.forEach(button=>button.disabled=false);}};
  const currentForm=dialog.querySelector('form')!;dialog.addEventListener('close',()=>{if(!dialog.open&&dialog.contains(currentForm)){currentForm.reset();dialog.replaceChildren();}},{once:true});if(!dialog.open)dialog.showModal();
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
  const dark=currentTheme()==='dark';
  const authThemeBtn=iconBtn(dark?'sun':'moon','toggle-theme',dark?'Switch to light mode':'Switch to dark mode',{elId:'auth-theme-toggle',cls:'auth-theme-toggle',tooltip:dark?'Switch to light mode':'Switch to dark mode'});
  app.innerHTML=`<div class="auth-shell">${authThemeBtn}<div class="auth-art"><div class="brand">${uiIcon('brand','brand-icon')} <strong>switch<span>lab</span></strong></div><div><h1>Switch Lab</h1><div class="art-ports">${Array.from({length:24},(_,i)=>`<i class="${i%3===0?'on':''}"></i>`).join('')}</div></div><small>VENDOR-NEUTRAL · NO PACKET FORWARDING</small></div><div class="auth-form"><div class="eyebrow">${auth.setup_required?'FIRST-RUN SETUP':'LOCAL ACCESS'}</div><h2>${auth.setup_required?'Create administrator':'Sign in'}</h2><form>${auth.setup_required?'':select('Account','provider',opt('local-admin','Local administrator',true)+(auth.providers?.includes('local-viewer')?opt('local-viewer','Local viewer'):''))}<div id="login-password">${secretInput('Administrator password','password',`required maxlength="1024" autocomplete="${auth.setup_required?'new-password':'current-password'}"`)}</div><p class="form-error" role="alert"></p><button class="primary" type="submit"><span>${auth.setup_required?'Create administrator':'Sign in'}</span>${uiIcon('arrow-right')}</button></form></div></div>`;
  const f=app.querySelector('form')!,provider=f.querySelector<HTMLSelectElement>('[name=provider]');
  provider?.addEventListener('change',()=>{
    f.querySelector('#login-password')!.innerHTML=secretInput(provider.value==='local-viewer'?'Viewer password':'Administrator password','password','required maxlength="1024" autocomplete="current-password"');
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
function noSwitchEmpty(title:string,detail:string){
  return `<section class="card empty-lab-card">${blank(title,detail,button(`${uiIcon('plus')}<span>Add switch</span>`,'new-switch','','primary btn-with-icon'))}</section>`;
}
function patchLiveMetrics(){
  if(!ready)return;
  const {simMs,uptimeMs}=displayedClockMs();
  const clock=document.getElementById('simulation-clock'),simText=duration(simMs);
  if(clock&&clock.textContent!==simText)clock.textContent=simText;
  const rev=document.getElementById('state-revision'),revText=String(labStateRevision());
  if(rev&&rev.textContent!==revText)rev.textContent=revText;
  const uptime=document.getElementById('management-uptime'),uptimeText=uptimeMs!==null?duration(uptimeMs):'—';
  if(uptime&&uptime.textContent!==uptimeText)uptime.textContent=uptimeText;
}
function render(mode:'immediate'|'async'|'poll'='immediate'){
  if(!ready||dialog.open)return;
  // Defer background DOM updates while a primary pointer press is active or settling so
  // the browser still dispatches click on the original button before any re-render.
  if((mode==='poll'||mode==='async')&&pointerState!=='idle'){deferredRender=true;return;}
  deferredRender=false;
  const s=state;
  const ports=s?values(s.ports).sort((a,b)=>a.bridge_port-b.bridge_port):[],eps=values(labEndpoints()),up=ports.filter(p=>p.operational_up).length;
  if(s){
    if(!s.ports[selected])selected=ports[0]?.id??'';
    if(lastClickedPort&&!s.ports[lastClickedPort])lastClickedPort='';
    for(const pid of [...selectedPorts])if(!s.ports[pid])selectedPorts.delete(pid);
  }else{
    selected='';lastClickedPort='';selectedPorts.clear();
  }
  const navigation:readonly [string,UiIconName,string][]=[['overview','nav-overview','Switch overview'],['topology','nav-topology','Topology'],['endpoints','nav-endpoints','Endpoint library'],['vlans','nav-vlans','VLANs'],['fdb','nav-fdb','MAC address table'],['arp','nav-arp','ARP table'],['events','nav-events','Event history'],['snmp','nav-snmp','SNMP'],['radius','nav-radius','RADIUS'],['certificates','nav-certificates','Certificates'],['settings','nav-settings','Settings']];
  const switchCount=topology.switches.length;
  const multiSwitch=switchCount>1;
  const poweredOn=s?s.powered_on!==false:true;
  const workspaceBox=switchCount===0
    ? `<div class="workspace workspace-empty"><span class="empty-dot" aria-hidden="true"></span><div>No switches<small>Empty lab</small></div>${iconBtn('plus','new-switch','Add switch',{cls:'icon-btn-sm icon-btn-dark',tooltip:'Add virtual switch'})}</div>`
    : multiSwitch
      ? `<div class="workspace workspace-multi"><span class="${poweredOn?'live-dot':'empty-dot'}" aria-hidden="true"></span><div class="workspace-select"><select id="active-switch" aria-label="Active switch">${topology.switches.map(sw=>opt(sw.id,`${sw.name}${sw.powered_on===false?' [off]':''}`,sw.id===activeSwitch)).join('')}</select>${!poweredOn?'<small>Powered off</small>':''}</div></div>`
      : `<div class="workspace"><span class="${poweredOn?'live-dot':'empty-dot'}" aria-hidden="true"></span><div>${esc(s?.switch.name??topology.switches[0]?.name??'Switch')}${!poweredOn?'<small>Powered off</small>':''}</div></div>`;
  const unsaved=!!s?.configuration_status.unsaved;
  const powerBtn=poweredOn
    ? iconBtn('power','shutdown-top','Shut down switch',{elId:'power-toggle-switch',cls:'icon-btn-danger',tooltip:'Shut down switch'})
    : iconBtn('power','power-on-top','Power on switch',{elId:'power-toggle-switch',cls:'is-on',tooltip:'Power on switch'});
  const configActions=s
    ? `<div class="configuration-actions">${!poweredOn?'<span id="power-status" class="pill off" role="status">Powered off</span>':''}<span id="configuration-status" class="config-pill ${unsaved?'unsaved':'saved'}" role="status">${unsaved?'<i class="unsaved-dot" aria-hidden="true"></i>':''}${unsaved?'Unsaved changes':'Saved'}</span>${unsaved?iconBtn('save','save-configuration','Save configuration',{elId:'save-configuration',cls:'icon-btn-primary save-highlight',tooltip:'Save configuration to startup'}):''}${powerBtn}${iconBtn('rotate-ccw','reboot-top','Reboot switch',{elId:'reboot-switch',tooltip:poweredOn?'Reboot switch (restore startup config)':'Switch is powered off',disabled:!poweredOn})}</div>`
    : `<div class="configuration-actions">${button(`${uiIcon('plus')}<span>Add switch</span>`,'new-switch','','primary btn-with-icon')}</div>`;
  const copyAction=multiSwitch&&(page==='snmp'||page==='radius'||page==='vlans')?iconBtn('copy-switch','copy-switch-settings',page==='vlans'?'Copy VLANs from switch':'Copy from switch',{id:page,tooltip:page==='vlans'?'Copy VLANs from another switch…':'Copy settings from another switch…'}):'';
  const radiusCertShortcut=page==='radius'?button(`<span>Manage certificates</span>${uiIcon('arrow-right','ui-icon-sm')}`,'nav','certificates','subtle btn-with-icon'):'';
  const headingAction=[radiusCertShortcut,copyAction].filter(Boolean).join('');
  const paused=labPaused(),adv=labAdvance();
  const miniStatus=!s
    ? pill('No switches','off')
    : !poweredOn
      ? pill('Powered off','off')
      : pill(s.snmp_status.listener_ready?'SNMP online':'SNMP setup',s.snmp_status.listener_ready?'green':'amber');
  const dark=currentTheme()==='dark';
  const themeBtn=iconBtn(dark?'sun':'moon','toggle-theme',dark?'Switch to light mode':'Switch to dark mode',{elId:'theme-toggle',cls:'icon-btn-dark',tooltip:dark?'Switch to light mode':'Switch to dark mode'});
  // Keep live-ticking clock/revision/uptime values and disclosure open attributes outside
  // the shell template so idle polls patch text nodes in place without tearing down DOM.
  const nextShellTemplate=`<div class="shell"><aside class="sidebar"><a class="brand" href="/">${uiIcon('brand','brand-icon')} <strong>switch<span>lab</span></strong></a>${workspaceBox}<div class="nav-label">WORKSPACE</div><nav>${navigation.map(([id,icon,label])=>`<button id="nav-${id}" data-action="nav" data-id="${id}" aria-current="${page===id?'page':'false'}" class="${page===id?'active':''}"><span>${uiIcon(icon,'nav-icon')}</span>${label}${id==='endpoints'?`<b>${eps.length}</b>`:id==='topology'&&multiSwitch?`<b>${switchCount}</b>`:id==='arp'&&s?.arp?.length?`<b>${s.arp.length}</b>`:''}</button>`).join('')}</nav><div class="sidebar-bottom"><div class="session-role">${role==='viewer'?'Local viewer · Read only':'Local administrator'}</div><div class="mini-status">${miniStatus}</div><div class="sidebar-actions">${themeBtn}${iconBtn('download','export','Export scenario',{cls:'icon-btn-dark'})}${iconBtn('upload','import','Import scenario',{cls:'icon-btn-dark'})}${iconBtn('log-out','logout','Sign out',{cls:'icon-btn-dark icon-btn-danger'})}</div></div></aside><main><header class="sticky-bar"><div class="breadcrumb">Workspace <span>/</span> ${navigation.find(x=>x[0]===page)?.[2]}</div><div class="header-controls">${configActions}<details id="simulation"><summary id="simulation-summary">${uiIcon('clock','summary-icon')}Simulation</summary><div class="simulation-panel"><div class="simulation-time"><code id="simulation-clock"></code><span>${paused?'Paused':'Running'}</span></div><div class="actions"><button type="button" id="simulation-toggle" class="icon-btn" data-action="${paused?'resume':'pause'}" aria-label="${paused?'Resume':'Pause'}" data-tooltip="${paused?'Resume simulation':'Pause simulation'}" ${paused&&adv?.status==='waiting'?'disabled':''}>${uiIcon(paused?'play':'pause')}</button><button type="button" id="simulation-second" class="sim-step-btn" data-action="advance1" data-tooltip="Step +1 second" ${adv?.status==='waiting'?'disabled':''}>+1s</button><button type="button" id="simulation-advance" class="icon-btn" data-action="advance" aria-label="Advance simulation" data-tooltip="Advance custom duration…" ${adv?.status==='waiting'?'disabled':''}>${uiIcon('fast-forward')}</button></div>${adv?.status==='waiting'?`<div class="advance-progress" role="status"><p>Reached ${duration(adv.reached_ms)} / ${duration(adv.target_ms)}<small>Waiting for ${esc(adv.waiting_reason)}</small></p><button id="simulation-cancel" data-action="cancel-advance" data-id="${esc(adv.id)}">Cancel remaining advance</button></div>`:''}</div></details></div></header><div class="page"><div class="page-heading"><div><h1>${navigation.find(x=>x[0]===page)?.[2]}</h1></div>${headingAction?`<div class="actions">${headingAction}</div>`:''}</div>
  ${s&&!poweredOn?`<div id="powered-off-banner" class="notice warning"><span>${uiIcon('power','notice-icon')}</span><div><strong>${esc(s.switch.name)} is powered off</strong><small>SNMP and CoA listeners are stopped, ports are down, and connected links have dropped carrier.</small></div>${button(`${uiIcon('power','ui-icon-sm')}<span>Power on switch</span>`,'power-on-top','','primary btn-with-icon')}</div>`:''}
  ${s&&poweredOn&&!s.switch.identity.sys_object_id&&page!=='snmp'?`<div class="notice"><span>${uiIcon('info','notice-icon')}</span><div><strong>SNMP disabled</strong><small>Set a sysObjectID and read/write access.</small></div>${button(`<span>${can('configuration:write')?'Configure SNMP':'View SNMP'}</span>${uiIcon('arrow-right','ui-icon-sm')}`,'nav','snmp','text-button btn-with-icon')}</div>`:''}
  ${s?.snmp_status.documentation_identity?'<div class="notice warning">Documentation-only identity selected. This example value is not an assigned operational identity.</div>':''}
  ${(s?.warning??topology.warning)?`<div class="notice warning">${esc((s?.warning??topology.warning)!)}</div>`:''}
  ${s&&(s.counters.notification_drops||s.counters.learning_discards)?`<div class="notice warning">Capacity warning: ${s.counters.notification_drops} notifications dropped; ${s.counters.learning_discards} learning attempts rejected.</div>`:''}
  ${page==='overview'?(s?overview(ports,eps,up):noSwitchEmpty('No virtual switches yet','Add a virtual switch to configure ports, VLANs, SNMP, and traffic simulation. Shared endpoints, certificates, and the simulation clock stay available.')):page==='topology'?topologyView():page==='endpoints'?endpoints():page==='vlans'?(s?vlans():noSwitchEmpty('No virtual switches yet','Add a virtual switch to manage VLANs and SVI interfaces.')):page==='fdb'?(s?fdb():noSwitchEmpty('No virtual switches yet','Add a virtual switch to inspect learned MAC addresses.')):page==='arp'?(s?arpView():noSwitchEmpty('No virtual switches yet','Add a virtual switch to inspect dynamic and static ARP entries.')):page==='events'?(s?eventHistory():noSwitchEmpty('No virtual switches yet','Add a virtual switch to view per-switch event history.')):page==='snmp'?(s?snmpSettings():noSwitchEmpty('No virtual switches yet','Add a virtual switch to configure SNMP identity, access credentials, views, and traps.')):page==='radius'?radiusSettings():page==='certificates'?certificatesSettings():generalSettings()}
  <div class="page-foot"><span><span class="live-dot"></span> State revision <span id="state-revision"></span></span><span>${s?'Management uptime <span id="management-uptime"></span>':'Empty lab · <span id="management-uptime"></span>'}</span></div></div></main></div>`;
  if(nextShellTemplate===lastShellTemplate&&app.firstElementChild?.classList.contains('shell')){
    patchLiveMetrics();
    return;
  }
  const openDetails=[...document.querySelectorAll<HTMLDetailsElement>('.port-detail details[open], #event-history details[open], .event-list details[open]')].map(el=>el.id);
  const disclosure=simulation(),open=disclosure?.open;
  const focus=disclosure?.contains(document.activeElement)||document.activeElement?.closest('#radius-config,#certificates-config,.port-detail,nav,.configuration-actions,#event-history,.event-list')?document.activeElement?.id:undefined;
  const position={x:scrollX,y:scrollY};
  const reading=page==='events'&&!historyView.follow?[...document.querySelectorAll<HTMLElement>('#event-history [data-event-id]')].find(el=>el.getBoundingClientRect().bottom>0):undefined;
  const anchor=reading?{id:reading.dataset.eventId,top:reading.getBoundingClientRect().top}:undefined;
  app.innerHTML=nextShellTemplate;
  lastShellTemplate=nextShellTemplate;
  if(tooltipAnchor&&!tooltipAnchor.isConnected)hideTooltip();
  patchLiveMetrics();
  // Literal controls and helper-created controls share the same permission owner.
  for(const control of app.querySelectorAll<HTMLElement>('[data-action]'))if(!actionAllowed(control.dataset.action!))control.remove();
  if(open){const nextDisclosure=simulation();if(nextDisclosure)nextDisclosure.open=true;}
  for(const id of openDetails){const el=document.getElementById(id) as HTMLDetailsElement|null;if(el)el.open=true;}
  if(focus)document.getElementById(focus)?.focus({preventScroll:true});
  const row=anchor?document.querySelector<HTMLElement>(`#event-history [data-event-id="${anchor.id}"]`):undefined;
  window.scrollTo(position.x,row?position.y+row.getBoundingClientRect().top-anchor!.top:position.y);
}
function multiPortDetails(ports:Port[]){
  const chosen=ports.filter(p=>selectedPorts.has(p.id));
  return `<section class="card port-detail multi-port-detail" aria-label="Multi-port selection"><div class="card-head port-heading"><div><h2>${chosen.length} ports selected</h2></div><div class="actions">${iconBtn('sliders','bulk-ports',`Bulk configure ${chosen.length} ports`,{cls:'icon-btn-primary',badge:String(chosen.length),tooltip:`Bulk configure ${chosen.length} ports`})}<button type="button" class="icon-btn" data-clear-selection="1" aria-label="Clear selection" data-tooltip="Clear selection">${uiIcon('x')}</button></div></div><div class="detail-body"><div class="port-quick-bar"><div class="port-quick-status">${pill(`${chosen.filter(p=>p.operational_up).length}/${chosen.length} link up`,'green')}${pill(`${chosen.filter(p=>p.admin_up).length}/${chosen.length} admin up`)}</div><div class="actions">${iconBtn('power','bulk-admin-up','Admin up',{cls:'icon-btn-sm is-on',tooltip:'Set selected ports Admin up'})}${iconBtn('power','bulk-admin-down','Admin down',{cls:'icon-btn-sm is-off',tooltip:'Set selected ports Admin down'})}</div></div><div class="table-wrap multi-port-list"><table><thead><tr><th>Port</th><th>VLANs</th><th>Speed</th><th>State</th><th></th></tr></thead><tbody>${chosen.map(p=>`<tr><td>${button(esc(p.name),'select-port',p.id,'text-button')}</td><td><code>PVID ${p.pvid}</code>${p.admitted.length>1?`<small>allowed ${esc(p.admitted.join(','))}</small>`:''}</td><td>${formatSpeed(p.speed)}</td><td>${pill(p.operational_up?'Up':'Down',p.operational_up?'green':'')}</td><td class="row-actions"><button type="button" class="icon-btn icon-btn-sm icon-btn-quiet" data-remove-selected-port="${esc(p.id)}" aria-label="Remove ${esc(p.name)} from selection" data-tooltip="Remove from selection">${uiIcon('x')}</button></td></tr>`).join('')}</tbody></table></div></div></section>`;
}
function countersTableBody(ports:Port[]){
  const writable=can('configuration:write'),allSelected=ports.length>0&&ports.every(p=>selectedPorts.has(p.id));
  return `<div class="table-wrap"><table><thead><tr>${writable?'<th class="col-check"><input id="select-all-ports" type="checkbox" aria-label="Select all ports" '+(allSelected?'checked':'')+'></th>':''}<th>Interface</th><th>ifIndex / bridge port</th><th>VLANs / Speed</th><th>Admin</th><th>Operational</th><th>In octets</th><th>In unicast</th><th>In discards</th><th>Out octets</th></tr></thead><tbody>${ports.map(p=>`<tr>${writable?`<td class="col-check"><input type="checkbox" class="port-select-cb" data-port-id="${esc(p.id)}" aria-label="Select ${esc(p.name)}" ${selectedPorts.has(p.id)?'checked':''}></td>`:''}<td>${button(esc(p.name),writable?'edit-port':'event-port',p.id,'text-button')}</td><td><code>${p.if_index} / ${p.bridge_port}</code></td><td><code>PVID ${p.pvid}</code>${p.admitted.length>1?` <small>allowed ${esc(p.admitted.join(','))}</small>`:''}<small>${formatSpeed(p.speed)}</small></td><td>${p.admin_up?'Up':'Down'}</td><td>${pill(p.operational_up?'Up':'Down',p.operational_up?'green':'')}</td><td>${p.counters.in_octets.toLocaleString()}</td><td>${p.counters.in_ucast.toLocaleString()}</td><td>${p.counters.in_discards.toLocaleString()}</td><td>${(p.counters.out_octets??0).toLocaleString()}</td></tr>`).join('')}</tbody></table></div>`;
}
function overview(ports:Port[],eps:Endpoint[],up:number){
  const cur=state!;
  const p=cur.ports[selected];
  const writable=can('configuration:write');
  const multiActive=writable&&selectedPorts.size>=2;
  const viewToggle=`<div class="view-toggle" role="tablist" aria-label="Port view"><button type="button" role="tab" aria-selected="${portView==='faceplate'}" data-port-view="faceplate" class="view-toggle-btn ${portView==='faceplate'?'active':''}" aria-label="Faceplate view" data-tooltip="Faceplate view">${uiIcon('grid','ui-icon-sm')}</button><button type="button" role="tab" aria-selected="${portView==='counters'}" data-port-view="counters" class="view-toggle-btn ${portView==='counters'?'active':''}" aria-label="Counters table" data-tooltip="Counters table">${uiIcon('table','ui-icon-sm')}</button></div>`;
  const renderPort=(port:Port)=>{
    const isMulti=selectedPorts.has(port.id);
    const isSelected=multiActive?isMulti:selected===port.id;
    const attachedEps=port.attachments.map(id=>cur.endpoints[id]).filter(Boolean);
    const portTag=port.link
      ? `<span class="port-tag occupied">${iconSvg('switch','port-ep-icon')}<small>${port.link.stp_blocked?'LINK·BLK':'LINK'}</small></span>`
      : attachedEps.length===1
        ? `<span class="port-tag occupied">${iconSvg(inferEndpointIcon(attachedEps[0]),'port-ep-icon')}<small>${port.mode==='shared'?'SHARED':'DIRECT'}</small></span>`
        : attachedEps.length>1
          ? `<span class="port-tag occupied">${iconSvg(inferEndpointIcon(attachedEps[0]),'port-ep-icon')}<small>×${attachedEps.length}</small></span>`
          : `<span class="port-tag"><small>${port.mode==='shared'?'SHARED':'DIRECT'}</small></span>`;
    const tip=port.link
      ? `Port ${String(port.bridge_port).padStart(2,'0')} · Link to ${port.link.peer_switch_name}:${port.link.peer_port_name}`
      : attachedEps.length
        ? `Port ${String(port.bridge_port).padStart(2,'0')} · ${attachedEps.map(e=>e.name).join(', ')}`
        : '';
    return `<button aria-label="Port ${port.bridge_port}, ${port.operational_up?'up':'down'}" ${tip?`title="${esc(tip)}"`:''} data-action="select-port" data-id="${port.id}" class="port ${port.operational_up?'up':''} ${port.forced_down?'fault':''} ${isSelected?'selected':''} ${isMulti&&multiActive?'multi-selected':''}"><span class="port-number">${String(port.bridge_port).padStart(2,'0')}</span><div class="jack"><i></i><b></b></div>${portTag}</button>`;
  };
  // Rackmount vertical-first numbering: odd ports on top row, even ports directly below.
  const portPairs:string[]=[];
  for(let i=0;i<ports.length;i+=2){
    const top=ports[i],bottom=ports[i+1];
    portPairs.push(`<div class="port-pair">${renderPort(top)}${bottom?renderPort(bottom):'<div class="port-slot-empty" aria-hidden="true"></div>'}</div>`);
  }
  const poweredOn=cur.powered_on!==false;
  const chassisDotCls=!poweredOn?'off':cur.paused?'paused':'';
  const chassisLabel=!poweredOn?'POWERED OFF':cur.paused?'PAUSED':'RUNNING';
  const faceplateBody=`<div class="switch-chassis"><div class="chassis-label"><b>${esc(cur.switch.name)}</b><span>BRIDGE ${esc(cur.switch.base_mac)}</span></div><div class="port-grid">${portPairs.join('')}</div>${ports.length?'':'<p class="muted">No ports configured. Add a port to connect endpoints.</p>'}<div class="chassis-foot"><span class="chassis-status ${!poweredOn?'is-off':''}"><i class="status-dot ${chassisDotCls}" aria-hidden="true"></i>SYSTEM · ${chassisLabel}</span>${iconBtn('plus','new-port','Add port',{cls:'icon-btn-sm icon-btn-quiet'})}</div></div>`;
  const countersBody=ports.length?`${countersTableBody(ports)}<div class="counters-foot">${iconBtn('plus','new-port','Add port',{cls:'icon-btn-sm icon-btn-quiet'})}</div>`:`<div class="detail-body"><p class="muted">No ports configured. Add a port to connect endpoints.</p>${iconBtn('plus','new-port','Add port',{cls:'icon-btn-sm icon-btn-quiet'})}</div>`;
  const sidePanel=multiActive?multiPortDetails(ports):(p?portDetails(p):'');
  const recentCard=`<section class="card recent-activity-card" aria-label="Recent activity"><div class="card-head compact"><h2>Recent activity</h2>${iconBtn('arrow-right','nav','View history',{id:'events',cls:'icon-btn-sm icon-btn-quiet',tooltip:'View full event history'})}</div>${events.length?eventTable(events.slice(-4).reverse()):blank('No recent activity','Attach an endpoint to generate switch events.')}</section>`;
  return `<div class="stats stats-compact">${[['PORTS UP',`${up}`,`of ${ports.length}`],['ATTACHED ENDPOINTS',`${Object.keys(cur.attachments).length}`,`${eps.length} in library`],['LEARNED MAC / ARP',`${cur.fdb.length} / ${cur.arp?.length??0}`,`MAC limit ${cur.switch.fdb_limit.toLocaleString()}`],['VLANS',`${Object.keys(cur.vlans).length}`,`BRIDGE-MIB VLAN ${cur.switch.legacy_vlan}`]].map(([label,v,detail])=>`<div class="stat"><label>${label}</label><strong>${v}</strong><small>${detail}</small></div>`).join('')}</div><div class="overview-columns"><div class="overview-split ${portView==='counters'||!sidePanel?'split-stacked':''}"><section class="card port-card"><div class="card-head"><div><h2>Port map <span class="count">${ports.length}</span></h2></div><div class="actions"><span class="legend"><i></i> Up <i class="down"></i> Down</span>${viewToggle}</div></div>${portView==='faceplate'?faceplateBody:countersBody}</section>${sidePanel}${recentCard}</div></div>`;
}
function portDetails(p:Port){
  const cur=state!;
  const fact=(label:string,value:unknown)=>`<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;
  const occupancySummary=p.link
    ? `Linked to ${p.link.peer_switch_name}:${p.link.peer_port_name}${p.link.stp_blocked?' (STP blocked)':''}`
    : p.mode==='direct'&&p.attachments.length
      ? 'Direct (occupied)'
      : p.mode==='shared'&&p.attachments.length
        ? `Shared (${p.attachments.length} endpoint${p.attachments.length===1?'':'s'})`
        : 'Available';
  const headingPills=`${pill(p.operational_up?'Link up':'Link down',p.operational_up?'green':'')}${!p.admin_up?pill('Admin down','off'):''}${p.forced_down?pill('Forced link fault','red'):''}`;
  const headingActions=[
    iconBtn('power','port-toggle-admin',p.admin_up?'Admin down':'Admin up',{id:p.id,cls:`icon-btn-sm ${p.admin_up?'is-on':'is-off'}`,pressed:p.admin_up,tooltip:p.admin_up?'Disable port (Admin down)':'Enable port (Admin up)'}),
    iconBtn('zap','port-toggle-fault',p.forced_down?'Clear link fault':'Force link fault',{id:p.id,cls:`icon-btn-sm ${p.forced_down?'is-warn':''}`,pressed:p.forced_down,tooltip:p.forced_down?'Clear forced link fault':'Force link fault'}),
    iconBtn('sliders','edit-port','Configure port',{id:p.id,cls:'icon-btn-sm'}),
  ].filter(Boolean).join('');
  const topoLink=p.link?topology.links.find(l=>l.id===p.link!.link_id):undefined;
  const linkWarnBadge=topoLink?.vlan_warning?`<span class="pill amber link-vlan-warn" data-tooltip="${esc(topoLink.vlan_warning.details.join(' '))}">${uiIcon('alert-triangle','ui-icon-xs')}${esc(topoLink.vlan_warning.summary)}</span>`:'';
  const linkSection=p.link
    ? `<section class="port-attachments"><div class="subsection-head"><h3>Inter-switch link</h3><div class="actions">${iconBtn('pencil','edit-link','Edit link',{id:p.link.link_id,cls:'icon-btn-sm'})}${iconBtn('unplug','delete-link','Disconnect link',{id:p.link.link_id,cls:'icon-btn-sm icon-btn-danger'})}</div></div><div class="attached"><div class="ep-identity">${kindIcon('switch')}<div class="ep-identity-text"><b>${esc(p.link.peer_switch_name)} · ${esc(p.link.peer_port_name)}</b><small>${p.link.speed_mbps} Mbps · STP ${esc(p.link.stp_state)}${p.link.lldp_neighbor?` · LLDP ${esc(p.link.lldp_neighbor.sys_name||p.link.lldp_neighbor.port_id||p.link.lldp_neighbor.chassis_mac)}`:''}</small></div></div><div>${pill(p.link.stp_state==='forwarding'?'Forwarding':p.link.stp_state==='blocking'?'STP blocked':'Down',p.link.stp_state==='forwarding'?'green':p.link.stp_state==='blocking'?'amber':'')}${linkWarnBadge}</div></div></section>`
    : `<section class="port-attachments"><div class="subsection-head"><h3>Attached endpoints <span class="count">${p.attachments.length}</span></h3><div class="actions">${iconBtn('plug-plus','attach-port','Attach endpoint',{id:p.id,cls:'icon-btn-sm'})}</div></div>${p.attachments.map(id=>{const ep=cur.endpoints[id];const certStatus=endpointCertStatus(ep);return `<div class="attached"><div class="ep-identity">${endpointIcon(ep)}<div class="ep-identity-text"><div class="ep-title-row"><b>${esc(ep.name)}</b>${certStatus.badge?` ${certStatus.badge}`:''}</div><small>${ep.sources.length} traffic source${ep.sources.length===1?'':'s'} · ${ep.active?'Traffic enabled':'Traffic disabled'}</small></div></div><div>${iconBtn('pencil','edit-endpoint','Edit',{id,cls:'icon-btn-sm',tooltip:'Edit endpoint'})}${iconBtn('unplug','detach',`Disconnect ${ep.name}`,{id,cls:'icon-btn-sm icon-btn-danger',tooltip:'Disconnect endpoint',disabled:disconnecting.has(id)})}</div></div>`;}).join('')||'<p class="muted">No endpoint attached.</p>'}</section>`;
  return `<section class="card port-detail" aria-label="Selected port details"><div class="card-head port-heading port-heading-stacked"><div class="eyebrow">PORT ${String(p.bridge_port).padStart(2,'0')}</div><div class="port-heading-top"><div class="port-title-row"><h2>${esc(p.name)}</h2>${headingPills}</div>${headingActions?`<div class="actions">${headingActions}</div>`:''}</div><div class="port-meta">ifIndex ${p.if_index} · ${formatSpeed(p.speed)} · ${esc(occupancySummary)} · ${p.learned_count} learned MAC address${p.learned_count===1?'':'es'}</div></div><div class="detail-body"><div class="port-properties"><section class="port-fact-group"><h3>Link</h3><dl>${fact('Admin / carrier',`${p.admin_up?'Enabled':'Disabled'} / ${p.carrier?'Present':'Absent'}`)}${fact('Mode',p.link?'Inter-switch link':p.mode)}${p.mode==='shared'&&!p.link?fact('Shared link partner',p.shared_partner?'Present':'Absent'):''}${fact('Forced link fault',p.forced_down?'Active':'Off')}${fact('LLDP',cur.switch.lldp_enabled?p.lldp_mode:'Off')}</dl></section><section class="port-fact-group"><h3>VLANs</h3><dl>${fact('PVID',p.pvid)}${fact('Allowed',p.admitted.join(', '))}${fact('Untagged',p.untagged.join(', ')||'—')}${fact('Forbidden',p.forbidden.join(', ')||'—')}</dl></section></div>${linkSection}<section class="port-authentication">${authenticationDetail(p)}</section></div></section>`;
}
function topologyDiagram(){
  const sws=topology.switches,links=topology.links;
  if(!sws.length)return '';
  const W=860,H=310,cx=W/2,cy=H/2;
  const pos=new Map<string,{x:number;y:number}>();
  if(sws.length===1){pos.set(sws[0].id,{x:cx,y:cy});}
  else if(sws.length===2){pos.set(sws[0].id,{x:148,y:cy});pos.set(sws[1].id,{x:W-148,y:cy});}
  else{
    const rx=290,ry=104;
    sws.forEach((sw,i)=>{const a=-Math.PI/2+(2*Math.PI*i)/sws.length;pos.set(sw.id,{x:Math.round(cx+rx*Math.cos(a)),y:Math.round(cy+ry*Math.sin(a))});});
  }
  const pairCount=new Map<string,number>();
  const linkPathParts:string[]=[];
  const linkLabelParts:string[]=[];
  for(const l of links){
    const pa=pos.get(l.a_switch_id),pb=pos.get(l.b_switch_id);
    if(!pa||!pb)continue;
    const key=[l.a_switch_id,l.b_switch_id].sort().join('\0');
    const idx=pairCount.get(key)??0;pairCount.set(key,idx+1);
    const dx=pb.x-pa.x,dy=pb.y-pa.y,len=Math.hypot(dx,dy)||1;
    const offset=idx===0?0:(idx%2===1?1:-1)*Math.ceil(idx/2)*34;
    const mx=Math.round((pa.x+pb.x)/2+(-dy/len)*offset),my=Math.round((pa.y+pb.y)/2+(dx/len)*offset);
    const edgeCls=l.stp_state==='forwarding'?(l.vlan_warning?'warn':'fwd'):l.stp_state==='blocking'?'blk':'down';
    const tag=`${l.a_port_name} ↔ ${l.b_port_name}${l.stp_state==='blocking'?' (BLK)':l.stp_state==='down'?' (DOWN)':''}`;
    linkPathParts.push(`<path class="topo-edge is-${edgeCls}" d="M ${pa.x} ${pa.y} Q ${mx} ${my} ${pb.x} ${pb.y}"/>`);
    let labelGroup=`<text x="${mx}" y="${my-8}" text-anchor="middle" class="topo-edge-label">${esc(tag)}</text>`;
    if(l.vlan_warning){
      const warnText=l.vlan_warning.summary;
      const pillW=Math.max(84,Math.min(220,Math.ceil(warnText.length*5.8)+18));
      const pillX=Math.max(6,Math.min(W-pillW-6,Math.round(mx-pillW/2)));
      const pillY=Math.min(H-22,my+6);
      labelGroup+=`<g class="topo-edge-warn-group"><rect x="${pillX}" y="${pillY}" width="${pillW}" height="18" rx="9" class="topo-edge-warn-pill"/><text x="${pillX+Math.round(pillW/2)}" y="${pillY+12}" text-anchor="middle" class="topo-edge-warn">${esc(warnText)}</text></g>`;
    }
    linkLabelParts.push(labelGroup);
  }
  const nodeSvg=sws.map(sw=>{
    const p=pos.get(sw.id)!;
    const active=sw.id===activeSwitch;
    const off=sw.powered_on===false;
    const dotCls=off?'off':sw.snmp_status.listener_ready?'ok':'warn';
    const ip=sw.effective_management_ip??sw.snmp.host;
    const displayName=sw.name.length>24?sw.name.slice(0,23)+'…':sw.name;
    const meta=off?`Powered off · ${sw.port_count} ports`:`${ip}:${sw.snmp.port} · ${sw.ports_up}/${sw.port_count} up`;
    const nameNeed=Math.ceil(displayName.length*7.6)+44;
    const metaNeed=Math.ceil(meta.length*7.2)+34;
    const nodeW=Math.max(196,Math.min(264,Math.max(nameNeed,metaNeed)));
    const boxX=Math.max(8,Math.min(W-nodeW-8,Math.round(p.x-nodeW/2)));
    const boxY=Math.round(p.y-30);
    return `<g class="topo-node${active?' is-active':''}${off?' is-off':''}" data-switch-id="${esc(sw.id)}" transform="translate(${boxX},${boxY})"><rect class="topo-node-box" width="${nodeW}" height="60" rx="8"/><circle class="topo-node-dot topo-dot-${dotCls}" cx="15" cy="20" r="4.5"/><text x="27" y="24" class="topo-node-name">${esc(displayName)}</text><text x="14" y="42" class="topo-node-meta">${esc(meta)}</text></g>`;
  }).join('');
  return `<div class="topology-map-wrap"><svg class="topology-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Virtual switch topology graph">${linkPathParts.join('')}${nodeSvg}${linkLabelParts.join('')}</svg></div>`;
}
function topologyView(){
  const sws=topology.switches,links=topology.links;
  const snmpReady=sws.filter(s=>s.snmp_status.listener_ready).length;
  const poweredCount=sws.filter(s=>s.powered_on!==false).length;
  const upLinks=links.filter(l=>l.operational_up).length;
  const fwdLinks=links.filter(l=>l.stp_state==='forwarding').length;
  const totalPortsUp=sws.reduce((sum,s)=>sum+s.ports_up,0);
  const totalPorts=sws.reduce((sum,s)=>sum+s.port_count,0);
  const fixedSnmp=labFixedPorts().snmp;
  const swDetail=sws.length===0?'Empty lab':poweredCount===sws.length?(sws.length>1?'All powered on':'Powered on'):`${sws.length-poweredCount} powered off`;
  const statsHtml=`<div class="stats">${[
    ['VIRTUAL SWITCHES',`${poweredCount}/${sws.length}`,swDetail],
    ['ACTIVE SNMP LISTENERS',`${snmpReady}`,`of ${sws.length} switch${sws.length===1?'':'es'}`],
    ['INTER-SWITCH LINKS',`${upLinks}/${links.length}`,`${fwdLinks} forwarding · ${links.filter(l=>l.stp_state==='blocking').length} STP blocked`],
    ['PORTS UP',`${totalPortsUp}`,`of ${totalPorts} across switches`],
  ].map(([label,v,detail])=>`<div class="stat"><label>${label}</label><strong>${v}</strong><small>${detail}</small></div>`).join('')}</div>`;
  if(!sws.length){
    return `${statsHtml}<div class="overview-columns"><section id="topology-switches" class="card empty-lab-card"><div class="card-head"><div><h2>Virtual switches <span class="count">0</span></h2></div></div>${blank('No virtual switches yet','Add a virtual switch to simulate ports, VLANs, SNMP, LLDP, and inter-switch links. Shared endpoints, certificates, and the simulation clock stay ready.',button(`${uiIcon('plus')}<span>Add switch</span>`,'new-switch','','primary btn-with-icon'))}</section></div>`;
  }
  const neighbors=state?.lldp_neighbors??[];
  const activeName=state?.switch?.name??sws.find(sw=>sw.id===activeSwitch)?.name??'';
  const renderNeighborRow=(n:LldpNeighbor)=>{
    const extParts:string[]=[];
    if(n.port_vlan_id!=null)extParts.push(`PVID ${n.port_vlan_id}`);
    if(n.vlan_names&&n.vlan_names.length)extParts.push(`${n.vlan_names.length} VLAN${n.vlan_names.length===1?'':'s'}`);
    if(n.max_frame_size!=null)extParts.push(`${n.max_frame_size} B max frame`);
    const portLabel=n.port_id??n.port_name;
    const subtypeNote=n.port_id_subtype&&n.port_id_subtype!=='interfaceName'?`<small>${esc(portIdSubtypeShortLabel(n.port_id_subtype))}</small>`:'';
    return `<tr><td><b>${esc(n.local_port_name)}</b><small>bridgePort ${n.local_bridge_port}</small></td><td><b>${n.sys_name?esc(n.sys_name):'<span class="muted">—</span>'}</b>${n.sys_descr?`<small>${esc(n.sys_descr)}</small>`:''}</td><td>${esc(portLabel)}${subtypeNote}${n.port_desc?`<small>${esc(n.port_desc)}</small>`:''}${extParts.length?`<small>${esc(extParts.join(' · '))}</small>`:''}</td><td><code>${esc(n.chassis_mac)}</code></td><td><code>${esc(n.management_ip??'—')}</code></td></tr>`;
  };
  return `${statsHtml}
  <div class="overview-columns">
  <section id="topology-map" class="card"><div class="card-head"><div><h2>Topology map</h2></div><div class="actions"><span class="legend"><i class="topo-fwd"></i> Forwarding <i class="topo-blk"></i> STP blocked <i class="topo-down"></i> Down</span></div></div>${topologyDiagram()}</section>
  <section id="topology-switches" class="card"><div class="card-head"><div><h2>Virtual switches <span class="count">${sws.length}</span></h2></div>${iconBtn('plus','new-switch','Add switch',{cls:'icon-btn-primary',tooltip:'Add virtual switch'})}</div><div class="table-wrap"><table><thead><tr><th>Switch</th><th>Base MAC</th><th>Management / SNMP</th><th>SNMP status</th><th>Ports</th><th>FDB / ARP</th><th></th></tr></thead><tbody>${sws.map(sw=>{const off=sw.powered_on===false;return `<tr><td><b>${esc(sw.name)}</b>${sw.id===activeSwitch?` ${pill('Active','green')}`:''}${off?` ${pill('Powered off','off')}`:''}${!off&&sw.is_stp_root&&links.length?` ${pill('STP root')}`:''}${sw.unsaved?` <span class="pill amber"><i class="unsaved-dot" aria-hidden="true"></i>Unsaved</span>`:''}<small><code>${esc(sw.id)}</code></small></td><td><code>${esc(sw.base_mac)}</code></td><td><code>${esc(sw.snmp.host)}:${fixedSnmp??sw.snmp.port}</code><small>Mgmt IP: ${esc(sw.effective_management_ip??'—')}</small></td><td>${off?pill('Powered off','off'):pill(sw.snmp_status.listener_ready?'Ready':sw.snmp_status.reason,sw.snmp_status.listener_ready?'green':'amber')}<small>${!off&&sw.snmp_status.engine_boots?`Boots ${sw.snmp_status.engine_boots}`:''}</small></td><td>${sw.ports_up}/${sw.port_count} up</td><td>${sw.fdb_count} MAC · ${sw.arp_count??0} ARP</td><td class="row-actions">${iconBtn('arrow-up-right','select-switch',sw.id===activeSwitch?'Overview':'Open',{id:sw.id,cls:'icon-btn-sm',tooltip:sw.id===activeSwitch?'Open switch overview':'Open switch'})}${off?iconBtn('power','power-on-switch',`Power on ${sw.name}`,{id:sw.id,cls:'icon-btn-sm is-on',tooltip:`Power on ${sw.name}`}):iconBtn('power','shutdown-switch',`Shut down ${sw.name}`,{id:sw.id,cls:'icon-btn-sm icon-btn-danger',tooltip:`Shut down ${sw.name}`})}${iconBtn('sliders','manage-switch','Manage',{id:sw.id,cls:'icon-btn-sm',tooltip:'Manage switch'})}</td></tr>`;}).join('')}</tbody></table></div></section>
  <section id="topology-links" class="card"><div class="card-head"><div><h2>Inter-switch links <span class="count">${links.length}</span></h2></div>${iconBtn('link-plus','new-link','Connect switches',{cls:'icon-btn-primary',tooltip:'Connect switches'})}</div>${links.length?`<div class="table-wrap"><table><thead><tr><th>Endpoint A</th><th>Endpoint B</th><th>Speed</th><th>State</th><th></th></tr></thead><tbody>${links.map(l=>`<tr><td><b>${esc(l.a_switch_name)}</b><small>${esc(l.a_port_name)}</small></td><td><b>${esc(l.b_switch_name)}</b><small>${esc(l.b_port_name)}</small></td><td>${l.speed_mbps} Mbps${l.label?`<small>${esc(l.label)}</small>`:''}</td><td>${pill(l.stp_state==='forwarding'?'Forwarding':l.stp_state==='blocking'?(l.auto_stp_blocked?'STP blocked (auto)':'STP blocked (manual)'):'Down',l.stp_state==='forwarding'?'green':l.stp_state==='blocking'?'amber':'')}${l.vlan_warning?`<span class="pill amber link-vlan-warn" data-tooltip="${esc(l.vlan_warning.details.join(' '))}">${uiIcon('alert-triangle','ui-icon-xs')}${esc(l.vlan_warning.summary)}</span>`:''}<small>${l.admin_up?'Link enabled':'Link admin down'}</small></td><td class="row-actions">${iconBtn('pencil','edit-link','Edit',{id:l.id,cls:'icon-btn-sm',tooltip:'Edit link'})}${iconBtn('unplug','delete-link','Disconnect',{id:l.id,cls:'icon-btn-sm icon-btn-danger',tooltip:'Disconnect link'})}</td></tr>`).join('')}</tbody></table></div>`:blank('No inter-switch links','Add a second switch, then connect two free ports.',sws.length>1?button(`${uiIcon('link-plus')} Connect switches`,'new-link','','primary btn-with-icon'):button(`${uiIcon('plus')} Add switch`,'new-switch','','primary btn-with-icon'))}</section>
  <section id="topology-lldp" class="card"><div class="card-head"><div><h2>LLDP neighbors · ${esc(activeName)} <span class="count">${neighbors.length}</span></h2></div></div>${neighbors.length?`<div class="table-wrap"><table><thead><tr><th>Local port</th><th>Remote system</th><th>Remote port</th><th>Remote chassis MAC</th><th>Remote management IP</th></tr></thead><tbody>${neighbors.map(renderNeighborRow).join('')}</tbody></table></div>`:'<div class="detail-body"><p class="muted">No active LLDP neighbors.</p></div>'}</section>
  </div>`;
}
function hasSensitiveRadiusAttr(attrs?:DecodedRadiusAttr[]):boolean{
  if(!attrs?.length)return false;
  return attrs.some(a=>Boolean(a.sensitive)||Boolean(a.vendor_attributes?.some(sa=>sa.sensitive)));
}
function renderRadiusAttrTable(attrs:DecodedRadiusAttr[],revealed:boolean):string{
  const shown=attrs.filter(a=>a.status!=='absent');
  if(!shown.length)return '<p class="muted">None.</p>';
  return `<table class="radius-attr-table"><tbody>${shown.map(a=>{
    const typeCell=a.type!==undefined?`#${a.type}`:'';
    const badges=(a.status==='invalid'?'<span class="radius-tag warn">invalid</span>':'')+(a.supported===false?'<span class="radius-tag">non-enforced</span>':'');
    let valueHtml='';
    if(a.type===26&&a.vendor_id!==undefined){
      const vendorHead=`<div class="radius-vsa-meta"><b>${esc(a.vendor_name??`Vendor ${a.vendor_id}`)}</b><span>(ID ${a.vendor_id}${a.vsa_format==='raw'?' · raw':''})</span></div>`;
      if(a.vsa_format==='tlv'&&a.vendor_attributes?.length){
        valueHtml=vendorHead+`<div class="radius-vsa-sub">${a.vendor_attributes.map(sa=>{
          const masked=sa.sensitive&&!revealed;
          const val=masked?'<span class="radius-secret-masked">********</span>':esc(sa.display_value??sa.value??'');
          return `<div class="radius-vsa-sub-row"><span>[${sa.vendor_type}] ${esc(sa.name)}:</span> ${val}</div>`;
        }).join('')}</div>`;
      }else{
        const masked=Boolean(a.sensitive)&&!revealed;
        const val=masked?'<span class="radius-secret-masked">********</span>':esc(a.display_value??a.value??'');
        valueHtml=vendorHead+`<div>${val}</div>`;
      }
    }else{
      const masked=Boolean(a.sensitive)&&!revealed;
      valueHtml=masked?'<span class="radius-secret-masked">********</span>':esc(a.display_value??a.value??'');
    }
    return `<tr><td class="radius-attr-type">${esc(typeCell)}</td><td class="radius-attr-name">${esc(a.name)}${badges}</td><td class="radius-attr-val">${valueHtml}</td></tr>`;
  }).join('')}</tbody></table>`;
}
function renderRadiusSecretsButton(blockId:string,revealed:boolean):string{
  return `<button type="button" class="icon-btn icon-btn-sm icon-btn-labeled radius-secrets-toggle" data-toggle-secrets="${esc(blockId)}" aria-pressed="${revealed?'true':'false'}" aria-label="${revealed?'Hide secrets':'Show secrets'}" data-tooltip="${revealed?'Mask sensitive RADIUS values':'Reveal sensitive RADIUS values'}">${uiIcon(revealed?'eye-off':'eye')}<span>${revealed?'Hide secrets':'Show secrets'}</span></button>`;
}
function responseAttributes(response:AccessResponse|null,blockId='radius-resp'){
  if(!response)return '';
  const revealed=revealedSecretBlocks.has(blockId);
  const reqAttrs=response.request_attributes??[];
  const respAttrs=response.attributes??[];
  const hasSecrets=hasSensitiveRadiusAttr(respAttrs)||hasSensitiveRadiusAttr(reqAttrs);
  const codeLabel=response.nas_code_name??(response.nas_code===2?'Access-Accept':response.nas_code===3?'Access-Reject':String(response.nas_code));
  const omittedLegacy=(response.omitted??[]).map((a:any)=>`<div class="hint">${esc(a.name)}: Present × ${esc(a.count)}</div>`).join('');
  return `<div class="radius-attrs-wrap"><div class="radius-attrs-head"><p class="radius-attrs-title">RADIUS response: ${esc(codeLabel)}</p>${hasSecrets?renderRadiusSecretsButton(blockId,revealed):''}</div>${reqAttrs.length?`<div class="radius-attrs-section"><h4>Sent request attributes (${reqAttrs.length})</h4>${renderRadiusAttrTable(reqAttrs,revealed)}</div>`:''}<div class="radius-attrs-section"><h4>Received response attributes (${respAttrs.filter(a=>a.status!=='absent').length})</h4>${respAttrs.filter(a=>a.status!=='absent').length?renderRadiusAttrTable(respAttrs,revealed):'<p class="muted">No attributes returned.</p>'}${omittedLegacy}</div></div>`;
}
function authenticationHistory(p:Port,mac:string,portEvents:HistoryEvent[]){const rows=portEvents.filter(e=>!e.mac||e.mac===mac).slice(-20).reverse();return `<details id="auth-history-${esc(p.id)}-${esc(mac)}"><summary id="auth-history-toggle-${esc(p.id)}-${esc(mac)}">Authentication history (${rows.length} events)</summary>${eventTable(rows,`client-${p.id}-${mac}`)}</details>`;}
const accessControlLabel=(value:string)=>({'force-authorized':'Force authorized',auto:'Auto','force-unauthorized':'Force unauthorized'} as Record<string,string>)[value]??value;
const hostModeLabel=(value:string)=>({'single-host':'Single-host','multi-host':'Multi-host','multi-auth':'Multi-auth'} as Record<string,string>)[value]??value;
const authenticationMethodLabel=(value:string)=>({dot1x:'802.1X',mab:'MAB','dot1x-mab':'802.1X + MAB',tls:'EAP-TLS',peap:'PEAP-MSCHAPv2',ttls:'EAP-TTLS',teap:'EAP-TEAP'} as Record<string,string>)[value]??value;
function supplicantProfileSummary(profile:any):string{
  if(!profile)return 'None';
  if(profile.method==='ttls'){
    const inner=({pap:'PAP',mschapv2:'MSCHAPv2','eap-mschapv2':'EAP-MSCHAPv2'} as Record<string,string>)[profile.inner_method??'pap']??'PAP';
    return `EAP-TTLS · ${inner}`;
  }
  if(profile.method==='teap'){
    const mLbl=(v?:string|null)=>v==='mschapv2'?'EAP-MSCHAPv2':'EAP-TLS';
    if(profile.machine_method&&profile.inner_method)return `EAP-TEAP · Machine ${mLbl(profile.machine_method)} + User ${mLbl(profile.inner_method)}`;
    if(profile.machine_method)return `EAP-TEAP · Machine ${mLbl(profile.machine_method)}`;
    return `EAP-TEAP · ${mLbl(profile.inner_method)}`;
  }
  return authenticationMethodLabel(profile.method);
}
function authenticationDetail(p:Port){
  const cur=state!;
  const sessions=cur.authentication_sessions.filter(s=>s.port_id===p.id);
  const clients=cur.authentication_clients.filter(c=>c.port_id===p.id);
  const clientsByMac=new Map(clients.map(c=>[c.mac,c]));
  const sessionsByMac=new Map(sessions.map(s=>[s.mac,s]));
  const portAccessEvents=events.filter(e=>e.port_id===p.id&&eventCategory(e)==='Access');
  const accountingBySession=new Map<string,number>();
  if(cur.radius.accounting.enabled){for(const r of cur.radius.accounting_status.records){accountingBySession.set(r.session_id,(accountingBySession.get(r.session_id)??0)+1);}}
  const addresses=[...new Set([...p.attachments.flatMap(id=>cur.endpoints[id].sources.map(s=>s.mac)),...clients.map(c=>c.mac),...sessions.map(s=>s.mac)])];
  const policy=p.authentication;

  return `<div class="subsection-head"><div><h3>Port access</h3></div><div class="access-policy">${pill(accessControlLabel(policy.control))}${pill(hostModeLabel(policy.host_mode))}${pill(authenticationMethodLabel(policy.method))}</div></div>${addresses.length?`<div class="table-wrap"><table class="authentication-clients"><thead><tr><th>Client MAC</th><th>Access</th><th>Method / reason</th><th>Effective VLAN</th><th>Session</th><th>Admitted packets</th><th>Details</th></tr></thead><tbody>${addresses.map(mac=>{
    const client=clientsByMac.get(mac),session=sessionsByMac.get(mac)??(policy.host_mode==='multi-host'?sessions[0]:undefined);
    const status=policy.control==='force-authorized'?'Force authorized':policy.control==='force-unauthorized'?'Force unauthorized':session?'Authorized':client?.status??'Waiting';
    const statusStyle=policy.control==='force-authorized'||session?'green':(client?.status==='failed'||client?.status==='blocked'||policy.control==='force-unauthorized')?'amber':'';
    const timeoutText=session?`${session.lease_deadline_ms===null?'':`Session timeout at ${duration(session.lease_deadline_ms)} (simulation time)${session.idle_deadline_ms!==null?' · ':''}`}${session.idle_deadline_ms===null?'':`Idle timeout at ${duration(session.idle_deadline_ms)} (simulation time)`}`:'';
    const actionsHtml=session&&session.mac===mac?`<div class="session-actions">${iconBtn('refresh-cw','radius-reauthenticate','Reauthenticate',{id:session.id,cls:'icon-btn-sm',tooltip:'Reauthenticate session'})}${iconBtn('rotate-ccw','radius-restart','Restart authentication',{id:session.id,cls:'icon-btn-sm',tooltip:'Restart authentication'})}</div>`:'';
    const effectiveResp=client?.response??session?.response??null;
    const respBlockId=`client-resp-${p.id}-${mac}`;
    return `<tr data-client-mac="${esc(mac)}"><td class="auth-cell" data-label="Client MAC"><code>${esc(mac)}</code></td><td class="auth-cell auth-cell-access" data-label="Access">${pill(status,statusStyle)}</td><td class="auth-cell" data-label="Method / reason">${esc(authenticationMethodLabel(session?.method??client?.method??'—'))}${client?.reason?`<small>${esc(client.reason)}</small>`:''}</td><td class="auth-cell" data-label="Effective VLAN">${session?`${session.vid}<small>${esc(session.source==='radius'?'RADIUS-assigned':session.source==='port-default'?'PVID':session.source)}</small>`:policy.control==='force-authorized'?`${p.pvid}<small>PVID</small>`:'—'}</td><td class="auth-cell" data-label="Session">${session?`<code class="session-id">${esc(session.id)}</code><small>Started ${duration(session.started_ms)}${session.mac!==mac?' · Shared service':''}</small>${timeoutText?`<small>${timeoutText}</small>`:''}`:'—'}</td><td class="auth-cell" data-label="Admitted packets">${session?`${session.in_packets}<small>Accounting: ${!cur.radius.accounting.enabled?'disabled':`${accountingBySession.get(session.id)??0} queued`}</small>`:'—'}</td><td class="auth-cell-footer"><div class="auth-disclosures">${effectiveResp?`<details id="current-response-${esc(p.id)}-${esc(mac)}"><summary id="current-response-toggle-${esc(p.id)}-${esc(mac)}">RADIUS attributes</summary>${responseAttributes(effectiveResp,respBlockId)}</details>`:''}${authenticationHistory(p,mac,portAccessEvents)}</div>${actionsHtml}</td></tr>`;
  }).join('')}</tbody></table></div>`:'<p class="muted">No client sources on this port.</p>'}`;
}
function sourceConditions(e:Endpoint,sessionByPortMac:Map<string,AuthSession>,firstSessionByPort:Map<string,AuthSession>,portSets:Map<string,{admitted:Set<number>;forbidden:Set<number>}>){const cur=state;if(!cur)return '';const pid=cur.attachments[e.id];if(!pid)return '';const p=cur.ports[pid];const sets=portSets.get(pid)!;const invalid=e.sources.filter(s=>{const session=p.authentication.control==='auto'?(sessionByPortMac.get(`${pid}\0${s.mac}`)??(p.authentication.host_mode==='multi-host'?firstSessionByPort.get(pid):undefined)):undefined;const vid=session?.vid??(s.tag==='untagged'?p.pvid:s.tag);return !cur.vlans[String(vid)]||sets.forbidden.has(vid)||(session?s.tag!=='untagged'&&s.tag!==vid:!sets.admitted.has(vid));});return invalid.length?pill(`${invalid.length} rejected VLAN source${invalid.length>1?'s':''}`,'amber'):'';}
function endpointAttachment(eid:string):TopologyEndpointAttachment|null{
  const att=topology.endpoint_attachments?.[eid];
  if(att)return att;
  if(state&&activeSwitch){
    const localPid=state.attachments[eid];
    if(localPid&&state.ports[localPid])return {switch_id:activeSwitch,switch_name:state.switch.name,port_id:localPid,port_name:state.ports[localPid].name};
  }
  return null;
}
function endpointCommStatus(eid:string,sid?:string):EndpointCommStatus|undefined{
  if(!sid)return undefined;
  const key=`${eid}:${sid}`;
  return topology.endpoint_communications?.[key]??state?.endpoint_communications?.[key];
}
function endpoints(){const all=values(labEndpoints()),needle=search.toLowerCase(),eps=needle?all.filter(e=>`${e.name} ${e.sources.map(s=>`${s.mac} ${s.ip_address??''} ${s.target_ip??''}`).join(' ')}`.toLowerCase().includes(needle)):all;const multi=topology.switches.length>1,hasSwitches=topology.switches.length>0;const sessionByPortMac=new Map<string,AuthSession>(),firstSessionByPort=new Map<string,AuthSession>();for(const s of state?.authentication_sessions??[]){sessionByPortMac.set(`${s.port_id}\0${s.mac}`,s);if(!firstSessionByPort.has(s.port_id))firstSessionByPort.set(s.port_id,s);}const portSets=new Map(values(state?.ports??{}).map(p=>[p.id,{admitted:new Set(p.admitted),forbidden:new Set(p.forbidden)}]));return `<section class="card"><div class="card-head"><div><h2>Endpoint library <span class="count">${all.length}</span></h2></div><div class="actions"><input id="search" placeholder="Search name, MAC or IP…" aria-label="Search endpoints" value="${esc(search)}">${iconBtn('plus','new-endpoint','New endpoint',{cls:'icon-btn-primary'})}</div></div>${eps.length?`<div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Sources</th><th>Activity</th><th>Attachment</th><th></th></tr></thead><tbody>${eps.map(e=>{const certStatus=endpointCertStatus(e);const att=endpointAttachment(e.id);const attLabel=att?(multi?`${att.switch_name} · ${att.port_name}`:att.port_name):'';const attCell=!hasSwitches?'<span class="muted">No switches</span>':can('configuration:write')?(att?button(esc(attLabel),'attachment',e.id,'text-button'):iconBtn('plug','attachment','Attach',{id:e.id,cls:'icon-btn-sm icon-btn-quiet',tooltip:'Attach to port'})):(att?(att.switch_id===activeSwitch?button(esc(attLabel),'event-port',att.port_id,'text-button'):esc(attLabel)):'Disconnected');return `<tr><td><div class="ep-identity">${endpointIcon(e,'sm')}<div class="ep-title-row"><b>${esc(e.name)}</b>${certStatus.badge?` ${certStatus.badge}`:''}</div></div></td><td>${e.sources.slice(0,3).map(s=>{const comm=s.target_ip?endpointCommStatus(e.id,s.id):undefined;const commBadge=comm?`<span class="pill ${comm.state==='resolved'?'green':'amber'}" data-tooltip="${esc(comm.detail)}">${comm.state==='resolved'?(comm.routed?'Routed':'Resolved'):'Unresolved'}</span>`:'';return `<div class="source-line"><code>${esc(s.mac)}</code>${pill(s.tag==='untagged'?'untagged':`VLAN ${s.tag}`)}${s.ip_address?`<code>${esc(s.ip_address)}</code>`:'<span class="muted">L2 only</span>'}${s.target_ip?`<span class="source-target">${uiIcon('arrow-right','ui-icon-xs')}<code>${esc(s.target_ip)}</code>${commBadge}</span>`:''}</div>`;}).join('')||'<span class="muted">No sources</span>'}${e.sources.length>3?`<small>+${e.sources.length-3} more sources</small>`:''}${sourceConditions(e,sessionByPortMac,firstSessionByPort,portSets)}</td><td>${pill(e.active?'Traffic enabled':'Traffic disabled',e.active?'green':'')}</td><td>${attCell}</td><td class="row-actions">${iconBtn('pencil','edit-endpoint','Edit',{id:e.id,cls:'icon-btn-sm',tooltip:'Edit endpoint'})}</td></tr>`;}).join('')}</tbody></table></div>`:blank('No endpoints','Create an endpoint with a MAC source, then attach it to a switch port.',button(`${uiIcon('plus')} Create endpoint`,'new-endpoint','','primary btn-with-icon'))}</section>`;}
function vlans(){const cur=state!;const admitted=new Map<number,number[]>(),untagged=new Map<number,number[]>(),forbidden=new Map<number,number[]>(),learned=new Map<number,number>();for(const p of values(cur.ports)){for(const vid of p.admitted){const a=admitted.get(vid);if(a)a.push(p.bridge_port);else admitted.set(vid,[p.bridge_port]);}for(const vid of p.untagged){const a=untagged.get(vid);if(a)a.push(p.bridge_port);else untagged.set(vid,[p.bridge_port]);}for(const vid of p.forbidden){const a=forbidden.get(vid);if(a)a.push(p.bridge_port);else forbidden.set(vid,[p.bridge_port]);}}for(const r of cur.fdb)learned.set(r.vid,(learned.get(r.vid)??0)+1);const mgmtIface=(cur.l3_interfaces??[]).find(i=>i.kind==='management');return `<section class="card"><div class="card-head"><div><h2>VLAN inventory</h2></div>${iconBtn('plus','new-vlan','Add VLAN',{cls:'icon-btn-primary'})}</div><div class="table-wrap"><table><thead><tr><th>VLAN</th><th>Name</th><th>SVI IPv4</th><th>FDB ID</th><th>Member ports</th><th>Untagged</th><th>Forbidden</th><th>Learned</th><th></th></tr></thead><tbody>${values(cur.vlans).sort((a,b)=>a.vid-b.vid).map(v=>`<tr><td>${pill(String(v.vid),v.vid===1?'green':'')}</td><td><b>${esc(v.name)}</b>${v.vid===1?'<small>Permanent default</small>':''}</td><td>${v.svi_ip?`<code>${esc(v.svi_ip)}</code>`:(mgmtIface&&mgmtIface.vid===v.vid?`<code>${esc(mgmtIface.ip_address)}</code><small>Management IP</small>`:'<span class="muted">—</span>')}</td><td><code>${v.fdb_id}</code></td><td>${admitted.get(v.vid)?.join(', ')||'—'}</td><td>${untagged.get(v.vid)?.join(', ')||'—'}</td><td>${forbidden.get(v.vid)?.join(', ')||'—'}</td><td>${learned.get(v.vid)??0}</td><td class="row-actions">${iconBtn('pencil','edit-vlan','Edit',{id:String(v.vid),cls:'icon-btn-sm',tooltip:'Edit VLAN'})}</td></tr>`).join('')}</tbody></table></div></section>`;}
function fdb(){const cur=state!;return `<section class="card"><div class="card-head"><div><h2>MAC address table <span class="count">${cur.fdb.length}</span></h2><p>Aging ${cur.switch.aging_seconds}s · BRIDGE-MIB VLAN ${cur.switch.legacy_vlan}</p></div>${iconBtn('eraser','clear','Clear dynamic MAC entries',{cls:'icon-btn-danger',tooltip:'Clear dynamic MAC entries…'})}</div>${cur.fdb.length?`<div class="table-wrap"><table><thead><tr><th>MAC address</th><th>VID</th><th>FDB ID</th><th>Bridge port</th><th>ifIndex</th><th>Last observed</th><th>Expires in</th></tr></thead><tbody>${[...cur.fdb].sort((a,b)=>a.vid-b.vid||a.mac.localeCompare(b.mac)).map(r=>`<tr><td><code>${esc(r.mac)}</code></td><td>${pill(String(r.vid))}</td><td>${r.fdb_id}</td><td>${r.bridge_port}</td><td>${r.if_index}</td><td><code>${duration(r.last_seen_ms)}</code></td><td><code>${(r.remaining_ms/1000).toFixed(1)}s</code></td></tr>`).join('')}</tbody></table></div>`:blank('No learned MAC addresses','Attach an active endpoint to an up port to begin learning.',button(`<span>Open endpoint library</span>${uiIcon('arrow-right')}`,'nav','endpoints','primary btn-with-icon'))}</section>`;}
function arpView(){
  const cur=state!;
  const rows=cur.arp??[];
  const ifaces=cur.l3_interfaces??[];
  const l3Strip=`<div class="l3-strip"><span class="l3-strip-label">Switch L3 IPs</span>${ifaces.length?ifaces.map(i=>`<span class="l3-chip">${pill(`VLAN ${i.vid}`)}<code>${esc(i.ip_address)}</code><small>${esc(i.kind==='management'?'Management':'SVI')}</small></span>`).join(''):'<span class="muted">None configured — set a Management IP in Settings or a VLAN SVI IP in VLANs.</span>'}</div>`;
  return `<section id="arp-table" class="card"><div class="card-head"><div><h2>ARP table <span class="count">${rows.length}</span></h2><p>Dynamic ARP aging ${cur.switch.arp_aging_seconds??300}s · IP-MIB ipNetToMedia / ipNetToPhysical</p></div><div class="actions">${iconBtn('plus','arp-static-add','Add static ARP entry',{cls:'icon-btn-primary',tooltip:'Add static ARP entry'})}${iconBtn('eraser','arp-clear','Clear dynamic ARP entries',{cls:'icon-btn-danger',tooltip:'Clear dynamic ARP entries…'})}</div></div>${l3Strip}${rows.length?`<div class="table-wrap"><table><thead><tr><th>IPv4 address</th><th>MAC address</th><th>VLAN</th><th>Port / ifIndex</th><th>Type</th><th>Last seen</th><th>Expires in</th><th></th></tr></thead><tbody>${rows.map(r=>`<tr><td><code>${esc(r.ip_address)}</code></td><td><code>${esc(r.mac)}</code></td><td>${pill(String(r.vid))}</td><td>${esc(r.port_name)}<small>ifIndex ${r.if_index}</small></td><td>${pill(r.entry_type==='static'?'Static':'Dynamic',r.entry_type==='static'?'green':'')}</td><td>${r.last_seen_ms!==null?`<code>${duration(r.last_seen_ms)}</code>`:'<span class="muted">—</span>'}</td><td>${r.entry_type==='static'?'<span class="muted">Static</span>':r.remaining_ms!==null?`<code>${(r.remaining_ms/1000).toFixed(1)}s</code>`:'—'}</td><td class="row-actions">${r.entry_type==='static'&&r.id?iconBtn('x','arp-static-delete','Delete static ARP entry',{id:r.id,cls:'icon-btn-sm icon-btn-danger',tooltip:'Delete static ARP entry'}):''}</td></tr>`).join('')}</tbody></table></div>`:blank('No ARP entries','Switch ARP entries appear when an endpoint targets this switch\'s L3 IP or routes through its VLAN SVIs. Pure L2 transit traffic learns MACs in the FDB only.',button(`<span>Open endpoint library</span>${uiIcon('arrow-right')}`,'nav','endpoints','primary btn-with-icon'))}</section>`;
}
type HistoryEvent = {id:number;kind:string;simulation_ms:number;revision?:number;uptime?:number;[key:string]:any};
const eventCategories=['System','Connectivity','Access','Switching','SNMP'];
const historyView={category:'',subject:'',text:'',outcome:'',follow:true,ceiling:0,floor:0,page:0,group:true};
const eventTime=(ms:number)=>`${duration(ms)}.${String(Math.floor(ms%1000)).padStart(3,'0')}`;
function eventCategory(e:HistoryEvent){
  if(e.kind==='snmp-set'||e.kind==='notification'||e.kind==='coldStart'||e.kind==='lldpRemTablesChange')return 'SNMP';
  if(['attach','detach','linkUp','linkDown','lldp-neighbor-add','lldp-neighbor-remove'].includes(e.kind))return 'Connectivity';
  if(/^(authentication|pae)-/.test(e.kind)||['dynamic-coa','dynamic-disconnect','accounting','accounting-warning'].includes(e.kind))return 'Access';
  if(['mac-learn','mac-move','mac-age','fdb-clear','arp-learn','arp-age','arp-clear','arp-static-save','arp-static-delete','admission-rejected','learning-capacity','invalidated-work'].includes(e.kind))return 'Switching';
  return 'System';
}
const eventNames:Record<string,string>={
  'snmp-set':'SNMP SET applied','port-create':'Port added','port-delete':'Port deleted','port-edit':'Port settings applied','switch-edit':'Switch settings applied',
  'configuration-saved':'Configuration saved','boot':'Switch booted','shutdown':'Switch shut down','power-on':'Switch powered on','scenario-import':'Scenario imported',
  'endpoint-created':'Endpoint created','endpoint-edit':'Endpoint updated','endpoint-delete':'Endpoint deleted',
  'attach':'Endpoint connected','detach':'Endpoint disconnected','linkUp':'Link up','linkDown':'Link down',
  'lldp-neighbor-add':'LLDP neighbor discovered','lldp-neighbor-remove':'LLDP neighbor removed',
  'vlan-create':'VLAN created','vlan-edit':'VLAN settings applied','vlan-delete':'VLAN deleted',
  'mac-learn':'MAC address learned','mac-move':'MAC address moved','mac-age':'MAC address aged out',
  'fdb-clear':'Dynamic MAC entries cleared','arp-learn':'ARP entry learned','arp-age':'ARP entry aged out',
  'arp-clear':'Dynamic ARP entries cleared','arp-static-save':'Static ARP entry saved','arp-static-delete':'Static ARP entry deleted',
  'admission-rejected':'Traffic not admitted','learning-capacity':'MAC table capacity reached',
  'invalidated-work':'Stale traffic work discarded','pause':'Simulation paused','resume':'Simulation resumed',
  'authentication-started':'Authentication started','authentication-authorized':'Access authorized',
  'authentication-failed':'Authentication failed','authentication-ended':'Session ended','authentication-blocked':'Authentication blocked',
  'authentication-discovery':'Waiting for supplicant','authentication-no-supplicant':'No supplicant response',
  'authentication-method-fallback':'MAB fallback started','authentication-work-limit':'Authentication work limit reached',
  'authentication-reauthenticate':'Reauthentication requested','authentication-restart':'Authentication restarted',
  'authentication-logoff':'Client logged off','pae-initialize':'Port authentication initialized','pae-reauthenticate':'Reauthentication requested',
  'dynamic-coa':'Authorization changed','accounting':'RADIUS accounting','accounting-warning':'Accounting warning',
  'notification':'Trap delivery','coldStart':'coldStart notification','lldpRemTablesChange':'lldpRemTablesChange notification','source-supplicant-save':'Supplicant profile saved',
  'radius-material-csr':'Client CSR generated','radius-material-complete-csr':'Signed certificate imported',
  'radius-material-enroll-csr':'Certificate enrolled with CA','radius-material-check-enrollment':'Issued certificate fetched from CA',
  'ca-save':'Certificate authority saved','ca-delete':'Certificate authority deleted',
  'radius-settings':'RADIUS settings applied','snmp-settings':'SNMP settings applied','switch-copy-settings':'Switch settings copied',
};
function eventSummary(e:HistoryEvent){if(e.kind==='attach'&&e.before_port_id&&e.after_port_id&&e.before_port_id!==e.after_port_id)return 'Endpoint moved';return eventNames[e.kind]??e.kind.replaceAll('-',' ');}
function eventOutcome(e:HistoryEvent){return e.status??({'authentication-authorized':'authorized','authentication-failed':'failed','authentication-blocked':'blocked','authentication-started':'pending','authentication-discovery':'pending','authentication-ended':'ended','snmp-set':'applied'} as Record<string,string>)[e.kind]??'';}
function historyPause(){if(historyView.follow){historyView.ceiling=events.at(-1)?.id??0;historyView.floor=events[0]?.id??0;historyView.follow=false;}}
function eventPort(id:string,index?:number){if(Number.isInteger(index))return String(index);const p=state?.ports[id];return p?`${p.if_index} (current)`:'unavailable';}
function eventEndpoint(e:HistoryEvent){if(e.endpoint_name!==undefined)return e.endpoint_name;const endpoint=labEndpoints()[e.endpoint_id];return endpoint?`${endpoint.name} (current)`:'Endpoint removed';}
function eventDestination(e:HistoryEvent){if(e.destination!==undefined)return e.destination;const target=state?.targets[e.target_id];return target?`${destinationLabel(target)} (current)`:'Destination unavailable';}
function eventServer(e:HistoryEvent){if(e.server_label!==undefined)return e.server_label;const server=state?.radius.accounting.targets.find((target:any)=>target.id===e.target_id);return server?`${server.label} (current)`:'Server unavailable';}
function eventResource(e:HistoryEvent){
  const kind=e.kind.replace(/-(save|delete|csr|complete-csr|enroll-csr|check-enrollment)$/,'');
  const resources:Record<string,[string,any]>={
    credential:['Credential',state?.credentials[e.resource_id]],group:['Group',state?.groups[e.resource_id]],view:['View',state?.views[e.resource_id]],target:['Destination',state?.targets[e.resource_id]],
    'radius-server':['Authentication server',state?.radius.servers.find((s:any)=>s.id===e.resource_id)],
    'accounting-target':['Accounting server',state?.radius.accounting.targets.find((s:any)=>s.id===e.resource_id)],
    'dynamic-sender':['Dynamic authorization client',state?.radius.dynamic_authorization.senders.find((s:any)=>s.id===e.resource_id)],
    'radius-material':['Certificate',labMaterials()[e.resource_id]],'radius-template':['Supplicant template',labTemplates()[e.resource_id]],
    'ca':['Certificate authority',labCas()[e.resource_id]],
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
  if(e.ip_address)parts.push(e.ip_address);
  if(e.mac||e.source_mac)parts.push(e.mac??e.source_mac);
  if(e.vid!==undefined&&e.vid!==null)parts.push(`VLAN ${e.vid}`);
  if(e.target_id)parts.push(`Destination ${e.kind==='accounting'?eventServer(e):eventDestination(e)}`);
  if(e.resource_id)parts.push(`Record ${eventResource(e).label}`);
  if(!parts.length&&e.session_id)parts.push(`Session ${e.session_id}`);
  return parts.join(' · ')||'Switch';
}
const eventDetailLabels:Record<string,string>={id:'Event ID',kind:'Event type',revision:'Transaction revision',uptime:'Management uptime (cs)',ip_address:'IPv4 address',mac:'Client MAC',vid:'VLAN',session_id:'Session ID',attempt_id:'Attempt ID',record_id:'Accounting record ID',notification_id:'Notification event ID',reason:'Reason',status:'Status',method:'Method',source:'VLAN source',assignments:'SET assignments',accounting_type:'Accounting type',count:'Count',late:'Late start',test:'Test notification',mab_fallback:'MAB fallback',limit:'Capacity',admin:'Administrative state',before:'Previous link state',after:'Link state',nas_code:'RADIUS response code'};
const eventFieldLabels:Record<string,string>={admin_up:'Port enabled',shared_partner:'Shared link partner',forced_down:'Forced link fault',pvid:'PVID',admitted:'Allowed VLANs',untagged:'Untagged VLANs',forbidden:'Forbidden VLANs',link_notifications:'Link notifications'};
function eventDetails(e:HistoryEvent,scope:string){
  const fields=Object.entries(eventDetailLabels).filter(([key])=>e[key]!==undefined).map(([key,label])=>`<div><dt>${label}</dt><dd>${esc(e[key]===null?'None':e[key])}</dd></div>`);
  const subjectField=(label:string,value:string)=>fields.push(`<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`);
  if(e.port_id||e.if_index!==undefined)subjectField('Port ID',eventPort(e.port_id,e.if_index));
  if(e.endpoint_id)subjectField('Endpoint ID',eventEndpoint(e));
  if(e.source_id){const source=labEndpoints()[e.endpoint_id]?.sources.find(s=>s.id===e.source_id);subjectField('Source ID',e.source_mac??(source?`${source.mac} (current)`:'Source unavailable'));}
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
  for(const [key,label] of [['before_port_id','View previous port'],['after_port_id','View connected port']])if(e[key]&&state?.ports[e[key]])actions.push(`<button id="event-${key}-link-${scope}-${e.id}" data-action="event-port" data-id="${esc(e[key])}" class="text-button">${label}</button>`);
  if(e.port_id&&state?.ports[e.port_id])actions.push(`<button id="event-port-link-${scope}-${e.id}" data-action="event-port" data-id="${esc(e.port_id)}" class="text-button">View port</button>`);
  if(e.port_id&&e.mac&&state?.ports[e.port_id])actions.push(`<button id="event-client-link-${scope}-${e.id}" data-action="event-client" data-id="${esc(e.port_id)}" data-mac="${esc(e.mac)}" class="text-button">View client on port</button>`);
  if(e.endpoint_id&&labEndpoints()[e.endpoint_id])actions.push(`<button id="event-endpoint-link-${scope}-${e.id}" data-action="event-endpoint" data-id="${esc(e.endpoint_id)}" class="text-button">View endpoint</button>`);
  const evRespBlock=`ev-resp-${scope}-${e.id}`;
  const evAttrBlock=`ev-attr-${scope}-${e.id}`;
  const evAttrHtml=Array.isArray(e.attributes)&&e.attributes.length
    ? (()=>{const rev=revealedSecretBlocks.has(evAttrBlock);const sec=hasSensitiveRadiusAttr(e.attributes);return `<details id="event-attrs-${scope}-${e.id}"><summary id="event-attrs-toggle-${scope}-${e.id}">RADIUS attributes (${e.attributes.length})</summary><div class="radius-attrs-wrap">${sec?`<div class="radius-attrs-head"><span></span>${renderRadiusSecretsButton(evAttrBlock,rev)}</div>`:''}<div class="radius-attrs-section">${renderRadiusAttrTable(e.attributes,rev)}</div></div></details>`;})()
    : '';
  return `<div class="event-details"><dl class="facts">${fields.join('')}</dl>${e.response?`<details id="event-response-${scope}-${e.id}"><summary id="event-response-toggle-${scope}-${e.id}">RADIUS attributes</summary>${responseAttributes(e.response,evRespBlock)}</details>`:''}${evAttrHtml}${actions.length?`<div class="actions">${actions.join('')}</div>`:''}</div>`;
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
  return rows.length?`<div class="event-list" role="list">${groups.map(items=>{const e=items[0],outcome=eventOutcome(e),reset=['boot','power-on','scenario-import'].includes(e.kind);return `<article class="event-row ${reset?'event-reset':''}" role="listitem" data-event-id="${e.id}" data-category="${eventCategory(e)}"><div class="event-time"><time>${eventTime(e.simulation_ms)}</time><small>Simulation time</small>${reset?'<strong>Timeline reset</strong>':''}</div><div class="event-main"><details id="event-${scope}-${e.id}" class="event-disclosure"><summary id="event-toggle-${scope}-${e.id}"><span><b>${esc(eventSummary(e))}${items.length>1?` × ${items.length}`:''}</b><small>${esc(eventSubject(e))}</small>${e.reason?`<span class="event-reason">${esc(e.reason)}</span>`:''}</span></summary>${eventDetails(e,scope)}${items.length>1?`<details id="event-repeat-${scope}-${e.id}"><summary id="event-repeat-toggle-${scope}-${e.id}">${items.length} original events · ${eventTime(items.at(-1)!.simulation_ms)}–${eventTime(e.simulation_ms)}</summary>${eventTable(items,scope+'-original',false)}</details>`:''}</details></div><div class="event-outcome"><span class="event-category">${eventCategory(e)}</span>${outcome?pill(outcome,/failed|dropped|blocked/.test(outcome)?'amber':/sent|delivered|authorized|applied/.test(outcome)?'green':''):''}</div></article>`;}).join('')}</div>`:'<p class="empty-events">No matching retained events.</p>';
}
function eventHistory(){
  if(historyView.follow)historyView.ceiling=events.at(-1)?.id??0;
  const available=events.filter(e=>e.id<=historyView.ceiling).reverse();
  const filtered=available.filter(e=>(!historyView.category||eventCategory(e)===historyView.category)&&(!historyView.subject||[e.port_id,e.before_port_id,e.after_port_id,e.endpoint_id,e.mac,e.target_id,e.resource_id,e.session_id,eventSubject(e)].join(' ').toLowerCase().includes(historyView.subject.toLowerCase()))&&(!historyView.outcome||eventOutcome(e)===historyView.outcome)&&(!historyView.text||[eventSummary(e),e.kind,eventSubject(e),e.reason,eventOutcome(e),e.id,e.revision].join(' ').toLowerCase().includes(historyView.text.toLowerCase())));
  const pages=Math.max(1,Math.ceil(filtered.length/50));historyView.page=Math.min(historyView.page,pages-1);
  const rows=filtered.slice(historyView.page*50,(historyView.page+1)*50);
  const fresh=events.filter(e=>e.id>historyView.ceiling).length;
  const outcomes=[...new Set(events.map(eventOutcome).filter(Boolean))].sort();
  return `<section class="card" id="event-history"><div class="card-head"><div><h2>Event history</h2><p>${events.length} retained${events.length?` · #${events[0].id}–#${events.at(-1).id}`:''}</p></div><div class="actions"><label class="check"><input id="event-follow" type="checkbox" ${historyView.follow?'checked':''}>Follow</label>${!historyView.follow?button(fresh?`${fresh} new event${fresh===1?'':'s'}`:'Show latest','event-latest'):''}</div></div><div class="event-filters"><label>Category<select id="event-category">${opt('','All categories',!historyView.category)+eventCategories.map(c=>opt(c,c,c===historyView.category)).join('')}</select></label><label>Subject<input id="event-subject" placeholder="Port, endpoint or MAC…" value="${esc(historyView.subject)}"></label><label>Search<input id="event-text" placeholder="Event or reason…" value="${esc(historyView.text)}"></label><label>Outcome<select id="event-outcome">${opt('','All outcomes',!historyView.outcome)+outcomes.map(c=>opt(c,c,c===historyView.outcome)).join('')}</select></label><label class="check"><input id="event-group" type="checkbox" ${historyView.group?'checked':''}>Group repeats</label></div>${!historyView.follow&&events.length&&events[0].id>historyView.floor?'<p role="status" class="event-retention">Earlier events are no longer retained.</p>':''}${eventTable(rows,'history',historyView.group)}<div class="event-pagination"><span>${filtered.length} matching · Page ${historyView.page+1} of ${pages}</span><div class="actions"><button type="button" id="event-previous" class="icon-btn icon-btn-sm" data-action="event-previous" aria-label="Newer" data-tooltip="Newer events" ${historyView.page===0?'disabled':''}>${uiIcon('chevron-left')}</button><button type="button" id="event-next" class="icon-btn icon-btn-sm" data-action="event-next" aria-label="Older" data-tooltip="Older events" ${historyView.page===pages-1?'disabled':''}>${uiIcon('chevron-right')}</button></div></div></section>`;
}
const defaultAccess=()=>({polling:{enabled:false,view_id:'all',networks:[] as string[]},writing:{enabled:false,view_id:null as string|null,networks:[] as string[]}});
const defaultViewId=()=>state?.views.all?'all':Object.keys(state?.views??{})[0]??null;
const policyOf=(c:any)=>c?.version==='3'?state?.groups[c.group_id]:c;
const accessMode=(p:any)=>p?.polling.enabled?(p.writing.enabled?'read-write':'read'):(p?.writing.enabled?'write':'none');
const accessLabel=(p:any)=>({'none':'None (traps only)','read':'Read','read-write':'Read/write','write':'Write only'}[accessMode(p)]!);
function listenerStatus(){
  const cur=state!;
  const s=cur.snmp_status;
  if(s.reason==='powered_off'||cur.powered_on===false)return 'Powered off';
  const ordinary=['ready','initializing','credentials_required','set_access_required','identity_required','disabled','powered_off'];
  const error=[s.reason,s.writing_reason].find(x=>x&&!ordinary.includes(x));
  if(s.listener_ready)return error?`Listening · ${error}`:'Listening';
  if(!cur.switch.identity.sys_object_id)return 'Identity required';
  if(!cur.snmp.enabled)return 'Disabled';
  if(error)return error;
  if(s.reason==='credentials_required'&&s.writing_reason==='set_access_required')return 'Incoming access required';
  return 'Initializing';
}
const securityLevels=['noAuthNoPriv','authNoPriv','authPriv'];
const securityLabels:Record<string,string>={noAuthNoPriv:'No auth or encryption',authNoPriv:'Authenticated plaintext',authPriv:'Auth + encryption'};
const authProtocols:Record<string,string>={md5:'MD5 (legacy)',sha1:'SHA-1 (legacy)',sha224:'SHA-224',sha256:'SHA-256',sha384:'SHA-384',sha512:'SHA-512'};
const privProtocols:Record<string,string>={des:'DES (legacy)',aes128:'AES-128',aes192:'AES-192 (extension)',aes256:'AES-256 (extension)'};
const netSnmpAuth:Record<string,string>={md5:'MD5',sha1:'SHA',sha224:'SHA-224',sha256:'SHA-256',sha384:'SHA-384',sha512:'SHA-512'};
const netSnmpPriv:Record<string,string>={des:'DES',aes128:'AES',aes192:'AES-192',aes256:'AES-256'};
const securityOptions=(current:string)=>securityLevels.map(v=>opt(v,`${v} — ${securityLabels[v]}`,v===current)).join('');
function credentialSecurity(c:any){
  if(c.security_level==='noAuthNoPriv')return securityLabels.noAuthNoPriv;
  const auth=authProtocols[c.auth_protocol??'sha256'];
  return c.security_level==='authPriv'?`${auth} · ${privProtocols[c.priv_protocol??'aes128']}`:`${auth} · No encryption (plaintext)`;
}
function snmpTargetSpec(){
  const cur=state!;
  const raw=cur.snmp.host==='0.0.0.0'?(cur.switch.management_ip||'127.0.0.1'):cur.snmp.host==='::'?'::1':cur.snmp.host;
  const port=cur.fixed_ports.snmp??cur.snmp.port;
  return raw.includes(':')?`udp6:[${raw}]:${port}`:(port===161?raw:`${raw}:${port}`);
}
function snmpwalkCommand(c:any){
  const target=snmpTargetSpec();
  if(c.version==='2c')return `snmpwalk -v2c -c '<COMMUNITY>' ${target} 1.3.6.1.2.1.1`;
  const parts=['snmpwalk','-v3','-l',c.security_level,'-u',c.username];
  if(c.security_level!=='noAuthNoPriv')parts.push('-a',netSnmpAuth[c.auth_protocol??'sha256']??'SHA-256','-A',"'<AUTH_PASS>'");
  if(c.security_level==='authPriv')parts.push('-x',netSnmpPriv[c.priv_protocol??'aes128']??'AES','-X',"'<PRIV_PASS>'");
  parts.push(target,'1.3.6.1.2.1.1');
  return parts.join(' ');
}
function credentialSection(version:string){
  const cur=state!;
  const users=version==='3',rows=values(cur.credentials).filter(c=>c.version===version);
  return `<section class="card"><div class="card-head"><div><h2>${users?'SNMPv3 users':'SNMPv2c communities'}</h2></div>${iconBtn('plus',users?'user':'credential',users?'Add SNMPv3 user':'Add SNMPv2c community')}</div><div class="detail-body">${rows.map(c=>{
    let warnBadge='';
    if(users&&c.enabled){
      const group=cur.groups[c.group_id];
      if(!group)warnBadge=pill('No group · traps only','amber');
      else if(securityLevels.indexOf(c.security_level)<securityLevels.indexOf(group.minimum_security_level)){
        warnBadge=pill(`Blocked · group requires ${group.minimum_security_level}`,'amber');
      }
    }
    return `<div class="setting-row"><div><div class="material-title"><b>${esc(c.label)}</b>${warnBadge?` ${warnBadge}`:''}</div><small>${users?`${esc(c.username)} · ${esc(credentialSecurity(c))} · `:''}${c.enabled?'enabled':'disabled'}</small><small>${users?`${esc(cur.groups[c.group_id]?.label??'No group')} · `:''}${esc(accessLabel(policyOf(c)))}</small></div><div class="row-buttons">${c.enabled?`<button type="button" class="icon-btn icon-btn-sm copy-btn" data-copy="${esc(snmpwalkCommand(c))}" data-copy-label="${users?'Copied snmpwalk command (replace <AUTH_PASS>/<PRIV_PASS>)':'Copied snmpwalk command (replace <COMMUNITY>)'}" aria-label="Copy snmpwalk" data-tooltip="Copy snmpwalk command">${uiIcon('terminal')}</button>`:''}${iconBtn('pencil','credential','Edit',{id:c.id,cls:'icon-btn-sm',tooltip:users?'Edit SNMPv3 user':'Edit community'})}</div></div>`;
  }).join('')||`<p class="muted">No ${users?'users':'communities'} configured.</p>`}</div></section>`;
}
function generalSettings(){
  const viewerCard=can('security:write')?`<section class="card" id="viewer-access"><div class="card-head"><h2>Local viewer access</h2></div><div class="detail-body">${button(`${uiIcon('shield')} Manage viewer access`,'viewer-access','','btn-with-icon')}</div></section>`:'';
  if(!state){
    return `<div class="settings-grid"><section class="card span-all empty-lab-card">${blank('No virtual switches yet','Add a virtual switch to configure switch identity, aging, and power settings. Local viewer access remains available below.',button(`${uiIcon('plus')}<span>Add switch</span>`,'new-switch','','primary btn-with-icon'))}</section>${viewerCard}</div>`;
  }
  const s=state.switch,poweredOn=state.powered_on!==false;
  return `<div class="settings-grid"><section class="card"><div class="card-head"><div><h2>Switch settings</h2></div>${iconBtn('pencil','switch-settings','Edit switch settings')}</div><div class="detail-body">${[['System name',s.name],['Power state',poweredOn?'Powered on':'Powered off'],['Contact',s.contact||'—'],['Location',s.location||'—'],['Bridge base MAC',s.base_mac],['Management IP',s.management_ip||'Auto (SNMP listen IP)'],['LLDP',s.lldp_enabled?'Enabled':'Disabled'],['MAC aging time',`${s.aging_seconds}s`],['ARP aging time',`${s.arp_aging_seconds??300}s`],['Dynamic FDB capacity',s.fdb_limit]].map(([label,value])=>`<div class="kv"><span>${esc(label)}</span><b>${esc(value)}</b></div>`).join('')}</div></section><section class="card"><div class="card-head"><div><h2>Power &amp; reboot</h2></div></div><div class="detail-body"><p class="hint">${poweredOn?'Shutting down stops SNMP/CoA listeners, drops connected links, and clears dynamic state. Rebooting restores startup-config and resets counters and uptime.':'This switch is currently powered off. Powering it on restores startup-config, bumps SNMP engine boots, and brings listeners and links back online.'}</p><div class="power-actions-row">${poweredOn?`${button(`${uiIcon('power')} Shut down switch…`,'shutdown-top','','danger btn-with-icon')}${button(`${uiIcon('rotate-ccw')} Reboot switch…`,'reboot','','btn-with-icon')}`:button(`${uiIcon('power')} Power on switch`,'power-on-top','','primary btn-with-icon')}</div></div></section>${viewerCard}</div>`;
}
async function editViewerAccess(){
  const epoch=sessionEpoch,viewer=await api('/management/viewer');
  if(!can('security:write')||epoch!==sessionEpoch||page!=='settings'||dialog.open)return;
  form('Local viewer access',`${check('Enable viewer sign-in','enabled',viewer.enabled)}${input('Viewer password','password','','password',`maxlength="1024" autocomplete="new-password" placeholder="${viewer.password_configured?'Leave blank to keep saved':''}"`)}<p class="hint">Read-only account. Saving signs out active viewers.</p>`,async f=>{
    const d=data(f),payload={expected_generation:viewer.generation,enabled:!!d.enabled,...(d.password?{password:d.password}:{})};
    f.querySelector<HTMLInputElement>('[name=password]')!.value='';
    await api('/management/viewer','PUT',payload);
    return 'Viewer access saved';
  },'Save viewer access');
  const enabled=dialog.querySelector<HTMLInputElement>('[name=enabled]')!,password=dialog.querySelector<HTMLInputElement>('[name=password]')!;
  const required=()=>password.required=enabled.checked&&!viewer.password_configured;
  enabled.addEventListener('change',required);required();
}

function snmpReadinessBanner(){
  const cur=state!;
  if(cur.snmp_status.listener_ready||cur.powered_on===false)return '';
  const items:string[]=[],fixes:string[]=[];
  if(!cur.switch.identity.sys_object_id){
    items.push('Configure a sysObjectID');
    fixes.push(button('Set sysObjectID','readiness-identity','','primary'));
  }
  if(!cur.snmp.enabled){
    items.push('Enable the SNMP UDP listener');
    fixes.push(button('Enable listener','readiness-enable'));
  }
  const hasIncoming=values(cur.credentials).some(c=>{
    if(!c.enabled)return false;
    const p=policyOf(c);
    if(!p||!(p.polling?.enabled||p.writing?.enabled))return false;
    if(c.version==='3'&&securityLevels.indexOf(c.security_level)<securityLevels.indexOf(p.minimum_security_level))return false;
    return true;
  });
  if(!hasIncoming){
    items.push('Add an enabled SNMPv2c community or SNMPv3 user + VACM group with read or write access');
    fixes.push(button('Add v2c community','readiness-community'));
    fixes.push(button('Add SNMPv3 user','readiness-user'));
  }
  const ordinary=['ready','initializing','credentials_required','set_access_required','identity_required','disabled'];
  const bindErr=[cur.snmp_status.reason,cur.snmp_status.writing_reason].find(x=>x&&!ordinary.includes(x));
  if(bindErr){
    items.push(`Listener status error: ${bindErr}`);
    fixes.push(button('Configure listener','readiness-snmp'));
  }
  if(!items.length)return '';
  return `<div id="snmp-readiness-banner" class="notice readiness-banner"><div class="readiness-body"><strong>SNMP listener is not ready yet</strong><ul class="readiness-list">${items.map(i=>`<li>${esc(i)}</li>`).join('')}</ul></div>${fixes.some(Boolean)?`<div class="readiness-actions">${fixes.join('')}</div>`:''}</div>`;
}
function snmpSettings(){
  const cur=state!;
  const s=cur.switch;
  const listenAddr=`${cur.snmp.host}:${cur.fixed_ports.snmp??cur.snmp.port}`;
  return `${snmpReadinessBanner()}<div class="settings-grid">${!cur.snmp_status.listener_ready||quickSetupCredential?`<section id="snmp-quick-setup" class="card span-all"><div class="card-head"><div><h2>Quick setup</h2><p>sysObjectID, v2c/v3 access, listener, and startup save.</p></div>${button('Set up SNMP','quick-setup','','primary')}</div></section>`:''}<section class="card"><div class="card-head"><div><h2>SNMP identity</h2></div>${iconBtn('pencil','identity','Edit SNMP identity')}</div><div class="detail-body"><div class="kv"><span>sysObjectID</span><code>${esc(s.identity.sys_object_id??'Not configured')}</code></div><div class="kv"><span>Description</span><b>${esc(s.identity.sys_descr)}</b></div><div class="kv"><span>BRIDGE-MIB VLAN</span><b>${s.legacy_vlan}</b></div><div class="kv"><span>Notification queue capacity</span><b>${s.queue_limit}</b></div></div></section><section class="card"><div class="card-head"><div><h2>SNMP service</h2></div>${iconBtn('sliders','snmp','Configure',{tooltip:'Configure SNMP service'})}</div><div class="detail-body"><div class="kv"><span>Listener status</span>${pill(listenerStatus(),cur.snmp_status.listener_ready?'green':'amber')}</div><div class="kv"><span>Trap transport</span>${pill(cur.snmp_status.notifications_ready?'ready':'not ready',cur.snmp_status.notifications_ready?'green':'amber')}</div><div class="kv"><span>Listener</span><span class="copy-inline"><code>${esc(listenAddr)}/udp</code><button type="button" class="icon-btn icon-btn-xs copy-btn" data-copy="${esc(listenAddr)}" data-copy-label="Copied SNMP listen address" aria-label="Copy listen address" data-tooltip="Copy listen address">${uiIcon('copy')}</button></span></div><div class="kv"><span>Engine ID</span><span class="copy-inline"><code>${esc(cur.snmp_status.engine_id??'Not initialized')}</code>${cur.snmp_status.engine_id?`<button type="button" class="icon-btn icon-btn-xs copy-btn" data-copy="${esc(cur.snmp_status.engine_id)}" data-copy-label="Copied SNMP Engine ID" aria-label="Copy Engine ID" data-tooltip="Copy Engine ID">${uiIcon('copy')}</button>`:''}</span></div><div class="kv"><span>Engine boots</span><b>${cur.snmp_status.engine_boots??'—'}</b></div></div></section>${credentialSection('3')}<section class="card"><div class="card-head"><div><h2>SNMPv3 groups</h2></div>${iconBtn('plus','group','Add SNMPv3 group')}</div><div class="detail-body">${values(cur.groups).map(g=>`<div class="setting-row"><div><b>${esc(g.label)}</b><small>${esc(accessLabel(g))} · minimum ${esc(g.minimum_security_level)}</small><small>${values(cur.credentials).filter(c=>c.version==='3'&&c.group_id===g.id).length} members</small></div><div class="row-buttons">${iconBtn('pencil','group','Edit',{id:g.id,cls:'icon-btn-sm',tooltip:'Edit group'})}</div></div>`).join('')||'<p class="muted">No groups configured.</p>'}</div></section>${credentialSection('2c')}<section class="card"><div class="card-head"><div><h2>OID views</h2></div>${iconBtn('plus','view','Add OID view')}</div><div class="detail-body">${values(cur.views).map(v=>`<div class="setting-row"><div><b>${esc(v.name)}</b><small class="mono">${esc(v.includes.join(', '))}</small></div><div class="row-buttons">${iconBtn('pencil','view','Edit',{id:v.id,cls:'icon-btn-sm',tooltip:'Edit OID view'})}</div></div>`).join('')}</div></section><section class="card"><div class="card-head"><div><h2>Trap destinations</h2></div>${iconBtn('plus','target','Add trap destination')}</div><div class="detail-body">${values(cur.targets).map(t=>`<div class="setting-row"><div><b>${esc(destinationLabel(t))}</b><small>${esc(t.types.join(', '))}</small></div><div class="row-buttons">${iconBtn('send','test-target','Test',{id:t.id,cls:'icon-btn-sm',tooltip:'Send test coldStart trap'})}${iconBtn('pencil','target','Edit',{id:t.id,cls:'icon-btn-sm',tooltip:'Edit trap destination'})}</div></div>`).join('')||'<p class="muted">No trap destinations configured.</p>'}</div></section></div>`;
}


function radiusSettings(){
  const templates=labTemplates();
  const templatesCard=`<section id="radius-templates" class="card"><div class="card-head"><h2>Supplicant templates <span class="count">${Object.keys(templates).length}</span></h2><span class="actions">${iconBtn('plus','radius-template','Add supplicant template')}</span></div><div class="detail-body">${values<any>(templates).map(t=>{const badge=profileCertBadge(t.profile);return `<div class="setting-row"><div><div class="material-title"><b>${esc(t.label)}</b>${badge?` ${badge}`:''}</div><small>${esc(supplicantProfileSummary(t.profile))} · Revision ${t.revision}</small></div><div class="row-buttons">${iconBtn('pencil','radius-template','Edit',{id:t.id,cls:'icon-btn-sm',tooltip:'Edit template'})}</div></div>`;}).join('')||'<p class="muted">No templates configured.</p>'}</div></section>`;
  if(!state){
    return `<div class="notice radius-empty-notice"><span>${uiIcon('info','notice-icon')}</span><div><strong>No virtual switches yet</strong><small>Shared supplicant templates stay available below, and shared CAs, trusted CA certs, and client CSRs live on Certificates. Add a switch to configure RADIUS authentication, accounting, and CoA servers.</small></div>${button(`${uiIcon('plus')}<span>Add switch</span>`,'new-switch','','primary btn-with-icon')}</div><div id="radius-config" class="settings-grid radius-config">${templatesCard}</div>`;
  }
  const r=state.radius;
  const acceptNonRfc=r.accept_non_rfc_attributes!==false;
  const canEditRadius=can('security:write');
  return `<div id="radius-config" class="settings-grid radius-config"><section id="radius-access" class="card"><div class="card-head"><div><h2>RADIUS access</h2></div>${iconBtn('sliders','radius-settings','RADIUS settings',{tooltip:'Configure RADIUS settings'})}</div><div class="detail-body">${!r.eap_capability.available?`<p class="hint">EAP helper: ${esc(r.eap_capability.reason)}. Requires the managed helper on Linux.</p>`:''}${!r.nas_identity_ready?'<p class="hint warning">The switch name cannot be used as a NAS identifier. Set an explicit 1–253-byte UTF-8 identifier.</p>':''}<div class="inline-toggle-row"><div class="inline-toggle-text"><label for="radius-accept-non-rfc">Accept non-RFC &amp; VSA attributes</label><small>${acceptNonRfc?'Accepts custom, unknown, and vendor attributes alongside RFC controls.':'Strict RFC controls only; non-RFC and vendor attributes are rejected.'}</small></div><input id="radius-accept-non-rfc" type="checkbox" class="toggle-switch" role="switch" aria-checked="${acceptNonRfc?'true':'false'}" ${acceptNonRfc?'checked':''} ${canEditRadius?'':'disabled'}></div><section id="radius-servers"><div class="subsection-head"><h3>Authentication servers <span class="count">${r.servers.length}</span></h3><div class="actions">${iconBtn('plus','radius-server','Add authentication server',{cls:'icon-btn-sm'})}</div></div>${r.servers.map((s:any,i:number)=>`<div class="setting-row"><div><b>${i+1}. ${esc(s.label)}</b><small>${esc(s.address)}:${s.port} · ${s.enabled?esc(r.server_status[s.id]?.status??'Not checked'):'Disabled'}</small></div><div class="row-buttons">${iconBtn('pencil','radius-server','Edit',{id:s.id,cls:'icon-btn-sm',tooltip:'Edit authentication server'})}</div></div>`).join('')||'<p class="muted">No authentication servers configured.</p>'}</section></div></section>${templatesCard}${radiusServiceSettings()}</div>`;
}
function certificatesSettings(){
  return `<div id="certificates-config" class="settings-grid certificates-config">${certificateAuthoritiesCard()}${caCertificateCard()}${clientCertificateCard()}</div>`;
}
function radiusServiceSettings(){const cur=state!,r=cur.radius,a=r.accounting,d=r.dynamic_authorization;const coaDrops=Object.entries<number>(r.dynamic_status.drops??{}).filter(([,n])=>n>0);const coaDropTotal=coaDrops.reduce((sum,[,n])=>sum+n,0);const coaDropText=coaDropTotal?`${coaDropTotal} dropped (${coaDrops.map(([k,n])=>`${k}: ${n}`).join(', ')})`:'0 dropped';return `<section id="radius-accounting" class="card"><div class="card-head"><div class="card-title-row"><h2>Accounting</h2>${pill(a.enabled?'Enabled':'Disabled',a.enabled?'green':'')}</div><span class="actions">${iconBtn('sliders','accounting-settings','Configure accounting')}${iconBtn('plus','accounting-target','Add accounting server')}</span></div><div class="detail-body"><p class="hint">${r.accounting_status.queued} queued · ${Object.values<number>(r.accounting_status.drops).reduce((a,b)=>a+b,0)} dropped.</p>${a.targets.map((target:any,i:number)=>`<div class="setting-row"><div><b>${i+1}. ${esc(target.label)}</b><small>${esc(target.address)}:${target.port} · ${target.enabled?'Enabled':'Disabled'}</small></div><div class="row-buttons">${iconBtn('pencil','accounting-target','Edit',{id:target.id,cls:'icon-btn-sm',tooltip:'Edit accounting server'})}</div></div>`).join('')}</div></section><section id="radius-dynamic" class="card"><div class="card-head"><div class="card-title-row"><h2>Dynamic authorization (CoA)</h2>${pill(r.dynamic_status.ready?'Listening':d.enabled?'Not ready':'Disabled',r.dynamic_status.ready?'green':d.enabled?'amber':'')}</div><span class="actions">${iconBtn('sliders','dynamic-settings','Configure dynamic authorization',{tooltip:'Configure CoA / Disconnect'})}${iconBtn('plus','dynamic-sender','Add dynamic authorization client',{tooltip:'Add CoA / Disconnect client'})}</span></div><div class="detail-body"><p class="hint">${esc(d.host)}:${cur.fixed_ports.coa??d.port} · ${r.dynamic_status.cached} replay decisions · ${r.dynamic_status.pending} pending · ${esc(coaDropText)}.${!r.dynamic_status.clock_safe?' DAS is waiting for the real clock to reach its replay-safety watermark.':''}${r.dynamic_status.reason?' '+esc(r.dynamic_status.reason):''}</p>${d.senders.map((sender:any)=>`<div class="setting-row"><div><b>${esc(sender.label)}</b><small>${esc(sender.address)} · ${sender.enabled?'Enabled':'Disabled'}</small></div><div class="row-buttons">${iconBtn('pencil','dynamic-sender','Edit',{id:sender.id,cls:'icon-btn-sm',tooltip:'Edit client'})}</div></div>`).join('')}</div></section>`;}
function editAccountingSettings(){const cur=state!,a=cur.radius.accounting;form('Accounting settings',`${check('Enable accounting','enabled',a.enabled)}${select('Interim updates','interim_mode',opt('server','Use valid server interval',a.interim_seconds===null)+opt('off','Disabled',a.interim_seconds===0)+opt('local','Local override',a.interim_seconds!==null&&a.interim_seconds>0))}${input('Local interim (sim s)','interim_seconds',a.interim_seconds&&a.interim_seconds>0?a.interim_seconds:60,'number','min="60" max="1000000"')}<div class="form-grid">${input('Response timeout (s)','response_timeout_seconds',a.response_timeout_seconds,'number','min="1" max="60" required')}${input('Attempts per server','attempts',a.attempts,'number','min="1" max="10" required')}${input('Retry backoff (s)','retry_backoff_seconds',a.retry_backoff_seconds,'number','min="0" max="30" required')}</div><p class="hint">Queued records expire after 300s.</p>`,async (f,commit)=>{const d=data(f);await commit('/radius/accounting','PATCH',{enabled:!!d.enabled,interim_seconds:d.interim_mode==='server'?null:d.interim_mode==='off'?0:Number(d.interim_seconds),response_timeout_seconds:Number(d.response_timeout_seconds),attempts:Number(d.attempts),retry_backoff_seconds:Number(d.retry_backoff_seconds)});});}
function editDynamicSettings(){const cur=state!,d=cur.radius.dynamic_authorization;form('CoA / Disconnect settings',`${check('Enable CoA and Disconnect listener','enabled',d.enabled)}<div class="form-grid">${input('Bind IP address','host',d.host,'text','required')}${fixedPortField('coa',d.port,'SWITCHLAB_COA_PORT')}</div><div class="checks">${check('Require Event-Timestamp (±300s)','require_event_timestamp',!!d.require_event_timestamp)}${check('Require Message-Authenticator','require_message_authenticator',!!d.require_message_authenticator)}</div><p class="hint">Both attributes are always validated when present; enable these toggles to reject RFC 5176 requests that omit them.</p>`,async (f,commit)=>{const v=data(f);await commit('/radius/dynamic','PATCH',{enabled:!!v.enabled,host:v.host,...(cur.fixed_ports.coa?{}:{port:Number(v.port)}),require_event_timestamp:!!v.require_event_timestamp,require_message_authenticator:!!v.require_message_authenticator});});}
// In Docker the container-side port is fixed and .env picks the host port; natively it is set here.
function fixedPortField(service:'snmp'|'coa',port:number,variable:string){const fixed=labFixedPorts()[service];return fixed?`<div class="kv"><span>UDP port</span><span><code>${fixed}</code> in the container · host port: <code>${variable}</code> in .env</span></div>`:input('UDP port','port',port,'number','min="1" max="65535" required');}
function editDynamicSender(id?:string){const cur=state!,s=cur.radius.dynamic_authorization.senders.find((s:any)=>s.id===id);form(s?'Edit dynamic authorization client':'Add dynamic authorization client',`${input('Label','label',s?.label??'','text','required maxlength="80"')}${input('Client IP address','address',s?.address??'','text','required')}${input('Shared secret','secret','','password',s?'placeholder="Leave blank to keep saved"':'required')}${check('Enabled','enabled',s?.enabled??true)}`,async (f,commit)=>{const d=data(f);await commit('/radius/dynamic/senders','POST',{...(id?{id}:{}),label:d.label,address:d.address,secret:d.secret,enabled:!!d.enabled});},'Apply',cur.configuration_revision,dismissForm,id?{label:'Delete',onClick:()=>openDeleteRadiusRecord('dynamic-sender-delete',id)}:undefined);}
function editRadiusSettings(){const cur=state!,r=cur.radius;form('RADIUS authentication settings',`<div class="form-grid">${input('NAS-Identifier','nas_identifier',r.nas_identifier??'','text','placeholder="Defaults to switch name"')}${input('NAS-IP-Address','nas_ip_address',r.nas_ip_address??'','text','placeholder="Optional IPv4"')}${input('Response timeout (s)','response_timeout_seconds',r.response_timeout_seconds,'number','min="1" max="60"')}${input('Attempts per server','attempts',r.attempts,'number','min="1" max="10"')}${input('EAP timeout (s)','exchange_timeout_seconds',r.exchange_timeout_seconds,'number','min="1" max="60"')}${input('Retry delay (sim s)','failed_cycle_retry_seconds',r.failed_cycle_retry_seconds,'number','min="1" max="86400"')}${input('Discovery timeout (sim s)','discovery_seconds',r.discovery_seconds,'number','min="1" max="3600"')}${input('Reauthentication (sim s, 0 = off)','reauthentication_seconds',r.reauthentication_seconds,'number','min="0" max="1000000"')}${input('Idle timeout (sim s, 0 = off)','inactivity_seconds',r.inactivity_seconds,'number','min="0" max="1000000"')}${select('MAB username/password case','mab_case',opt('lower','Lowercase',r.mab_case==='lower')+opt('upper','Uppercase',r.mab_case==='upper'))}${select('MAB username/password separator','mab_separator',opt('','None',r.mab_separator==='')+opt(':','Colon',r.mab_separator===':')+opt('-','Hyphen',r.mab_separator==='-'))}${select('Station ID case','station_case',opt('lower','Lowercase',r.station_case==='lower')+opt('upper','Uppercase',r.station_case==='upper'))}${select('Station ID separator','station_separator',opt('','None',r.station_separator==='')+opt(':','Colon',r.station_separator===':')+opt('-','Hyphen',r.station_separator==='-'))}</div><div class="checks">${check('Accept non-RFC & VSA attributes','accept_non_rfc_attributes',r.accept_non_rfc_attributes!==false)}</div><p class="hint">When enabled, accepts custom, unknown, and vendor-specific attributes alongside supported VLAN and timeout controls. Disable to reject non-RFC attributes strictly.</p>`,async (f,commit)=>{const d=data(f),body:any={};for(const k of ['response_timeout_seconds','attempts','exchange_timeout_seconds','failed_cycle_retry_seconds','discovery_seconds','reauthentication_seconds','inactivity_seconds'])body[k]=Number(d[k]);for(const k of ['mab_case','mab_separator','station_case','station_separator'])body[k]=d[k];body.nas_identifier=d.nas_identifier===''?null:d.nas_identifier;body.nas_ip_address=d.nas_ip_address===''?null:d.nas_ip_address;body.accept_non_rfc_attributes=!!d.accept_non_rfc_attributes;await commit('/radius/settings','PATCH',body);});}
function editRadiusServer(id?:string,accounting=false){const cur=state!,r=cur.radius,list=accounting?r.accounting.targets:r.servers,s=list.find((s:any)=>s.id===id);form(s?(accounting?'Edit accounting server':'Edit authentication server'):(accounting?'Add accounting server':'Add authentication server'),`<div class="form-grid">${input('Label','label',s?.label??'','text','required maxlength="80"')}${input('Server IP address','address',s?.address??'','text','required')}${input('UDP port','port',s?.port??(accounting?1813:1812),'number','min="1" max="65535" required')}${input('Local source IP','source_address',s?.source_address??'','text','placeholder="Auto"')}${input('Shared secret','secret','','password',s?'placeholder="Leave blank to keep saved"':'required')}${input('Position in ordered list','position',s?list.findIndex((v:any)=>v.id===id)+1:list.length+1,'number','min="1" max="16"')}</div>${check('Enabled','enabled',s?.enabled??true)}<p class="hint">In Docker bridge mode, the local source IP must exist inside the container.</p>`,async (f,commit)=>{const d=data(f);await commit(accounting?'/radius/accounting/targets':'/radius/servers','POST',{...(id?{id}:{}),label:d.label,address:d.address,port:Number(d.port),source_address:d.source_address===''?null:d.source_address,secret:d.secret,enabled:!!d.enabled,position:Number(d.position)-1});},'Apply',cur.configuration_revision,dismissForm,id?{label:'Delete',onClick:()=>openDeleteRadiusRecord(accounting?'accounting-target-delete':'radius-server-delete',id)}:undefined);}
type CsrReturnTarget =
  | {kind:'supplicant';eid:string;sid:string;templateId:string;restart:boolean;draft:any;certField?:'client_identity_id'|'machine_client_identity_id';autoIdentity?:boolean}
  | {kind:'template';tid?:string;label:string;draft:any;certField?:'client_identity_id'|'machine_client_identity_id';autoIdentity?:boolean};
type CsrProfileKind = 'machine'|'user'|'custom';
const CSR_DOMAIN_KEY='switchlab:csr-domain';
function readSavedCsrDomain(){try{return (localStorage.getItem(CSR_DOMAIN_KEY)??'').trim().replace(/^\.+|\.+$/g,'');}catch{return '';}}
function writeSavedCsrDomain(domain:string){try{const clean=domain.trim().replace(/^\.+|\.+$/g,'').toLowerCase();if(clean)localStorage.setItem(CSR_DOMAIN_KEY,clean);}catch{/* ignore storage unavailability */}}
function keyTypeLabel(keyType?:string|null){return ({rsa2048:'RSA 2048',rsa3072:'RSA 3072',ec256:'ECDSA P-256'} as Record<string,string>)[keyType??'']??'';}
function isPendingCsr(m:any){return m?.kind==='client'&&!m.has_certificate&&!!m.has_csr;}
function isSignedClientCert(m:any){return m?.kind==='client'&&!!m.has_certificate;}
function extractCnFromSubject(subject?:string|null){
  if(!subject)return '';
  const match=subject.match(/(?:^|,\s*)CN=([^,]+)/i);
  return match?match[1].trim():'';
}
function dnsSafeStem(raw:string){
  return raw.trim().toLowerCase().replace(/[^a-z0-9-]+/g,'-').replace(/^-+|-+$/g,'').slice(0,63);
}
function profileRequiredCertSlots(profile:any):Array<{id:string|null;label:string}>{
  if(!profile)return [];
  const slots:Array<{id:string|null;label:string}>=[];
  if(profile.method==='tls')slots.push({id:profile.client_identity_id||null,label:'client'});
  else if(profile.method==='teap'){
    if(profile.inner_method==='tls')slots.push({id:profile.client_identity_id||null,label:'client'});
    if(profile.machine_method==='tls')slots.push({id:profile.machine_client_identity_id||null,label:'machine'});
  }
  return slots;
}
function profileCertBadge(profile:any){
  const slots=profileRequiredCertSlots(profile);
  if(!slots.length)return '';
  const mats=labMaterials();
  for(const slot of slots){
    if(!slot.id)return pill(slot.label==='machine'?'No machine cert':'No client cert','amber');
  }
  for(const slot of slots){
    const mat=slot.id?mats[slot.id]:undefined;
    if(mat&&isPendingCsr(mat))return pill('CSR pending','amber');
  }
  return '';
}
function endpointPendingCsrs(eid:string){
  const ep=labEndpoints()[eid];
  const referencedIds=new Set((ep?.sources??[]).flatMap(s=>[s.supplicant?.client_identity_id,s.supplicant?.machine_client_identity_id]).filter(Boolean));
  return values<any>(labMaterials()).filter(m=>isPendingCsr(m)&&(m.endpoint_id===eid||referencedIds.has(m.id)));
}
function endpointCertStatus(ep:Endpoint){
  const pending=endpointPendingCsrs(ep.id);
  if(pending.length)return {badge:pill('CSR pending','amber'),pendingCsrId:pending[0].id};
  for(const s of ep.sources){
    const missing=profileRequiredCertSlots(s.supplicant).find(slot=>!slot.id);
    if(missing)return {badge:pill(missing.label==='machine'?'No machine cert':'No client cert','amber'),pendingCsrId:undefined};
  }
  return {badge:'',pendingCsrId:undefined};
}
function endpointMatchingClientMaterial(eid:string){
  const ep=labEndpoints()[eid];
  if(!ep)return undefined;
  const clients=values<any>(labMaterials()).filter(m=>m.kind==='client');
  const nameLower=ep.name.trim().toLowerCase();
  return clients.find(m=>isSignedClientCert(m)&&m.endpoint_id===eid)
    ?? clients.find(m=>isPendingCsr(m)&&m.endpoint_id===eid)
    ?? clients.find(m=>isSignedClientCert(m)&&(m.label.toLowerCase()===nameLower||m.label.toLowerCase().startsWith(nameLower+'.')))
    ?? clients.find(m=>isPendingCsr(m)&&(m.label.toLowerCase()===nameLower||m.label.toLowerCase().startsWith(nameLower+'.')));
}
function materialSuggestedIdentity(id?:string|null):string{
  if(!id)return '';
  const mat=labMaterials()[id];
  if(!mat)return '';
  return String(mat.suggested_identity||extractCnFromSubject(mat.csr_subject)||'').trim();
}
function escapeRegExp(s:string){return s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');}
function isEndpointFallbackIdentity(val:string,eid?:string):boolean{
  const cur=val.trim();
  if(!cur||!eid)return false;
  const ep=labEndpoints()[eid];
  if(!ep)return false;
  const name=ep.name.trim();
  if(!name)return false;
  const lower=cur.toLowerCase();
  if(lower===name.toLowerCase()||lower===`host/${name.toLowerCase()}`)return true;
  const stem=dnsSafeStem(name);
  if(stem&&new RegExp(`^host/${escapeRegExp(stem)}(?:\\.[^/\\s@]+)?$`,'i').test(cur))return true;
  return false;
}
function defaultTlsIdentityForEndpoint(eid?:string){
  if(!eid)return '';
  const ep=labEndpoints()[eid];
  if(!ep)return '';
  const mat=endpointMatchingClientMaterial(eid);
  const suggested=mat?materialSuggestedIdentity(mat.id):'';
  if(suggested)return suggested;
  const name=ep.name.trim();
  if(!name)return '';
  const savedDomain=readSavedCsrDomain();
  if(savedDomain&&!name.includes('.')&&!name.includes('@')){
    const stem=dnsSafeStem(name)||name;
    return `host/${stem}.${savedDomain}`;
  }
  return name;
}
function parseCsrSeed(rawSeed:string):{profile:'machine'|'user';stem:string;domain:string}{
  const trimmed=rawSeed.trim();
  if(!trimmed)return {profile:'machine',stem:'',domain:''};
  if(/^host\//i.test(trimmed)){
    const rest=trimmed.replace(/^host\//i,'').trim();
    const dot=rest.indexOf('.');
    return dot>0?{profile:'machine',stem:rest.slice(0,dot),domain:rest.slice(dot+1)}:{profile:'machine',stem:rest,domain:''};
  }
  const at=trimmed.indexOf('@');
  if(at>0)return {profile:'user',stem:trimmed.slice(0,at),domain:trimmed.slice(at+1)};
  const dot=trimmed.indexOf('.');
  if(dot>0)return {profile:'machine',stem:trimmed.slice(0,dot),domain:trimmed.slice(dot+1)};
  return {profile:'machine',stem:trimmed,domain:''};
}
function csrMetaSummary(m:any){
  const parts:string[]=[];
  if(m.csr_subject)parts.push(m.csr_subject);
  const kt=keyTypeLabel(m.key_type);
  if(kt)parts.push(kt);
  const ep=m.endpoint_id?labEndpoints()[m.endpoint_id]:undefined;
  if(ep)parts.push(ep.name);
  return parts.join(' · ')||'Pending client CSR';
}
function csrFilename(label:string){
  const slug=label.toLowerCase().replace(/[^a-z0-9._-]+/g,'-').replace(/^-+|-+$/g,'').slice(0,64);
  return `${slug||'client'}.csr`;
}
function downloadCsr(csrPem:string,label:string){
  const url=URL.createObjectURL(new Blob([csrPem],{type:'application/pkcs10'}));
  const link=document.createElement('a');
  link.href=url;link.download=csrFilename(label);link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function bytesToBase64(bytes:Uint8Array){
  let binary='';
  for(let i=0;i<bytes.length;i+=0x8000)binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
  return btoa(binary);
}
async function signedCertPayload(draft:File|string):Promise<{certificate?:string;certificate_der?:string}>{
  if(typeof draft==='string')return {certificate:draft};
  const bytes=new Uint8Array(await draft.arrayBuffer());
  if(!bytes.length)throw Error('Certificate file is empty.');
  if(bytes.length>262144)throw Error('Certificate file exceeds its 256 KiB limit.');
  try{
    const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    if(text.includes('-----BEGIN CERTIFICATE-----')||text.includes('-----BEGIN PKCS7-----'))return {certificate:text};
  }catch{/* binary DER or PKCS#7 */}
  return {certificate_der:bytesToBase64(bytes)};
}
const ADCS_PAGE_SUFFIXES=[
  '/certfnsh.asp','/certrqxt.asp','/certrqus.asp','/certrqma.asp','/certrqad.asp',
  '/certcarc.asp','/certckpn.asp','/certnew.cer','/certnew.p7b','/default.asp',
];
function isCaRpc(ca:any):boolean{
  return ca?.kind==='adcs_rpc';
}
function isCaHttp(ca:any):boolean{
  if(isCaRpc(ca))return false;
  return ca?.tls_verify==='none'||String(ca?.url??'').trim().toLowerCase().startsWith('http://');
}
function splitCaHostAndPath(rawAfterScheme:string):{authority:string;path:string}{
  const cleaned=rawAfterScheme.trim();
  const slash=cleaned.indexOf('/');
  const authority=slash>=0?cleaned.slice(0,slash):cleaned;
  let path=slash>=0?cleaned.slice(slash):'';
  path=path.replace(/\/+$/,'');
  const lower=path.toLowerCase();
  for(const suffix of ADCS_PAGE_SUFFIXES){
    if(lower.endsWith(suffix)){
      path=path.slice(0,path.length-suffix.length).replace(/\/+$/,'');
      break;
    }
  }
  return {authority,path};
}
function stripDefaultCertsrvPath(rawAfterScheme:string):string{
  const {authority,path}=splitCaHostAndPath(rawAfterScheme);
  if(!path||path.toLowerCase()==='/certsrv')return authority;
  return `${authority}${path}`;
}
function serverInputFromCaUrl(url:string,kind?:'adcs_certsrv'|'adcs_rpc'):string{
  const trimmed=String(url??'').trim();
  if(kind==='adcs_rpc'||/^adcs:\/\//i.test(trimmed)){
    return trimmed.replace(/^adcs:\/\//i,'').replace(/\/+$/,'');
  }
  const m=trimmed.match(/^https?:\/\/(.*)$/i);
  return m?stripDefaultCertsrvPath(m[1]):stripDefaultCertsrvPath(trimmed);
}
function detectAndStripPastedScheme(raw:string):{scheme:'http'|'https'|null;server:string}{
  const trimmed=raw.trim();
  const m=trimmed.match(/^(https?):\/\/([^/\s].*)$/i);
  if(!m)return {scheme:null,server:raw};
  return {scheme:m[1].toLowerCase() as 'http'|'https',server:stripDefaultCertsrvPath(m[2])};
}
function buildCaEndpointPreview(rawServer:string,tlsMode:string,kind:'adcs_certsrv'|'adcs_rpc'='adcs_certsrv'):{label:string;url:string;isPlaceholder:boolean}{
  if(kind==='adcs_rpc'){
    const cleaned=rawServer.trim().replace(/^adcs:\/\//i,'').replace(/\/+$/,'');
    if(!cleaned||cleaned.startsWith('/'))return {label:'SMB/RPC:',url:'ca.example.local:445 (\\pipe\\cert)',isPlaceholder:true};
    const host=extractHostFromServer(cleaned);
    let authority=cleaned;
    if(!authority.startsWith('[')&&(authority.match(/:/g)?.length??0)>1)authority=`[${authority}]`;
    const hasPort=/:\d+$/.test(authority)&&(!authority.startsWith('[')||authority.includes(']:'));
    return {label:'SMB/RPC:',url:`${hasPort?authority:`${authority}:445`} (\\pipe\\cert)`,isPlaceholder:!host};
  }
  const scheme=tlsMode==='none'?'http':'https';
  const trimmed=rawServer.trim();
  if(!trimmed)return {label:'Endpoint:',url:`${scheme}://ca.example.local/certsrv`,isPlaceholder:true};
  const m=trimmed.match(/^(https?):\/\/(.*)$/i);
  const effectiveScheme=m?m[1].toLowerCase():scheme;
  const rest=m?m[2]:trimmed;
  if(!rest||rest.startsWith('/'))return {label:'Endpoint:',url:`${effectiveScheme}://ca.example.local/certsrv`,isPlaceholder:true};
  let {authority,path}=splitCaHostAndPath(rest);
  if(!authority)return {label:'Endpoint:',url:`${effectiveScheme}://ca.example.local/certsrv`,isPlaceholder:true};
  if(!authority.startsWith('[')&&(authority.match(/:/g)?.length??0)>1)authority=`[${authority}]`;
  return {label:'Endpoint:',url:`${effectiveScheme}://${authority}${path||'/certsrv'}`,isPlaceholder:false};
}
function extractHostFromServer(rawServer:string):string{
  const trimmed=rawServer.trim().replace(/^(?:https?|adcs|ldaps?):\/\//i,'');
  const authority=trimmed.split('/')[0];
  if(authority.startsWith('[')){
    const end=authority.indexOf(']');
    return end>0?authority.slice(1,end):authority;
  }
  const colon=authority.lastIndexOf(':');
  return colon>0&&/^\d+$/.test(authority.slice(colon+1))?authority.slice(0,colon):authority;
}
function deriveDomainFromHost(rawHost?:string|null):string{
  if(!rawHost)return '';
  const host=extractHostFromServer(rawHost).replace(/\.+$/,'').toLowerCase();
  if(!host||host.includes(':')||/^\d+(?:\.\d+){3}$/.test(host))return '';
  const labels=host.split('.').filter(Boolean);
  if(labels.length<3)return '';
  return labels.slice(1).join('.');
}
function deriveDomainFromUpn(username?:string|null):string{
  if(!username||!username.includes('@'))return '';
  const dom=username.split('@').pop()!.trim().replace(/\.+$/,'').toLowerCase();
  return dom.includes('.')&&!/\s/.test(dom)?dom:'';
}
function inferDomainForCa(ca:any,info?:DiscoveredCaInfo):string{
  const discovered=(info?.ad_domain??'').trim().replace(/^\.+|\.+$/g,'').toLowerCase();
  if(discovered)return discovered;
  if(!ca)return '';
  return deriveDomainFromHost(ca.ldap_host)||deriveDomainFromHost(ca.url)||deriveDomainFromUpn(ca.username);
}
function rpcLdapModeValue(ca?:any):string{
  const tr=ca?.ldap_transport??'sasl';
  if(tr==='sasl')return 'sasl';
  const tv=ca?.tls_verify&&ca.tls_verify!=='none'?ca.tls_verify:'system';
  return `${tr}:${tv}`;
}
function parseRpcLdapMode(mode:string):{ldap_transport:'sasl'|'ldaps'|'starttls';tls_verify:'none'|'system'|'trust_bundle'|'insecure'}{
  if(mode==='sasl')return {ldap_transport:'sasl',tls_verify:'none'};
  const [tr,tv]=mode.split(':');
  return {
    ldap_transport:(tr==='starttls'?'starttls':'ldaps'),
    tls_verify:(tv==='trust_bundle'||tv==='insecure'?'trust_bundle'===tv?'trust_bundle':'insecure':'system'),
  };
}
function materialUsage(id:string){return {templates:values<any>(labTemplates()).filter(t=>t.profile.trust_id===id||t.profile.client_identity_id===id||t.profile.machine_client_identity_id===id).length,copies:values(labEndpoints()).flatMap(e=>e.sources).filter(s=>s.supplicant?.trust_id===id||s.supplicant?.client_identity_id===id||s.supplicant?.machine_client_identity_id===id).length,cas:values<any>(labCas()).filter(ca=>ca.tls_verify==='trust_bundle'&&ca.tls_trust_id===id).length};}
function caTlsLabel(ca:any){
  if(isCaRpc(ca)){
    const tr=ca.ldap_transport??'sasl';
    if(tr==='sasl')return 'LDAP SASL sign & seal';
    const prefix=tr==='starttls'?'StartTLS':'LDAPS';
    if(ca.tls_verify==='insecure')return `${prefix} unverified`;
    if(ca.tls_verify==='trust_bundle'){
      const trust=ca.tls_trust_id?labMaterials()[ca.tls_trust_id]:undefined;
      return trust?`${prefix}: ${trust.label}`:`${prefix}: Imported CA`;
    }
    return `${prefix}: OS CAs`;
  }
  if(isCaHttp(ca))return 'HTTP (no TLS)';
  if(ca.tls_verify==='insecure')return 'TLS unverified';
  if(ca.tls_verify==='trust_bundle'){
    const trust=ca.tls_trust_id?labMaterials()[ca.tls_trust_id]:undefined;
    return trust?`TLS: ${trust.label}`:'TLS: Imported CA';
  }
  return 'TLS: OS CAs';
}
function certificateAuthoritiesCard(){
  const cas=values<any>(labCas());
  const rows=cas.map(ca=>{
    const rpc=isCaRpc(ca);
    const kindPill=rpc?pill('Native RPC / LDAP','green'):pill('/certsrv');
    const authPill=rpc?'':pill(ca.auth_mode==='ntlm'?'NTLM':'Basic');
    const pwPill=ca.has_password?pill('Password saved','green'):pill('Prompt on enroll','amber');
    const isHttp=isCaHttp(ca);
    const isInsecure=!isHttp&&ca.tls_verify==='insecure';
    const tlsPill=rpc
      ?(ca.ldap_transport==='sasl'||!ca.ldap_transport?pill('LDAP SASL'):isInsecure?pill(ca.ldap_transport==='starttls'?'StartTLS unverified':'LDAPS unverified','amber'):pill(ca.ldap_transport==='starttls'?'StartTLS':'LDAPS'))
      :(isHttp?pill('HTTP (no TLS)','amber'):isInsecure?pill('TLS unverified','amber'):'');
    const discovered=getDiscoveredCa(ca.id);
    const modeLabel=discovered?(discovered.ca_type==='enterprise'?'Enterprise CA':'Standalone CA'):(rpc?'Enterprise AD CS':(ca.default_template?`Template: ${ca.default_template}`:'Default / Standalone'));
    const domain=discovered?.ad_domain??'';
    const metaParts=[ca.username,domain?`Domain: ${domain}`:'',modeLabel];
    if(!isHttp&&!isInsecure&&!rpc)metaParts.push(caTlsLabel(ca));
    if(rpc&&(ca.tls_verify==='trust_bundle'||ca.tls_verify==='system'))metaParts.push(caTlsLabel(ca));
    if(ca.default_template)metaParts.push(`Template: ${ca.default_template}`);
    const urlBits=[`<code>${esc(ca.url)}</code>`];
    if(rpc&&ca.ca_name)urlBits.push(`CA: <code>${esc(ca.ca_name)}</code>`);
    if(rpc&&ca.ldap_host)urlBits.push(`LDAP: <code>${esc(ca.ldap_host)}${ca.ldap_port?`:${ca.ldap_port}`:''}</code>`);
    return `<div class="setting-row ca-profile-row" data-ca-id="${esc(ca.id)}"><div class="ca-profile-main"><div class="material-title"><b>${esc(ca.label)}</b> ${kindPill}${authPill?` ${authPill}`:''} ${pwPill}${tlsPill?` ${tlsPill}`:''}</div><small class="ca-url-line">${urlBits.join(' · ')}</small><small>${esc(metaParts.filter(Boolean).join(' · '))}</small></div><div class="row-buttons">${iconBtn('zap','ca-test','Test & discover',{id:ca.id,cls:'icon-btn-sm',text:'Test',tooltip:'Test connection, discover templates & import CA certificate'})}${iconBtn('pencil','ca-edit','Edit',{id:ca.id,cls:'icon-btn-sm',tooltip:'Edit certificate authority'})}</div></div>`;
  }).join('')||'<p class="muted">No AD CS certificate authorities configured. Add a Native RPC / LDAP or /certsrv CA to automate CSR enrollment.</p>';
  return `<section id="radius-cas" class="card span-all" aria-label="Certificate authorities"><div class="card-head"><div><h2>Certificate authorities <span class="count">${cas.length}</span></h2></div><span class="actions">${iconBtn('plus','ca-edit','Add certificate authority',{text:'Add CA',tooltip:'Add AD CS certificate authority'})}</span></div><div class="detail-body">${rows}</div></section>`;
}
function materialRows(kind:'ca'|'client'){
  const hasCas=values<any>(labCas()).length>0;
  return values<any>(labMaterials()).filter(m=>m.kind===kind).map(m=>{
    const uses=materialUsage(m.id);
    if(isPendingCsr(m)){
      const usageLine=(uses.templates||uses.copies)?`<small>${uses.templates} ${uses.templates===1?'template':'templates'} · ${uses.copies} copied source profiles</small>`:'';
      const pendingApproval=m.enrollment_status==='pending_approval'&&m.enrollment_request_id;
      const linkedCa=m.enrollment_ca_id?labCas()[m.enrollment_ca_id]:undefined;
      const badge=pendingApproval?pill(`Pending CA approval · ReqID #${m.enrollment_request_id}`,'amber'):pill('CSR pending','amber');
      const enrollMeta=pendingApproval?`<small>${esc([linkedCa?linkedCa.label:'CA removed',m.enrollment_template?`Template: ${m.enrollment_template}`:''].filter(Boolean).join(' · '))}</small>`:'';
      const fetchBtn=(pendingApproval&&linkedCa&&can('security:write'))?iconBtn('refresh-cw','radius-material-check-enrollment','Check / Fetch cert',{id:m.id,cls:'icon-btn-sm',text:'Fetch',tooltip:'Check pending CA request and install if approved'}):'';
      const enrollBtn=((!pendingApproval||!linkedCa)&&hasCas&&can('security:write'))?iconBtn('send','radius-material-enroll-csr','Enroll with CA',{id:m.id,cls:'icon-btn-sm',text:'Enroll',tooltip:'Submit CSR to a configured AD CS CA'}):'';
      return `<div class="setting-row csr-pending-row" data-material-id="${esc(m.id)}"><div><div class="material-title"><b>${esc(m.label)}</b> ${badge}</div><small>${esc(csrMetaSummary(m))}</small>${enrollMeta}${usageLine}</div><div class="row-buttons">${fetchBtn}${enrollBtn}${iconBtn('key','radius-material-manage-csr','Manage',{id:m.id,cls:'icon-btn-sm',tooltip:'Manage CSR & import signed cert'})}</div></div>`;
    }
    const meta=kind==='ca'?'CA trust bundle':`Certificate + private key${m.key_type?` · ${esc(keyTypeLabel(m.key_type))}`:''}${m.csr_subject?` · ${esc(m.csr_subject)}`:''}`;
    const caUsePart=(kind==='ca'&&uses.cas)?` · ${uses.cas} CA${uses.cas===1?'':'s'}`:'';
    return `<div class="setting-row" data-material-id="${esc(m.id)}"><div><b>${esc(m.label)}</b><small>${meta}</small><small>${uses.templates} ${uses.templates===1?'template':'templates'} · ${uses.copies} copied source profiles${caUsePart}</small></div><div class="row-buttons">${iconBtn('pencil','radius-material','Edit',{id:m.id,cls:'icon-btn-sm',tooltip:kind==='ca'?'Edit CA certificate':'Edit client certificate'})}</div></div>`;
  }).join('')||`<p class="muted">No ${kind==='ca'?'CA':'client'} certificates added.</p>`;
}
function caCertificateCard(){return `<section id="radius-ca-materials" class="card" aria-label="Trusted CA certificates"><div class="card-head"><div><h2>Trusted CA certificates</h2></div><span class="actions">${iconBtn('plus','radius-material-ca','Add CA certificate')}</span></div><div class="detail-body">${materialRows('ca')}</div></section>`;}
function clientCertificateCard(){
  if(enrollmentSubjectWarning&&!labMaterials()[enrollmentSubjectWarning.materialId])enrollmentSubjectWarning=null;
  const warnBanner=enrollmentSubjectWarning?`<div class="ca-tls-warning ca-subject-warning" role="alert">${uiIcon('alert-triangle')}<span>${esc(enrollmentSubjectWarning.message)}</span><button type="button" class="icon-btn icon-btn-xs icon-btn-quiet ca-warn-dismiss" data-action="dismiss-subject-warning" aria-label="Dismiss warning" data-tooltip="Dismiss">${uiIcon('x')}</button></div>`:'';
  return `<section id="radius-client-materials" class="card" aria-label="Client certificates"><div class="card-head"><div><h2>Client certificates</h2></div><span class="actions">${iconBtn('key','radius-material-csr','Generate CSR',{text:'CSR',tooltip:'Generate new CSR & private key'})}${iconBtn('file-plus','radius-material-client','Add certificate',{text:'Cert',tooltip:'Upload existing certificate & key'})}</span></div><div class="detail-body">${warnBanner}${materialRows('client')}</div></section>`;
}
function pemInput(label:string,name:string,limit:number){return `<div class="pem-input" data-pem="${name}"><div class="pem-head"><span class="pem-title">${label} <span class="badge-tag">PEM · ≤${Math.floor(limit/1024)} KiB</span></span><select name="${name}_input" class="pem-mode" aria-label="${label} source">${opt('file','Upload file',true)+opt('paste','Paste PEM')}</select></div><div data-file><input name="${name}_file" type="file" aria-label="${label} file" accept=".pem,.crt,.cer,.key,text/plain,application/x-pem-file"></div><div data-paste hidden><textarea name="${name}" aria-label="${label} PEM" rows="5" maxlength="${limit}" placeholder="-----BEGIN ...-----" spellcheck="false" autocomplete="off"></textarea></div></div>`;}
function pemDraft(f:HTMLFormElement,name:string,limit:number):File|string{const mode=f.querySelector<HTMLSelectElement>(`[name=${name}_input]`)!.value;if(mode==='paste'){const value=(f.elements.namedItem(name) as HTMLTextAreaElement).value;if(new TextEncoder().encode(value).length>limit)throw Error('PEM input exceeds its size limit.');return value;}const file=(f.elements.namedItem(name+'_file') as HTMLInputElement).files?.[0];if(!file)return '';if(!file.size)throw Error('PEM file is empty.');if(file.size>limit)throw Error('PEM file exceeds its size limit.');return file;}
async function pemValue(draft:File|string){if(typeof draft==='string')return draft;try{return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await draft.arrayBuffer());}catch{throw Error('Could not read the PEM file as UTF-8 text. Choose it again or paste PEM text.');}}
function editRadiusMaterial(id?:string,forcedKind?:'ca'|'client'){
  const m=id?labMaterials()[id]:undefined;
  const fixedKind=m?.kind??forcedKind;
  const title=m?(m.kind==='ca'?'Edit CA certificate':'Edit client certificate'):(fixedKind==='ca'?'Add CA certificate':fixedKind==='client'?'Add client certificate':'Add certificate');
  const isClient=fixedKind==='client';
  form(title,`${input('Label','label',m?.label??'','text','required maxlength="80"')}${fixedKind?'':select('Certificate purpose','kind',opt('ca','CA trust bundle',true)+opt('client','Client certificate + private key'))}${pemInput('Certificate / chain','certificate',262144)}${fixedKind==='ca'?'':`<div id="client-key-fields" ${isClient?'':'hidden'}>${pemInput('Private key','private_key',65536)}${input('Key password','key_password','','password',`placeholder="${m?'Leave blank to keep saved':'Optional'}"`)}${check('Key has no password','clear_key_password',false)}</div>`}`,async (f,commit)=>{
    const d=data(f),kind=fixedKind??d.kind;
    const certificateDraft=pemDraft(f,'certificate',262144),keyDraft=kind==='client'?pemDraft(f,'private_key',65536):'';
    const certificate=await pemValue(certificateDraft),privateKey=await pemValue(keyDraft);
    if(!m&&!certificate)throw Error('Choose or paste a certificate.');
    if(!m&&kind==='client'&&!privateKey)throw Error('Choose or paste the matching private key.');
    const body:any={...(id?{id}:{}),kind,label:d.label};
    if(certificate)body.certificate=certificate;
    if(kind==='client'){if(privateKey)body.private_key=privateKey;if(d.clear_key_password)body.key_password=null;else if(d.key_password!=='')body.key_password=d.key_password;}
    await commit('/radius/materials','POST',body);
  },'Save changes',labRevision(),dismissForm,id?{label:'Delete',onClick:()=>openDeleteRadiusRecord('radius-material-delete',id)}:undefined);
  const f=dialog.querySelector('form')!;
  for(const group of f.querySelectorAll<HTMLElement>('.pem-input')){const mode=group.querySelector<HTMLSelectElement>('select')!;mode.addEventListener('change',()=>{group.querySelector<HTMLElement>('[data-file]')!.hidden=mode.value!=='file';group.querySelector<HTMLElement>('[data-paste]')!.hidden=mode.value!=='paste';});}
  f.querySelector<HTMLSelectElement>('[name=kind]')?.addEventListener('change',e=>{const slot=f.querySelector<HTMLElement>('#client-key-fields');if(slot)slot.hidden=(e.target as HTMLSelectElement).value!=='client';});
  const labelInp=f.querySelector<HTMLInputElement>('[name=label]')!;
  f.querySelector<HTMLInputElement>('[name=certificate_file]')?.addEventListener('change',e=>{
    const file=(e.target as HTMLInputElement).files?.[0];
    if(!file||labelInp.value.trim())return;
    const base=file.name.replace(/\.[^.]+$/,'').trim().slice(0,80);
    if(base)labelInp.value=base;
  });
}
function returnToDialog(target:CsrReturnTarget,selectedClientCertId?:string){
  const isTeap=target.draft?.method==='teap';
  const certField=target.certField??'client_identity_id';
  const certPatch:Record<string,any>=selectedClientCertId
    ?(isTeap?{[certField]:selectedClientCertId}:{method:'tls',client_identity_id:selectedClientCertId})
    :{};
  if(selectedClientCertId){
    const suggested=materialSuggestedIdentity(selectedClientCertId);
    const eid=target.kind==='supplicant'?target.eid:undefined;
    const identityKey=isTeap?(certField==='machine_client_identity_id'?'machine_identity':'username'):'identity';
    const currentId=String(target.draft?.[identityKey]??'').trim();
    const prevCertId=target.draft?.[certField];
    const wasAuto=!!target.autoIdentity||!currentId||(!!eid&&(currentId===defaultTlsIdentityForEndpoint(eid)||isEndpointFallbackIdentity(currentId,eid)))||(!!prevCertId&&currentId===materialSuggestedIdentity(prevCertId));
    if(suggested&&wasAuto)certPatch[identityKey]=suggested;
  }
  const nextDraft={...target.draft,...certPatch};
  if(target.kind==='supplicant')editSupplicant(target.eid,target.sid,{profile:nextDraft,templateId:target.templateId,restart:target.restart});
  else editRadiusTemplate(target.tid,{label:target.label,profile:nextDraft});
}
function showCsrResultDialog(result:{id:string;label:string;csr:string;subject?:string;csr_subject?:string;key_type?:string;endpoint_id?:string|null},returnTo?:CsrReturnTarget){
  hideTooltip();
  const subject=result.subject??result.csr_subject??'';
  const backLabel=returnTo?(returnTo.kind==='template'?'Back to template':'Back to supplicant'):'Done';
  const enrollBtn=(values<any>(labCas()).length>0&&can('security:write'))?`<button type="button" id="csr-result-enroll" class="btn-with-icon">${uiIcon('send')} Enroll with CA</button>`:'';
  dialog.innerHTML=`<div class="csr-result-dialog"><div class="dialog-head"><h2>CSR ready · ${esc(result.label)}</h2><button type="button" class="close" aria-label="Close dialog" data-tooltip="Close dialog">${uiIcon('x')}</button></div><div class="dialog-body"><div class="target-strip csr-meta-strip"><code>${esc(subject)}</code>${result.key_type?pill(keyTypeLabel(result.key_type)):''}${pill('CSR pending','amber')}</div><div class="csr-pem-wrap"><textarea class="csr-pem-output" aria-label="CSR PEM" rows="9" readonly spellcheck="false">${esc(result.csr)}</textarea></div><div class="csr-result-actions">${enrollBtn}<button type="button" class="copy-btn btn-with-icon" data-copy="${esc(result.csr)}" data-copy-label="Copied CSR PEM">${uiIcon('copy')} Copy CSR</button><button type="button" id="csr-result-download" class="btn-with-icon">${uiIcon('download')} Download .csr</button>${can('security:write')?`<button type="button" id="csr-result-import" class="primary btn-with-icon">${uiIcon('file-check')} Import signed cert</button>`:''}</div></div><footer><button type="button" class="cancel">${backLabel}</button></footer></div>`;
  const closeAction=()=>{if(returnTo)returnToDialog(returnTo,result.id);else {dismissForm();render();}};
  dialog.querySelector('.close')!.addEventListener('click',closeAction);
  dialog.querySelector('.cancel')!.addEventListener('click',closeAction);
  dialog.oncancel=e=>{e.preventDefault();closeAction();};
  dialog.querySelector('#csr-result-download')!.addEventListener('click',()=>downloadCsr(result.csr,result.label));
  dialog.querySelector('#csr-result-enroll')?.addEventListener('click',()=>enrollExistingCsrDialog(result.id,returnTo));
  dialog.querySelector('#csr-result-import')?.addEventListener('click',()=>importSignedCertDialog(result.id,returnTo));
  if(!dialog.open)dialog.showModal();
}
function renderTlsPeerHint(peer:TlsPeerInfo|null|undefined,targetHost?:string,kind?:string):string{
  if(!peer)return '';
  const isRpc=kind==='adcs_rpc';
  const serverLabel=isRpc?'The AD LDAP server':'IIS';
  const certKindLabel=isRpc?'an AD CS-signed Domain Controller / LDAPS certificate':'an AD CS-signed Web Server certificate in IIS';
  const verifiedLabel=isRpc?'verified LDAPS / StartTLS':'verified HTTPS';
  const skipAdvice=isRpc?'keep "Skip verify" or use LDAP 389 SASL encrypted':'keep "Skip certificate verification"';
  const issues:string[]=[];
  if(peer.self_signed&&peer.issued_by_ca===false){
    issues.push(`${serverLabel} is serving a self-signed certificate (${peer.subject}) not signed by this AD CS CA. Install ${certKindLabel} for ${verifiedLabel}, or ${skipAdvice}.`);
  }else if(peer.self_signed){
    issues.push(`${serverLabel} is serving a self-signed certificate (${peer.subject}). Install ${certKindLabel} for ${verifiedLabel}, or ${skipAdvice}.`);
  }else if(peer.issued_by_ca===false){
    issues.push(`${serverLabel} is serving a certificate (${peer.subject}, issued by ${peer.issuer}) not signed by this AD CS CA. Verified ${isRpc?'LDAPS / StartTLS':'HTTPS'} with the imported CA will reject it unless ${isRpc?'the Domain Controller':'IIS'} uses a certificate from this CA.`);
  }
  if(peer.matches_host===false){
    const sans=[...peer.san_dns,...peer.san_ips];
    const sanText=sans.length?sans.join(', '):'none';
    const hostText=targetHost?`"${targetHost}"`:'this server address';
    issues.push(`${isRpc?'The AD LDAP':'IIS'} certificate SANs (${sanText}) do not match ${hostText}. Verified ${isRpc?'LDAPS / StartTLS':'HTTPS'} requires a matching DNS or IP Subject Alternative Name.`);
  }
  if(!issues.length)return '';
  return `<div class="ca-tls-warning ca-peer-hint">${uiIcon('alert-triangle')}<span><strong>Heads-up:</strong> ${esc(issues.join(' '))}</span></div>`;
}

function caTemplateOptionLabel(t:DiscoveredCaTemplate):string{
  return t.display_name||t.name;
}

function renderSelectedTemplateHeadsUp(tpl:DiscoveredCaTemplate|undefined,opts:{overrideAccount?:boolean;caUsername?:string}={}):string{
  if(!tpl)return '';
  const warnings:string[]=[];
  if(tpl.enrollee_supplies_subject===false&&!opts.overrideAccount){
    const acctNote=opts.caUsername?` (${opts.caUsername})`:'';
    warnings.push(`Template "${tpl.display_name||tpl.name}" builds the subject from Active Directory instead of the CSR. AD CS will issue using the enrolling account${acctNote} unless you enroll as a different AD account below.`);
  }
  if(tpl.client_auth===false){
    warnings.push(`Template "${tpl.display_name||tpl.name}" does not include the Client Authentication EKU (1.3.6.1.5.5.7.3.2); EAP-TLS servers may reject certificates issued by it.`);
  }
  if(tpl.requires_manager_approval===true){
    warnings.push(`Template "${tpl.display_name||tpl.name}" requires CA manager approval; enrollment will pause as Pending CA approval until approved on the CA.`);
  }
  return warnings.length
    ?`<div class="ca-tls-warning ca-peer-hint" role="status">${uiIcon('alert-triangle')}<span><strong>Heads-up:</strong> ${esc(warnings.join(' '))}</span></div>`
    :'';
}

function renderCaDiscoverySummary(res:DiscoveredCaInfo,opts:{allowImport:boolean;allowTemplatePick:boolean;targetHost?:string;imported?:{id:string;label:string;created:boolean;chain_length:number}}):string{
  const typePill=res.ca_type==='enterprise'?pill('Enterprise AD CS','green'):pill('Standalone CA');
  const rpcPill=res.rpc_reachable===true?pill('RPC \\pipe\\cert ready','green'):'';
  const domainPill=res.ad_domain?pill(`Domain: ${res.ad_domain}`):'';
  const cert=res.ca_certificate;
  const expiry=cert?cert.not_after.slice(0,10):'';
  const importStatus=opts.imported
    ?`<span class="ca-import-status">${pill(opts.imported.created?`Imported: ${opts.imported.label}`:`Already trusted: ${opts.imported.label}`,'green')}</span>`
    :(opts.allowImport&&cert?`<button type="button" id="ca-import-bundle-btn" class="primary btn-with-icon ca-import-btn">${uiIcon('shield')} Import CA certificate</button>`:'');
  const peerHint=renderTlsPeerHint(res.tls_peer,opts.targetHost,res.kind);
  const casList=res.discovered_cas??[];
  const casBlock=casList.length
    ?`<div class="ca-discovered-cas"><div class="ca-template-head"><strong>Discovered CAs (${casList.length})</strong>${opts.allowTemplatePick?'<small class="muted">Click to select CA name</small>':''}</div><div class="ca-template-chips">${casList.map(item=>{
      const isSelected=!!res.resolved_ca_name&&item.name.toLowerCase()===res.resolved_ca_name.toLowerCase();
      const label=`${esc(item.name)}${item.dns_hostname?` <span class="muted">(${esc(item.dns_hostname)})</span>`:''}`;
      return opts.allowTemplatePick
        ?`<button type="button" class="ca-tpl-chip${isSelected?' ca-tpl-chip-recommended':''}" data-pick-ca="${esc(item.name)}">${label}</button>`
        :`<span class="ca-tpl-tag-item${isSelected?' ca-tpl-chip-recommended':''}">${label}</span>`;
    }).join('')}</div></div>`
    :'';
  const certBlock=cert
    ?`<div class="ca-cert-summary"><div class="ca-cert-head"><strong>CA certificate (${cert.chain_length} ${cert.chain_length===1?'cert':'certs'})</strong>${importStatus}</div><dl class="ca-facts"><div><dt>Subject</dt><dd><code>${esc(cert.subject)}</code></dd></div><div><dt>Valid until</dt><dd>${esc(expiry)}</dd></div><div class="ca-fact-wide"><dt>SHA-256</dt><dd><code>${esc(cert.sha256_fingerprint)}</code></dd></div></dl></div>`
    :`<p class="hint">Connected to AD CS, but no CA certificate chain could be fetched.</p>`;
  const tplBlock=res.ca_type==='enterprise'
    ?(res.templates.length
      ?`<div class="ca-template-list"><div class="ca-template-head"><strong>Discovered templates (${res.templates.length})</strong>${opts.allowTemplatePick?'<small class="muted">Click to set default</small>':''}</div><div class="ca-template-chips">${res.templates.map(t=>{
        const rec=t.client_auth===true&&t.enrollee_supplies_subject===true;
        const label=esc(t.display_name||t.name);
        return opts.allowTemplatePick
          ?`<button type="button" class="ca-tpl-chip${rec?' ca-tpl-chip-recommended':''}" data-pick-template="${esc(t.id)}">${label}</button>`
          :`<span class="ca-tpl-tag-item${rec?' ca-tpl-chip-recommended':''}">${label}</span>`;
      }).join('')}</div></div>`
      :'<p class="hint">Enterprise CA detected, but no published templates were returned for this account.</p>')
    :'<p class="hint">Standalone CA detected. Certificate template is optional and requests may require CA manager approval.</p>';
  return `<div class="ca-test-head">${pill('Connected','green')} ${typePill}${rpcPill?` ${rpcPill}`:''}${domainPill?` ${domainPill}`:''}</div>${peerHint}${casBlock}${certBlock}${tplBlock}`;
}

function editCaDialog(id?:string){
  const ca=id?labCas()[id]:undefined;
  const caMaterials=values<any>(labMaterials()).filter(m=>m.kind==='ca');
  const initialKind:'adcs_rpc'|'adcs_certsrv'=ca?(ca.kind==='adcs_rpc'?'adcs_rpc':'adcs_certsrv'):'adcs_rpc';
  const initialServer=ca?serverInputFromCaUrl(ca.url,initialKind):'';
  const webTlsMode=ca&&!isCaRpc(ca)?(isCaHttp(ca)?'none':ca.tls_verify):'system';
  const rpcLdapMode=ca&&isCaRpc(ca)?rpcLdapModeValue(ca):'sasl';
  const trustOpts=opt('','Select a trusted CA certificate',!ca?.tls_trust_id)+caMaterials.map(m=>opt(m.id,m.label,m.id===ca?.tls_trust_id)).join('');
  let currentRev=labRevision();
  let lastDraftDiscovery:DiscoveredCaInfo|null=null;
  const serverFieldHtml=`<div class="field-wrap"><label for="ca-server-input">Server</label><input id="ca-server-input" name="server" type="text" value="${esc(initialServer)}" required maxlength="512" placeholder="ca.example.local" spellcheck="false" autocomplete="off"><small id="ca-endpoint-preview" class="field-hint ca-endpoint-preview"></small></div>`;
  const webTlsSelectHtml=`<div id="ca-web-tls-wrap" class="field-wrap ca-field-wrap" ${initialKind==='adcs_certsrv'?'':'hidden'}><label for="ca-tls-select">Connection / TLS</label><select id="ca-tls-select" name="tls_verify">${opt('trust_bundle','HTTPS — Verify using imported CA',webTlsMode==='trust_bundle')+opt('system','HTTPS — Verify using OS default CAs',webTlsMode==='system')+opt('insecure','HTTPS — Skip certificate verification',webTlsMode==='insecure')+opt('none','HTTP — Plaintext (no TLS)',webTlsMode==='none')}</select><small id="ca-tls-hint" class="field-hint"></small></div>`;
  const rpcLdapSelectHtml=`<div id="ca-rpc-ldap-wrap" class="field-wrap ca-field-wrap" ${initialKind==='adcs_rpc'?'':'hidden'}><label for="ca-rpc-ldap-select">AD LDAP discovery</label><select id="ca-rpc-ldap-select" name="rpc_ldap_mode">${opt('sasl','LDAP (389) — SASL NTLM sign & seal (recommended)',rpcLdapMode==='sasl')+opt('ldaps:trust_bundle','LDAPS (636) — Verify using imported CA',rpcLdapMode==='ldaps:trust_bundle')+opt('ldaps:system','LDAPS (636) — Verify using OS default CAs',rpcLdapMode==='ldaps:system')+opt('ldaps:insecure','LDAPS (636) — Skip certificate verification',rpcLdapMode==='ldaps:insecure')+opt('starttls:trust_bundle','LDAP StartTLS (389) — Verify using imported CA',rpcLdapMode==='starttls:trust_bundle')+opt('starttls:system','LDAP StartTLS (389) — Verify using OS default CAs',rpcLdapMode==='starttls:system')+opt('starttls:insecure','LDAP StartTLS (389) — Skip certificate verification',rpcLdapMode==='starttls:insecure')}</select><small id="ca-rpc-ldap-hint" class="field-hint"></small></div>`;
  const caNameHtml=`<div id="ca-name-wrap" class="field-wrap ca-field-wrap" ${initialKind==='adcs_rpc'?'':'hidden'}>${input('CA name','ca_name',ca?.ca_name??'','text','maxlength="128" placeholder="Auto-discovered from AD (e.g. corp-DC01-CA)"')}</div>`;
  const authModeHtml=`<div id="ca-auth-wrap" class="field-wrap ca-field-wrap" ${initialKind==='adcs_certsrv'?'':'hidden'}>${select('Authentication','auth_mode',opt('ntlm','NTLM (Windows default)',(ca?.auth_mode??'ntlm')==='ntlm')+opt('basic','HTTP Basic',ca?.auth_mode==='basic'))}</div>`;
  const ldapOverrideOpen=!!(ca?.ldap_host||ca?.ldap_port);
  const ldapOverrideHtml=`<details id="ca-ldap-override" class="csr-subject-drawer" ${initialKind==='adcs_rpc'?'':'hidden'} ${ldapOverrideOpen?'open':''}><summary>Directory server override <span class="badge-tag">Optional · when DC differs from CA</span></summary><div class="form-grid">${input('AD LDAP host','ldap_host',ca?.ldap_host??'','text','maxlength="256" placeholder="Same as CA server (e.g. dc01.corp.example)"')}${input('AD LDAP port','ldap_port',ca?.ldap_port??'','number','min="1" max="65535" step="1" placeholder="Default (389 or 636)"')}</div></details>`;

  form(ca?`Edit certificate authority · ${esc(ca.label)}`:'Add certificate authority',`<div class="form-grid">${input('Label','label',ca?.label??'','text','required maxlength="80" placeholder="e.g. Lab AD CS"')}${select('CA type','kind',opt('adcs_rpc','Windows AD CS (Native RPC / LDAP)',initialKind==='adcs_rpc')+opt('adcs_certsrv','Windows AD CS Web Enrollment (/certsrv)',initialKind==='adcs_certsrv'))}${serverFieldHtml}${rpcLdapSelectHtml}${webTlsSelectHtml}<div id="ca-tls-trust-wrap" class="ca-trust-wide" hidden>${select('Trusted CA certificate','tls_trust_id',trustOpts)}</div>${caNameHtml}${authModeHtml}${input('Username','username',ca?.username??'','text','required maxlength="256" placeholder="LAB\\enroll-svc or enroll@corp.example"')}${secretInput('Password','password',`maxlength="1024" autocomplete="new-password" placeholder="${ca?.has_password?'Leave blank to keep saved':'Leave blank to prompt on enroll'}"`,ca?.has_password?'Saved encrypted in Switch Lab. Leave blank to keep existing.':'Optional. Leave blank to prompt for a one-shot password when enrolling.')}${input('Default template','default_template',ca?.default_template??'','text','maxlength="128" placeholder="Auto or e.g. WorkstationAuth / User"')}${input('Timeout (s)','timeout_seconds',ca?.timeout_seconds??15,'number','min="3" max="60" step="1" required')}</div>${ldapOverrideHtml}${ca?.has_password?check('Clear saved password (prompt on enroll)','clear_password',false):''}<div id="ca-tls-insecure-warn" class="ca-tls-warning" hidden>${uiIcon('alert-triangle')}<span>TLS certificate verification is disabled. Use only for self-signed lab servers until you import the CA certificate.</span></div><div id="ca-tls-http-warn" class="ca-tls-warning" hidden>${uiIcon('alert-triangle')}<span>Plaintext HTTP without TLS. Credentials and CSRs are sent unencrypted—use only on a trusted lab network.</span></div><div class="ca-draft-test-bar"><button type="button" id="ca-draft-test-btn" class="btn-with-icon">${uiIcon('zap')} Test &amp; discover</button><small class="muted">Tests connection, discovers templates &amp; AD domain, and lets you import the CA certificate.</small></div><div id="ca-draft-test-result" class="ca-test-box" hidden></div>`,async (f,commit)=>{
    const d=data(f);
    const kind=d.kind==='adcs_rpc'?'adcs_rpc':'adcs_certsrv';
    const rawServer=String(d.server??'').trim();
    if(!rawServer)throw Error('Enter the CA server hostname or IP.');
    let body:any;
    if(kind==='adcs_rpc'){
      const parsedLdap=parseRpcLdapMode(String(d.rpc_ldap_mode??'sasl'));
      const portRaw=String(d.ldap_port??'').trim();
      const ldapPort=portRaw?Number(portRaw):null;
      if(ldapPort!==null&&(!Number.isInteger(ldapPort)||ldapPort<1||ldapPort>65535))throw Error('AD LDAP port must be 1–65535.');
      body={
        ...(id?{id}:{}),
        label:String(d.label).trim(),
        kind:'adcs_rpc',
        url:rawServer,
        auth_mode:'ntlm',
        username:String(d.username).trim(),
        default_template:String(d.default_template??'').trim()||null,
        ca_name:String(d.ca_name??'').trim()||null,
        ldap_host:String(d.ldap_host??'').trim()||null,
        ldap_port:ldapPort,
        ldap_transport:parsedLdap.ldap_transport,
        tls_verify:parsedLdap.tls_verify,
        tls_trust_id:parsedLdap.tls_verify==='trust_bundle'?(String(d.tls_trust_id??'').trim()||null):null,
        timeout_seconds:Number(d.timeout_seconds||15),
      };
    }else{
      const parsed=detectAndStripPastedScheme(rawServer);
      const server=parsed.server.trim();
      if(!server)throw Error('Enter the CA server hostname or IP.');
      let effectiveTls=String(d.tls_verify);
      if(parsed.scheme==='http')effectiveTls='none';
      else if(parsed.scheme==='https'&&effectiveTls==='none')effectiveTls='system';
      body={
        ...(id?{id}:{}),
        label:String(d.label).trim(),
        kind:'adcs_certsrv',
        url:server,
        auth_mode:d.auth_mode,
        username:String(d.username).trim(),
        default_template:String(d.default_template??'').trim()||null,
        tls_verify:effectiveTls,
        tls_trust_id:effectiveTls==='trust_bundle'?(String(d.tls_trust_id??'').trim()||null):null,
        timeout_seconds:Number(d.timeout_seconds||15),
      };
    }
    if(d.clear_password)body.clear_password=true;
    else if(String(d.password??'')!=='')body.password=String(d.password);
    if(body.tls_verify==='trust_bundle'&&!body.tls_trust_id)throw Error('Select a trusted CA certificate for TLS verification.');
    const saved=await commit('/radius/cas','POST',body,currentRev);
    if(saved?.id){
      if(lastDraftDiscovery)setDiscoveredCa(saved.id,lastDraftDiscovery);
      else deleteDiscoveredCa(saved.id);
    }
    return ca?'Certificate authority updated':'Certificate authority added';
  },ca?'Save changes':'Add CA',currentRev,dismissForm,id?{label:'Delete',onClick:()=>openDeleteRadiusRecord('ca-delete',id)}:undefined);

  const f=dialog.querySelector('form')!;
  const kindSel=f.querySelector<HTMLSelectElement>('[name=kind]')!;
  const serverInp=f.querySelector<HTMLInputElement>('[name=server]')!;
  const endpointPreview=f.querySelector<HTMLElement>('#ca-endpoint-preview')!;
  const webTlsWrap=f.querySelector<HTMLElement>('#ca-web-tls-wrap')!;
  const rpcLdapWrap=f.querySelector<HTMLElement>('#ca-rpc-ldap-wrap')!;
  const caNameWrap=f.querySelector<HTMLElement>('#ca-name-wrap')!;
  const caNameInp=f.querySelector<HTMLInputElement>('[name=ca_name]')!;
  const authWrap=f.querySelector<HTMLElement>('#ca-auth-wrap')!;
  const ldapOverrideEl=f.querySelector<HTMLDetailsElement>('#ca-ldap-override')!;
  const tlsSel=f.querySelector<HTMLSelectElement>('[name=tls_verify]')!;
  const rpcLdapSel=f.querySelector<HTMLSelectElement>('[name=rpc_ldap_mode]')!;
  const tlsHint=f.querySelector<HTMLElement>('#ca-tls-hint')!;
  const rpcLdapHint=f.querySelector<HTMLElement>('#ca-rpc-ldap-hint')!;
  const trustWrap=f.querySelector<HTMLElement>('#ca-tls-trust-wrap')!;
  const trustSel=f.querySelector<HTMLSelectElement>('[name=tls_trust_id]')!;
  const insecureWarn=f.querySelector<HTMLElement>('#ca-tls-insecure-warn')!;
  const httpWarn=f.querySelector<HTMLElement>('#ca-tls-http-warn')!;
  const tplInp=f.querySelector<HTMLInputElement>('[name=default_template]')!;
  const testBtn=f.querySelector<HTMLButtonElement>('#ca-draft-test-btn')!;
  const testOut=f.querySelector<HTMLElement>('#ca-draft-test-result')!;

  const syncModeUi=()=>{
    const kind=kindSel.value==='adcs_rpc'?'adcs_rpc':'adcs_certsrv';
    const isRpc=kind==='adcs_rpc';
    webTlsWrap.hidden=isRpc;
    authWrap.hidden=isRpc;
    rpcLdapWrap.hidden=!isRpc;
    caNameWrap.hidden=!isRpc;
    ldapOverrideEl.hidden=!isRpc;
    if(isRpc){
      const parsed=parseRpcLdapMode(rpcLdapSel.value);
      trustWrap.hidden=parsed.tls_verify!=='trust_bundle';
      insecureWarn.hidden=parsed.tls_verify!=='insecure';
      httpWarn.hidden=true;
      if(parsed.ldap_transport==='sasl'){
        rpcLdapHint.textContent='Encrypted & signed via GSS-SPNEGO NTLMv2 over port 389; enrollment uses SMB/RPC PKT_PRIVACY.';
      }else if(parsed.tls_verify==='trust_bundle'){
        rpcLdapHint.textContent="Verifies the DC's LDAP certificate using an imported Trusted CA + RFC 5929 channel binding.";
      }else if(parsed.tls_verify==='system'){
        rpcLdapHint.textContent="Verifies the DC's LDAP certificate using OS CAs + RFC 5929 channel binding.";
      }else{
        rpcLdapHint.textContent='Skips LDAP TLS certificate verification while keeping RFC 5929 channel binding.';
      }
      const prev=buildCaEndpointPreview(serverInp.value,'none','adcs_rpc');
      endpointPreview.innerHTML=`${prev.label} <code class="${prev.isPlaceholder?'ca-preview-placeholder':''}">${esc(prev.url)}</code>`;
    }else{
      const mode=tlsSel.value;
      trustWrap.hidden=mode!=='trust_bundle';
      insecureWarn.hidden=mode!=='insecure';
      httpWarn.hidden=mode!=='none';
      if(mode==='trust_bundle'){
        tlsHint.hidden=false;
        tlsHint.textContent="Uses a CA from Switch Lab's Trusted CA certificates (shared with EAP-TLS).";
      }else if(mode==='system'){
        tlsHint.hidden=false;
        tlsHint.textContent="Uses the container's OS CA store (for publicly trusted certs or mounted CAs).";
      }else{
        tlsHint.hidden=true;
        tlsHint.textContent='';
      }
      const prev=buildCaEndpointPreview(serverInp.value,mode,'adcs_certsrv');
      endpointPreview.innerHTML=`${prev.label} <code class="${prev.isPlaceholder?'ca-preview-placeholder':''}">${esc(prev.url)}</code>`;
    }
  };

  const handleServerInput=()=>{
    if(kindSel.value==='adcs_certsrv'){
      const parsed=detectAndStripPastedScheme(serverInp.value);
      if(parsed.scheme==='http'){
        tlsSel.value='none';
        serverInp.value=parsed.server;
      }else if(parsed.scheme==='https'){
        if(tlsSel.value==='none')tlsSel.value='system';
        serverInp.value=parsed.server;
      }
    }
    syncModeUi();
  };
  kindSel.addEventListener('change',syncModeUi);
  serverInp.addEventListener('input',handleServerInput);
  tlsSel.addEventListener('change',syncModeUi);
  rpcLdapSel.addEventListener('change',syncModeUi);
  syncModeUi();

  const buildDraftPayload=(importBundle:boolean)=>{
    const d=data(f);
    const kind=d.kind==='adcs_rpc'?'adcs_rpc':'adcs_certsrv';
    let payload:any;
    if(kind==='adcs_rpc'){
      const parsedLdap=parseRpcLdapMode(String(d.rpc_ldap_mode??'sasl'));
      const portRaw=String(d.ldap_port??'').trim();
      const ldapPort=portRaw?Number(portRaw):null;
      payload={
        ...(id?{ca_id:id}:{}),
        label:String(d.label??'').trim()||'Certificate Authority',
        kind:'adcs_rpc',
        url:String(d.server??'').trim(),
        auth_mode:'ntlm',
        username:String(d.username??'').trim(),
        ca_name:String(d.ca_name??'').trim()||null,
        ldap_host:String(d.ldap_host??'').trim()||null,
        ldap_port:ldapPort,
        ldap_transport:parsedLdap.ldap_transport,
        tls_verify:parsedLdap.tls_verify,
        tls_trust_id:parsedLdap.tls_verify==='trust_bundle'?(String(d.tls_trust_id??'').trim()||null):null,
        timeout_seconds:Number(d.timeout_seconds||15),
      };
    }else{
      const parsed=detectAndStripPastedScheme(String(d.server??''));
      const server=parsed.server.trim();
      let effectiveTls=String(d.tls_verify);
      if(parsed.scheme==='http')effectiveTls='none';
      else if(parsed.scheme==='https'&&effectiveTls==='none')effectiveTls='system';
      payload={
        ...(id?{ca_id:id}:{}),
        label:String(d.label??'').trim()||'Certificate Authority',
        kind:'adcs_certsrv',
        url:server,
        auth_mode:d.auth_mode,
        username:String(d.username??'').trim(),
        tls_verify:effectiveTls,
        tls_trust_id:effectiveTls==='trust_bundle'?(String(d.tls_trust_id??'').trim()||null):null,
        timeout_seconds:Number(d.timeout_seconds||15),
      };
    }
    if(String(d.password??'')!=='')payload.password=String(d.password);
    if(importBundle){
      payload.import_trust_bundle=true;
      payload.expected_configuration_revision=currentRev;
    }
    return payload;
  };

  const runDraftTest=async(importBundle:boolean)=>{
    testBtn.disabled=true;
    testOut.hidden=false;
    testOut.className='ca-test-box';
    const isRpc=kindSel.value==='adcs_rpc';
    testOut.innerHTML=`<p class="ca-progress">${importBundle?'Importing CA certificate…':(isRpc?'Querying AD LDAP & probing \\pipe\\cert…':'Connecting to AD CS /certsrv…')}</p>`;
    try{
      const payload=buildDraftPayload(importBundle);
      if(!payload.url)throw Error('Enter the CA server hostname or IP first.');
      if(!payload.username)throw Error('Enter a username first.');
      const res=await api('/radius/cas/test','POST',payload);
      const targetHost=extractHostFromServer(payload.ldap_host||payload.url);
      lastDraftDiscovery=discoveryFromApiResponse(res);
      if(id)setDiscoveredCa(id,lastDraftDiscovery);
      if(isRpc&&lastDraftDiscovery.resolved_ca_name&&!caNameInp.value.trim()){
        caNameInp.value=lastDraftDiscovery.resolved_ca_name;
      }
      if(importBundle&&res.imported_material){
        if(typeof res.configuration_revision==='number')currentRev=res.configuration_revision;
        await refresh();
        const existingOpt=[...trustSel.options].find(o=>o.value===res.imported_material.id);
        if(!existingOpt){
          const optEl=document.createElement('option');
          optEl.value=res.imported_material.id;
          optEl.textContent=res.imported_material.label;
          trustSel.append(optEl);
        }
        const peer=res.tls_peer as TlsPeerInfo|null|undefined;
        const peerCompatible=!peer||(!peer.self_signed&&peer.issued_by_ca!==false&&peer.matches_host!==false);
        if(isRpc){
          const parsedLdap=parseRpcLdapMode(rpcLdapSel.value);
          if(parsedLdap.ldap_transport==='sasl'){
            toast(res.imported_material.created?`Imported CA certificate "${res.imported_material.label}" for EAP-TLS`:`CA certificate "${res.imported_material.label}" is already trusted`);
          }else if((parsedLdap.tls_verify==='insecure'||parsedLdap.tls_verify==='system')&&peerCompatible){
            rpcLdapSel.value=`${parsedLdap.ldap_transport}:trust_bundle`;
            trustSel.value=res.imported_material.id;
            syncModeUi();
            toast(res.imported_material.created?`Imported "${res.imported_material.label}" and enabled verified ${parsedLdap.ldap_transport.toUpperCase()}`:`Using trusted CA "${res.imported_material.label}" for verified ${parsedLdap.ldap_transport.toUpperCase()}`);
          }else{
            if(parsedLdap.tls_verify==='trust_bundle')trustSel.value=res.imported_material.id;
            syncModeUi();
            toast(res.imported_material.created?`Imported CA certificate "${res.imported_material.label}"`:`CA certificate "${res.imported_material.label}" is already trusted`);
          }
        }else if(tlsSel.value==='none'){
          toast(res.imported_material.created?`Imported CA certificate "${res.imported_material.label}" for EAP-TLS`:`CA certificate "${res.imported_material.label}" is already trusted`);
        }else if((tlsSel.value==='insecure'||tlsSel.value==='system')&&peerCompatible){
          tlsSel.value='trust_bundle';
          trustSel.value=res.imported_material.id;
          syncModeUi();
          toast(res.imported_material.created?`Imported "${res.imported_material.label}" and enabled verified HTTPS`:`Using trusted CA "${res.imported_material.label}" for verified HTTPS`);
        }else if(tlsSel.value==='trust_bundle'){
          trustSel.value=res.imported_material.id;
          syncModeUi();
          toast(res.imported_material.created?`Imported CA certificate "${res.imported_material.label}"`:`CA certificate "${res.imported_material.label}" is already trusted`);
        }else{
          toast(res.imported_material.created?`Imported "${res.imported_material.label}" for EAP-TLS (kept current HTTPS setting)`:`CA certificate "${res.imported_material.label}" is already trusted`);
        }
      }
      testOut.innerHTML=renderCaDiscoverySummary(lastDraftDiscovery,{allowImport:true,allowTemplatePick:true,targetHost,imported:res.imported_material});
      testOut.querySelectorAll<HTMLButtonElement>('[data-pick-ca]').forEach(btn=>{
        btn.addEventListener('click',()=>{caNameInp.value=btn.dataset.pickCa??'';toast(`CA name set to ${caNameInp.value}`);});
      });
      testOut.querySelectorAll<HTMLButtonElement>('[data-pick-template]').forEach(btn=>{
        btn.addEventListener('click',()=>{tplInp.value=btn.dataset.pickTemplate??'';toast(`Default template set to ${tplInp.value}`);});
      });
      testOut.querySelector('#ca-import-bundle-btn')?.addEventListener('click',()=>{void runDraftTest(true);});
      testOut.scrollIntoView({block:'nearest'});
    }catch(err){
      testOut.className='ca-test-box ca-test-error';
      testOut.innerHTML=`<p class="ca-err-msg">${uiIcon('alert-triangle')} <span>${esc((err as Error).message)}</span></p>`;
      testOut.scrollIntoView({block:'nearest'});
    }finally{
      if(testBtn.isConnected)testBtn.disabled=false;
    }
  };
  testBtn.addEventListener('click',()=>{void runDraftTest(false);});
}

function testCaDialog(caId:string){
  hideTooltip();
  const ca=labCas()[caId];
  if(!ca){toast('Certificate authority not found.',true);return;}
  let sessionPassword='';
  const rpc=isCaRpc(ca);
  const targetHost=extractHostFromServer(ca.ldap_host||ca.url);
  const isHttp=isCaHttp(ca);
  const kindPill=rpc?pill('Native RPC / LDAP','green'):pill('/certsrv');
  const authPill=rpc?'':pill(ca.auth_mode==='ntlm'?'NTLM':'Basic');
  const modePill=rpc
    ?pill(caTlsLabel(ca),ca.tls_verify==='insecure'?'amber':'')
    :(isHttp?pill('HTTP (no TLS)','amber'):ca.tls_verify==='insecure'?pill('TLS unverified','amber'):'');
  const connectingText=rpc?'Querying AD LDAP & probing \\pipe\\cert…':'Connecting to AD CS /certsrv…';
  dialog.innerHTML=`<div class="ca-test-dialog"><div class="dialog-head"><h2>Test &amp; discover · ${esc(ca.label)}</h2><button type="button" class="close" aria-label="Close dialog" data-tooltip="Close dialog">${uiIcon('x')}</button></div><div class="dialog-body"><div class="target-strip csr-meta-strip"><code>${esc(ca.url)}</code>${kindPill}${authPill}${ca.has_password?pill('Password saved','green'):pill('Prompt on enroll','amber')}${modePill}</div>${ca.has_password?'':`<div class="ca-prompt-bar">${secretInput('One-shot CA password','test_password','maxlength="1024" autocomplete="current-password" placeholder="Used for this test only — not saved"')}<button type="button" id="ca-run-test-btn" class="primary btn-with-icon">${uiIcon('zap')} Run test</button></div>`}<div id="ca-test-output" class="ca-test-box"><p class="ca-progress">${ca.has_password?connectingText:'Enter the CA password and click Run test.'}</p></div></div><footer><button type="button" id="ca-retest-btn" class="btn-with-icon" ${ca.has_password?'':'hidden'}>${uiIcon('refresh-cw')} Re-test</button><button type="button" class="cancel">Done</button></footer></div>`;
  const close=()=>{dismissForm();render();};
  dialog.querySelector('.close')!.addEventListener('click',close);
  dialog.querySelector('.cancel')!.addEventListener('click',close);
  dialog.oncancel=e=>{e.preventDefault();close();};
  const out=dialog.querySelector<HTMLElement>('#ca-test-output')!;
  const pwInp=dialog.querySelector<HTMLInputElement>('[name=test_password]');
  const runBtn=dialog.querySelector<HTMLButtonElement>('#ca-run-test-btn');
  const retestBtn=dialog.querySelector<HTMLButtonElement>('#ca-retest-btn')!;

  const execute=async(importBundle:boolean)=>{
    const pw=ca.has_password?undefined:(pwInp?.value||sessionPassword);
    if(!ca.has_password&&!pw){
      out.className='ca-test-box ca-test-error';
      out.innerHTML=`<p class="ca-err-msg">${uiIcon('alert-triangle')} <span>Enter the CA password first.</span></p>`;
      return;
    }
    if(pw)sessionPassword=pw;
    if(runBtn)runBtn.disabled=true;
    retestBtn.disabled=true;
    out.className='ca-test-box';
    out.innerHTML=`<p class="ca-progress">${importBundle?'Importing CA certificate…':connectingText}</p>`;
    try{
      const payload:any={ca_id:caId};
      if(pw)payload.password=pw;
      if(importBundle){
        payload.import_trust_bundle=true;
        payload.expected_configuration_revision=labRevision();
      }
      const res=await api('/radius/cas/test','POST',payload);
      const info=discoveryFromApiResponse(res);
      setDiscoveredCa(caId,info);
      if(importBundle&&res.imported_material){
        await refresh();
        toast(res.imported_material.created?`Imported CA certificate "${res.imported_material.label}"`:`CA certificate "${res.imported_material.label}" is already trusted`);
      }
      out.innerHTML=renderCaDiscoverySummary(info,{allowImport:true,allowTemplatePick:false,targetHost,imported:res.imported_material});
      retestBtn.hidden=false;
      out.querySelector('#ca-import-bundle-btn')?.addEventListener('click',()=>{void execute(true);});
    }catch(err){
      out.className='ca-test-box ca-test-error';
      out.innerHTML=`<p class="ca-err-msg">${uiIcon('alert-triangle')} <span>${esc((err as Error).message)}</span></p>`;
      retestBtn.hidden=false;
    }finally{
      if(runBtn?.isConnected)runBtn.disabled=false;
      if(retestBtn.isConnected)retestBtn.disabled=false;
    }
  };
  runBtn?.addEventListener('click',()=>{void execute(false);});
  retestBtn.addEventListener('click',()=>{void execute(false);});
  if(!dialog.open)dialog.showModal();
  if(ca.has_password)void execute(false);
}

function inferProfileFromTemplate(templateName:string,displayName:string,fallback:CsrProfileKind):CsrProfileKind{
  const combined=`${templateName} ${displayName}`.toLowerCase().trim();
  if(!combined)return fallback;
  const hasMachine=/(machine|computer|workstation|host|device|webserver|server)/.test(combined);
  const hasUser=/(user|benutzer|person|smartcard|logon)/.test(combined);
  if(hasUser&&!hasMachine)return 'user';
  if(hasMachine)return 'machine';
  if(hasUser)return 'user';
  return fallback;
}

function pickDefaultTemplateForCa(ca:any,info:DiscoveredCaInfo|undefined,preferredProfile?:CsrProfileKind):string{
  const savedDefault=String(ca?.default_template??'').trim();
  if(savedDefault)return savedDefault;
  if(info?.ca_type==='enterprise'&&info.templates.length){
    const recommended=info.templates.filter(t=>t.client_auth===true&&t.enrollee_supplies_subject===true);
    const clientAuth=info.templates.filter(t=>t.client_auth===true);
    for(const pool of [recommended,clientAuth,info.templates]){
      if(!pool.length)continue;
      if(preferredProfile==='user'||preferredProfile==='machine'){
        const match=pool.find(t=>inferProfileFromTemplate(t.name,t.display_name,'custom')===preferredProfile);
        if(match)return match.id;
      }
      return pool[0].id;
    }
  }
  return '';
}

function caTemplateControlHtml(ca:any,info:DiscoveredCaInfo|undefined,currentTemplate:string,prefix:string,opts:{loading?:boolean;standaloneOptional?:boolean}={}):string{
  const canRefresh=!!ca?.has_password;
  if(info&&info.ca_type==='enterprise'&&info.templates.length){
    const chosen=currentTemplate.trim()||info.templates[0].id;
    const inList=info.templates.some(t=>t.id===chosen);
    const refreshBtn=canRefresh?`<button type="button" id="${prefix}-refresh-tpls" class="icon-btn icon-btn-xs" aria-label="Refresh templates" data-tooltip="Refresh templates from CA"${opts.loading?' disabled':''}>${uiIcon('refresh-cw')}</button>`:'';
    return `<div class="field-wrap"><div class="ca-tpl-label-row"><label for="${prefix}-tpl-select">Certificate template</label>${refreshBtn}</div><select id="${prefix}-tpl-select" name="template_select">${info.templates.map(t=>opt(t.id,caTemplateOptionLabel(t),inList&&t.id===chosen)).join('')}${opt('__custom__','Custom template name…',!inList)}</select><input id="${prefix}-tpl-custom" name="template_custom" class="ca-tpl-custom-inp" type="text" maxlength="128" value="${esc(inList?'':chosen)}" placeholder="Enter AD CS template name" ${inList?'hidden':''}></div>`;
  }
  if(info&&info.ca_type==='standalone'&&opts.standaloneOptional){
    const refreshBtn=canRefresh?`<button type="button" id="${prefix}-refresh-tpls" class="icon-btn icon-btn-xs" aria-label="Refresh CA info" data-tooltip="Re-check CA type &amp; templates"${opts.loading?' disabled':''}>${uiIcon('refresh-cw')}</button>`:'';
    return `<div class="field-wrap"><div class="ca-tpl-label-row"><label for="${prefix}-tpl-custom">Certificate template</label>${refreshBtn}</div><input id="${prefix}-tpl-custom" name="template_custom" type="text" maxlength="128" value="${esc(currentTemplate)}" placeholder="Optional (Standalone CA)"></div>`;
  }
  const loadBtn=canRefresh?`<button type="button" id="${prefix}-refresh-tpls" class="icon-btn icon-btn-xs icon-btn-labeled" aria-label="Load templates" data-tooltip="Discover templates from this CA"${opts.loading?' disabled':''}>${uiIcon('refresh-cw')}<span>${opts.loading?'Loading…':'Load templates'}</span></button>`:'';
  return `<div class="field-wrap"><div class="ca-tpl-label-row"><label for="${prefix}-tpl-custom">Certificate template</label>${loadBtn}</div><input id="${prefix}-tpl-custom" name="template_custom" type="text" maxlength="128" value="${esc(currentTemplate)}" placeholder="${opts.loading?'Loading templates from CA…':'e.g. Machine, User — blank for Standalone CA'}"></div>`;
}

function updateSelectTemplateOptionsInPlace(slot:HTMLElement,info:DiscoveredCaInfo,fallbackTpl:string,touched:boolean):boolean{
  const sel=slot.querySelector<HTMLSelectElement>('[name=template_select]');
  const customInp=slot.querySelector<HTMLInputElement>('[name=template_custom]');
  if(!sel||info.ca_type!=='enterprise'||!info.templates.length)return false;
  const liveCustom=sel.value==='__custom__';
  const liveVal=liveCustom?(customInp?.value??'').trim():sel.value.trim();
  const desired=touched?liveVal:(liveVal||fallbackTpl||info.templates[0].id);
  const matched=info.templates.find(t=>t.id===desired)||info.templates.find(t=>t.id.toLowerCase()===desired.toLowerCase());
  const useCustom=liveCustom&&(!matched||document.activeElement===customInp);
  const selectedVal=useCustom?'__custom__':(matched?matched.id:(desired?'__custom__':info.templates[0].id));
  sel.innerHTML=`${info.templates.map(t=>opt(t.id,caTemplateOptionLabel(t),selectedVal===t.id)).join('')}${opt('__custom__','Custom template name…',selectedVal==='__custom__')}`;
  sel.value=selectedVal;
  if(customInp){
    if(selectedVal==='__custom__'){
      customInp.hidden=false;
      if(!liveCustom&&desired)customInp.value=desired;
    }else{
      customInp.hidden=true;
    }
  }
  return true;
}

function adAccountOverrideHtml(prefix:string,visible:boolean):string{
  return `<div id="${prefix}-override-wrap" class="ca-trust-wide ca-override-wrap" ${visible?'':'hidden'}><label class="check ca-override-toggle"><input id="${prefix}-override-check" name="use_override_account" type="checkbox">Enroll as a different AD account</label><div id="${prefix}-override-fields" class="form-grid ca-override-fields" hidden>${input('AD username','override_username','','text','maxlength="255" autocomplete="username" placeholder="user@corp.example or LAB\\user"')}${secretInput('AD password','override_password','maxlength="1024" autocomplete="current-password" placeholder="Required — one-shot, never stored"')}</div></div>`;
}

function suggestOverrideAccountFromCsrSubject(subject?:string|null,domain?:string|null):string{
  const raw=String(subject??'').trim();
  const cnMatch=raw.match(/(?:^|,\s*)CN=([^,]+)/i);
  const cn=cnMatch?cnMatch[1].trim():'';
  if(!cn)return '';
  if(cn.includes('@')||cn.includes('\\'))return cn;
  const cleanDomain=String(domain??'').trim().replace(/^\.+|\.+$/g,'');
  if(cleanDomain&&!cn.includes('.'))return `${cn}@${cleanDomain}`;
  return cn;
}

function readCaTemplateFromSlot(slot:HTMLElement|null,ca:any,info:DiscoveredCaInfo|undefined):{value:string;displayName:string;template?:DiscoveredCaTemplate}{
  if(!slot)return {value:String(ca?.default_template??'').trim(),displayName:''};
  const sel=slot.querySelector<HTMLSelectElement>('[name=template_select]');
  const customInp=slot.querySelector<HTMLInputElement>('[name=template_custom]');
  if(sel){
    if(sel.value==='__custom__'){
      const v=(customInp?.value??'').trim();
      const match=info?.templates.find(t=>t.id.toLowerCase()===v.toLowerCase());
      return {value:v,displayName:match?.display_name??v,template:match};
    }
    const id=sel.value.trim();
    const match=info?.templates.find(t=>t.id===id);
    return {value:id,displayName:match?.display_name??id,template:match};
  }
  if(customInp){
    const v=customInp.value.trim();
    const match=info?.templates.find(t=>t.id.toLowerCase()===v.toLowerCase());
    return {value:v,displayName:match?.display_name??v,template:match};
  }
  return {value:String(ca?.default_template??'').trim(),displayName:''};
}

function enrollExistingCsrDialog(id:string,returnTo?:CsrReturnTarget){
  const m=labMaterials()[id];
  if(!m||!isPendingCsr(m)){toast('Pending CSR record not found.',true);return;}
  const cas=values<any>(labCas());
  if(!cas.length){toast('Add a certificate authority first.',true);return;}
  const initialCa=cas.find(c=>c.id===m.enrollment_ca_id)??cas[0];
  const initialInfo=getDiscoveredCa(initialCa.id);
  const initialTpl=String(m.enrollment_template??'').trim()||pickDefaultTemplateForCa(initialCa,initialInfo);
  const defaultHint=(c:any,overrideUser?:string)=>overrideUser
    ?`Will enroll as ${overrideUser} using one-shot credentials (never stored). Private key never leaves Switch Lab.`
    :(c.has_password?'Uses saved encrypted CA credentials. Private key never leaves Switch Lab.':'Password is used once to submit this CSR and is never stored.');
  const caSelectLabel=(c:any)=>isCaRpc(c)?`${c.label} (Native RPC)`:`${c.label} (${c.auth_mode.toUpperCase()} · /certsrv)`;
  const initialMatchedTpl=initialInfo?.templates.find(t=>t.id===initialTpl);
  const initialBuildFromAd=initialMatchedTpl?.enrollee_supplies_subject===false;
  const initialHeadsUp=renderSelectedTemplateHeadsUp(initialMatchedTpl,{caUsername:initialCa.username});
  const metaStrip=`<div class="target-strip csr-meta-strip"><code>${esc(m.csr_subject??'')}</code>${m.key_type?pill(keyTypeLabel(m.key_type)):''}</div>`;
  form(`Enroll CSR with CA · ${esc(m.label)}`,`${metaStrip}<div class="form-grid">${select('Certificate authority','ca_id',cas.map(c=>opt(c.id,caSelectLabel(c),c.id===initialCa.id)).join(''))}<div id="enroll-tpl-slot" class="ca-mode-slot">${caTemplateControlHtml(initialCa,initialInfo,initialTpl,'enroll',{standaloneOptional:true})}</div><div id="enroll-tpl-heads-up" class="ca-trust-wide" ${initialHeadsUp?'':'hidden'}>${initialHeadsUp}</div>${adAccountOverrideHtml('enroll',initialBuildFromAd)}<div id="enroll-pw-slot" class="ca-trust-wide" ${initialCa.has_password?'hidden':''}>${secretInput('One-shot CA password','password','maxlength="1024" autocomplete="current-password" placeholder="Required — not stored"')}</div></div><p id="enroll-progress-hint" class="hint">${esc(defaultHint(initialCa))}</p>`,async (f,commit)=>{
    const d=data(f);
    const chosenCa=labCas()[String(d.ca_id)];
    if(!chosenCa)throw Error('Select a certificate authority.');
    const useOverride=!!d.use_override_account;
    const overrideUser=useOverride?String(d.override_username??'').trim():'';
    const overridePw=useOverride?String(d.override_password??''):'';
    if(useOverride){
      if(!overrideUser)throw Error('Enter the AD username to enroll as.');
      if(!overridePw)throw Error('Enter the password for this AD account.');
    }
    const pw=useOverride?overridePw:String(d.password??'');
    if(!useOverride&&!chosenCa.has_password&&!pw)throw Error('Enter the one-shot CA password.');
    const info=getDiscoveredCa(chosenCa.id);
    const tplSlotEl=f.querySelector<HTMLElement>('#enroll-tpl-slot');
    const tpl=readCaTemplateFromSlot(tplSlotEl,chosenCa,info).value;
    if(info?.ca_type==='enterprise'&&!tpl)throw Error('Select or enter a certificate template (required for Enterprise AD CS).');
    const progress=f.querySelector<HTMLElement>('#enroll-progress-hint')!;
    progress.textContent=isCaRpc(chosenCa)?'Submitting CSR via AD CS Native RPC…':'Submitting CSR to AD CS /certsrv…';
    const body:any={ca_id:chosenCa.id};
    if(tpl)body.template=tpl;
    if(overrideUser)body.username=overrideUser;
    if(pw)body.password=pw;
    let res:any;
    try{
      res=await commit(`/radius/materials/${encodeURIComponent(id)}/enroll`,'POST',body);
    }catch(err){
      progress.textContent=defaultHint(chosenCa,overrideUser||undefined);
      throw err;
    }
    if(!res)return;
    if(res.status==='ready'){
      const n=res.chain_length??1;
      const warn=typeof res.subject_warning==='string'&&res.subject_warning.trim()?res.subject_warning.trim():'';
      if(warn){
        enrollmentSubjectWarning={materialId:id,message:warn};
        if(returnTo){
          toast(warn,'warn');
          returnToDialog(returnTo,id);
          return;
        }
        dismissForm();render();toast(warn,'warn');
        return;
      }
      if(returnTo){
        toast(`Issued & installed (chain: ${n} ${n===1?'cert':'certs'})`);
        returnToDialog(returnTo,id);
        return;
      }
      return `Issued & installed (chain: ${n} ${n===1?'cert':'certs'})`;
    }
    const msg=`Request submitted · Pending CA manager approval (ReqID #${res.enrollment_request_id}).`;
    toast(msg);
    managePendingCsrDialog(id,returnTo,{kind:'pending',message:msg});
  },'Submit to CA',labRevision(),returnTo?()=>returnToDialog(returnTo,id):dismissForm);

  const f=dialog.querySelector('form')!;
  const caSel=f.querySelector<HTMLSelectElement>('[name=ca_id]')!;
  const tplSlot=f.querySelector<HTMLElement>('#enroll-tpl-slot')!;
  const tplHeadsUp=f.querySelector<HTMLElement>('#enroll-tpl-heads-up')!;
  const overrideWrap=f.querySelector<HTMLElement>('#enroll-override-wrap')!;
  const overrideCheck=f.querySelector<HTMLInputElement>('#enroll-override-check')!;
  const overrideFields=f.querySelector<HTMLElement>('#enroll-override-fields')!;
  const overrideUserInp=f.querySelector<HTMLInputElement>('[name=override_username]')!;
  const overridePwInp=f.querySelector<HTMLInputElement>('[name=override_password]')!;
  const pwSlot=f.querySelector<HTMLElement>('#enroll-pw-slot')!;
  const hint=f.querySelector<HTMLElement>('#enroll-progress-hint')!;
  let templateTouched=false;
  let discoverSeq=0;

  const clearOverride=()=>{
    overrideCheck.checked=false;
    overrideFields.hidden=true;
    overrideUserInp.value='';
    overridePwInp.value='';
  };

  const syncEnrollHeadsUp=(c:any)=>{
    const info=getDiscoveredCa(c.id);
    const {template}=readCaTemplateFromSlot(tplSlot,c,info);
    const isBuildFromAd=template?.enrollee_supplies_subject===false;
    if(!isBuildFromAd&&overrideCheck.checked)clearOverride();
    overrideWrap.hidden=!isBuildFromAd;
    overrideFields.hidden=!isBuildFromAd||!overrideCheck.checked;
    const overrideUser=overrideCheck.checked?overrideUserInp.value.trim():'';
    pwSlot.hidden=!!c.has_password||overrideCheck.checked;
    const warningHtml=renderSelectedTemplateHeadsUp(template,{overrideAccount:!!overrideUser,caUsername:c.username});
    tplHeadsUp.innerHTML=warningHtml;
    tplHeadsUp.hidden=!warningHtml;
    hint.textContent=defaultHint(c,overrideUser||undefined);
  };

  overrideCheck.addEventListener('change',()=>{
    const c=labCas()[caSel.value];
    if(overrideCheck.checked){
      overrideFields.hidden=false;
      if(!overrideUserInp.value.trim()&&c){
        const suggested=suggestOverrideAccountFromCsrSubject(m.csr_subject,inferDomainForCa(c,getDiscoveredCa(c.id)));
        if(suggested)overrideUserInp.value=suggested;
      }
      overrideUserInp.focus();
    }else{
      clearOverride();
    }
    if(c)syncEnrollHeadsUp(c);
  });
  overrideUserInp.addEventListener('input',()=>{
    const c=labCas()[caSel.value];
    if(c)syncEnrollHeadsUp(c);
  });

  const wireSlot=(c:any)=>{
    const sel=tplSlot.querySelector<HTMLSelectElement>('[name=template_select]');
    const customInp=tplSlot.querySelector<HTMLInputElement>('[name=template_custom]');
    sel?.addEventListener('change',()=>{
      templateTouched=true;
      if(customInp){
        customInp.hidden=sel.value!=='__custom__';
        if(!customInp.hidden)customInp.focus();
      }
      syncEnrollHeadsUp(c);
    });
    customInp?.addEventListener('input',()=>{templateTouched=true;syncEnrollHeadsUp(c);});
    tplSlot.querySelector<HTMLButtonElement>('#enroll-refresh-tpls')?.addEventListener('click',()=>{
      void fetchTemplatesFor(c,true,false);
    });
  };

  const renderSlot=(c:any,preferredTpl:string,loading=false)=>{
    const info=getDiscoveredCa(c.id);
    tplSlot.innerHTML=caTemplateControlHtml(c,info,preferredTpl,'enroll',{loading,standaloneOptional:true});
    wireSlot(c);
    syncEnrollHeadsUp(c);
  };

  const fetchTemplatesFor=async(c:any,manual:boolean,quiet=false)=>{
    if(!c?.has_password)return;
    const reqSeq=++discoverSeq;
    const prevInfo=getDiscoveredCa(c.id);
    if(!quiet){
      const prevTpl=readCaTemplateFromSlot(tplSlot,c,prevInfo).value;
      renderSlot(c,prevTpl,true);
      hint.textContent=`Loading templates from ${c.label}…`;
    }else{
      const btn=tplSlot.querySelector<HTMLButtonElement>('#enroll-refresh-tpls');
      if(btn)btn.disabled=true;
    }
    try{
      const res=await api('/radius/cas/test','POST',{ca_id:c.id});
      if(reqSeq!==discoverSeq||!dialog.open||caSel.value!==c.id)return;
      const info=discoveryFromApiResponse(res);
      setDiscoveredCa(c.id,info);
      if(quiet&&updateSelectTemplateOptionsInPlace(tplSlot,info,pickDefaultTemplateForCa(c,info),templateTouched)){
        const btn=tplSlot.querySelector<HTMLButtonElement>('#enroll-refresh-tpls');
        if(btn)btn.disabled=false;
        syncEnrollHeadsUp(c);
        return;
      }
      const liveTpl=readCaTemplateFromSlot(tplSlot,c,info).value;
      const nextTpl=templateTouched?liveTpl:(liveTpl||pickDefaultTemplateForCa(c,info));
      renderSlot(c,nextTpl,false);
    }catch(err){
      if(reqSeq!==discoverSeq||!dialog.open||caSel.value!==c.id)return;
      if(quiet){
        const btn=tplSlot.querySelector<HTMLButtonElement>('#enroll-refresh-tpls');
        if(btn)btn.disabled=false;
        return;
      }
      const liveTpl=readCaTemplateFromSlot(tplSlot,c,getDiscoveredCa(c.id)).value;
      renderSlot(c,liveTpl,false);
      hint.textContent=manual?`Could not load templates: ${(err as Error).message}`:`${defaultHint(c)} (Could not auto-load templates.)`;
    }
  };

  wireSlot(initialCa);
  syncEnrollHeadsUp(initialCa);
  if(initialCa.has_password)void fetchTemplatesFor(initialCa,false,!!initialInfo);
  caSel.addEventListener('change',()=>{
    const c=labCas()[caSel.value];
    if(!c)return;
    templateTouched=false;
    clearOverride();
    const info=getDiscoveredCa(c.id);
    renderSlot(c,pickDefaultTemplateForCa(c,info),false);
    if(c.has_password)void fetchTemplatesFor(c,false,!!info);
  });
}

type PendingCsrNotice = {kind:'info'|'pending'|'error'; message:string};

function renderPendingCsrNotice(box:HTMLElement,notice:PendingCsrNotice){
  box.hidden=false;
  box.setAttribute('role',notice.kind==='error'?'alert':'status');
  if(notice.kind==='error'){
    box.className='ca-test-box ca-test-error';
    box.innerHTML=`<p class="ca-err-msg">${uiIcon('alert-triangle')} <span>${esc(notice.message)}</span></p>`;
  }else if(notice.kind==='pending'){
    box.className='ca-test-box ca-test-pending';
    box.innerHTML=`<p class="ca-err-msg">${uiIcon('clock')} <span>${esc(notice.message)}</span></p>`;
  }else{
    box.className='ca-test-box';
    box.innerHTML=`<p class="ca-progress">${esc(notice.message)}</p>`;
  }
}

async function checkEnrollmentAction(id:string,returnTo?:CsrReturnTarget,feedbackEl?:HTMLElement|null,triggerBtn?:HTMLButtonElement|null){
  const m=labMaterials()[id];
  if(!m||!isPendingCsr(m)||!m.enrollment_request_id){
    const msg='No pending CA enrollment request found.';
    if(feedbackEl)renderPendingCsrNotice(feedbackEl,{kind:'error',message:msg});
    else toast(msg,true);
    return;
  }
  const ca=m.enrollment_ca_id?labCas()[m.enrollment_ca_id]:undefined;
  if(!ca){
    const msg='Linked CA profile was removed. Re-enroll or import the signed cert manually.';
    if(feedbackEl)renderPendingCsrNotice(feedbackEl,{kind:'error',message:msg});
    else toast(msg,true);
    return;
  }

  if(ca.has_password){
    if(triggerBtn)triggerBtn.disabled=true;
    if(feedbackEl)renderPendingCsrNotice(feedbackEl,{kind:'info',message:`Checking ReqID #${m.enrollment_request_id} at ${ca.label}…`});
    else toast(`Checking ReqID #${m.enrollment_request_id} at ${ca.label}…`);
    try{
      const res=await write(`/radius/materials/${encodeURIComponent(id)}/check-enrollment`,'POST',{},labRevision());
      if(res.status==='ready'){
        const n=res.chain_length??1;
        const warn=typeof res.subject_warning==='string'&&res.subject_warning.trim()?res.subject_warning.trim():'';
        if(warn)enrollmentSubjectWarning={materialId:id,message:warn};
        const msg=warn||`Issued & installed (chain: ${n} ${n===1?'cert':'certs'})`;
        toast(msg,warn?'warn':false);
        if(returnTo)returnToDialog(returnTo,id);
        else {dismissForm();render();}
      }else{
        const msg=`ReqID #${res.enrollment_request_id??m.enrollment_request_id} is still pending CA manager approval.`;
        if(feedbackEl&&feedbackEl.isConnected)renderPendingCsrNotice(feedbackEl,{kind:'pending',message:msg});
        else toast(msg);
      }
    }catch(err){
      const msg=(err as Error).message;
      if(feedbackEl&&feedbackEl.isConnected)renderPendingCsrNotice(feedbackEl,{kind:'error',message:msg});
      else toast(msg,true);
    }finally{
      if(triggerBtn?.isConnected)triggerBtn.disabled=false;
    }
    return;
  }

  form(`Check pending certificate · ${esc(m.label)}`,`<div class="target-strip csr-meta-strip">${pill(`ReqID #${m.enrollment_request_id}`,'amber')}<span>${esc(ca.label)}</span></div>${secretInput('One-shot CA password','password','required maxlength="1024" autocomplete="current-password" placeholder="Required — not stored"')}<p id="check-enroll-hint" class="hint">Password is used once to query AD CS and is never stored.</p>`,async (f,commit)=>{
    const d=data(f);
    const pw=String(d.password??'');
    if(!pw)throw Error('Enter the CA password.');
    const hintEl=f.querySelector<HTMLElement>('#check-enroll-hint')!;
    hintEl.textContent=`Checking ReqID #${m.enrollment_request_id} at ${ca.label}…`;
    let res:any;
    try{
      res=await commit(`/radius/materials/${encodeURIComponent(id)}/check-enrollment`,'POST',{password:pw});
    }catch(err){
      hintEl.textContent='Password is used once to query AD CS and is never stored.';
      throw err;
    }
    if(!res)return;
    if(res.status==='ready'){
      const n=res.chain_length??1;
      const warn=typeof res.subject_warning==='string'&&res.subject_warning.trim()?res.subject_warning.trim():'';
      if(warn){
        enrollmentSubjectWarning={materialId:id,message:warn};
        if(returnTo){
          toast(warn,'warn');
          returnToDialog(returnTo,id);
          return;
        }
        dismissForm();render();toast(warn,'warn');
        return;
      }
      if(returnTo){
        toast(`Issued & installed (chain: ${n} ${n===1?'cert':'certs'})`);
        returnToDialog(returnTo,id);
        return;
      }
      return `Issued & installed (chain: ${n} ${n===1?'cert':'certs'})`;
    }
    const msg=`ReqID #${res.enrollment_request_id??m.enrollment_request_id} is still pending CA manager approval.`;
    toast(msg);
    managePendingCsrDialog(id,returnTo,{kind:'pending',message:msg});
  },'Check & fetch',labRevision(),returnTo?()=>returnToDialog(returnTo,id):dismissForm);
}

function managePendingCsrDialog(id:string,returnTo?:CsrReturnTarget,initialNotice?:PendingCsrNotice){
  hideTooltip();
  const m=labMaterials()[id];
  if(!m||!isPendingCsr(m)){toast('Pending CSR record not found.',true);return;}
  const uses=materialUsage(m.id);
  const usageNote=(uses.templates||uses.copies)?`<p class="hint">Referenced by ${uses.templates} ${uses.templates===1?'template':'templates'} · ${uses.copies} copied source profiles.</p>`:'';
  const pendingApproval=m.enrollment_status==='pending_approval'&&m.enrollment_request_id;
  const linkedCa=m.enrollment_ca_id?labCas()[m.enrollment_ca_id]:undefined;
  const hasCas=values<any>(labCas()).length>0;
  const statusPill=pendingApproval?pill(`Pending CA approval · ReqID #${m.enrollment_request_id}`,'amber'):pill('CSR pending','amber');
  const approvalNote=pendingApproval?`<p class="hint">${linkedCa?`Submitted to <strong>${esc(linkedCa.label)}</strong>${m.enrollment_template?` (${esc(m.enrollment_template)})`:''}. Click Check / Fetch once a CA manager approves ReqID #${esc(m.enrollment_request_id)}.`:`Submitted as ReqID #${esc(m.enrollment_request_id)} (linked CA profile was removed). Import the signed certificate manually or enroll with another CA.`}</p>`:'';
  const checkBtn=(pendingApproval&&linkedCa&&can('security:write'))?`<button type="button" id="csr-manage-check" class="primary btn-with-icon">${uiIcon('refresh-cw')} Check / Fetch cert</button>`:'';
  const enrollBtn=(hasCas&&can('security:write'))?`<button type="button" id="csr-manage-enroll" class="btn-with-icon">${uiIcon('send')} ${pendingApproval?'Re-enroll with CA':'Enroll with CA'}</button>`:'';
  const importCls=checkBtn?'btn-with-icon':'primary btn-with-icon';
  const backLabel=returnTo?(returnTo.kind==='template'?'Back to template':'Back to supplicant'):'Done';
  dialog.innerHTML=`<div class="csr-result-dialog"><div class="dialog-head"><h2>Pending CSR · ${esc(m.label)}</h2><button type="button" class="close" aria-label="Close dialog" data-tooltip="Close dialog">${uiIcon('x')}</button></div><div class="dialog-body"><div class="target-strip csr-meta-strip"><code>${esc(m.csr_subject??'')}</code>${m.key_type?pill(keyTypeLabel(m.key_type)):''}${statusPill}</div>${approvalNote}${usageNote}<div id="csr-manage-feedback" class="ca-test-box" hidden></div><div class="csr-pem-wrap"><textarea class="csr-pem-output" aria-label="CSR PEM" rows="9" readonly spellcheck="false">${esc(m.csr)}</textarea></div><div class="csr-result-actions">${checkBtn}${enrollBtn}<button type="button" class="copy-btn btn-with-icon" data-copy="${esc(m.csr)}" data-copy-label="Copied CSR PEM">${uiIcon('copy')} Copy CSR</button><button type="button" id="csr-manage-download" class="btn-with-icon">${uiIcon('download')} Download .csr</button>${can('security:write')?`<button type="button" id="csr-manage-import" class="${importCls}">${uiIcon('file-check')} Import signed cert</button>`:''}</div></div><footer>${can('security:write')?'<button type="button" id="csr-manage-delete" class="danger footer-danger">Delete</button>':''}<button type="button" class="cancel">${backLabel}</button></footer></div>`;
  const closeAction=()=>{if(returnTo)returnToDialog(returnTo,m.id);else {dismissForm();render();}};
  dialog.querySelector('.close')!.addEventListener('click',closeAction);
  dialog.querySelector('.cancel')!.addEventListener('click',closeAction);
  dialog.oncancel=e=>{e.preventDefault();closeAction();};
  const feedbackEl=dialog.querySelector<HTMLElement>('#csr-manage-feedback')!;
  if(initialNotice)renderPendingCsrNotice(feedbackEl,initialNotice);
  dialog.querySelector('#csr-manage-download')!.addEventListener('click',()=>downloadCsr(m.csr,m.label));
  dialog.querySelector('#csr-manage-import')?.addEventListener('click',()=>importSignedCertDialog(m.id,returnTo));
  const checkBtnEl=dialog.querySelector<HTMLButtonElement>('#csr-manage-check');
  checkBtnEl?.addEventListener('click',()=>{void checkEnrollmentAction(m.id,returnTo,feedbackEl,checkBtnEl);});
  dialog.querySelector('#csr-manage-enroll')?.addEventListener('click',()=>enrollExistingCsrDialog(m.id,returnTo));
  dialog.querySelector('#csr-manage-delete')?.addEventListener('click',()=>openDeleteRadiusRecord('radius-material-delete',m.id));
  if(!dialog.open)dialog.showModal();
}
function generateCsrDialog(endpointId?:string,returnTo?:CsrReturnTarget){
  const allEps=labEndpoints();
  let currentEp=endpointId?allEps[endpointId]:undefined;
  const epList=values(allEps);
  const endpointSeed=(ep?:Endpoint)=>{
    if(!ep)return '';
    for(const s of ep.sources){
      const sup=s.supplicant;
      if(!sup)continue;
      if(sup.method==='tls'&&sup.identity?.trim())return sup.identity.trim();
      if(sup.method==='teap'&&sup.machine_identity?.trim())return sup.machine_identity.trim();
    }
    return ep.name?.trim()||'';
  };
  const isTeapReturn=returnTo?.draft?.method==='teap';
  const isTeapMachineSlot=isTeapReturn&&returnTo?.certField==='machine_client_identity_id';
  const isTeapUserSlot=isTeapReturn&&!isTeapMachineSlot;
  const initialRawSeed=isTeapMachineSlot
    ?(String(returnTo?.draft?.machine_identity??'').trim()||endpointSeed(currentEp))
    :(isTeapUserSlot
      ?String(returnTo?.draft?.username??'').trim()
      :(String(returnTo?.draft?.identity??'').trim()||endpointSeed(currentEp)));
  const initialParsed=parseCsrSeed(initialRawSeed);
  let currentStem=initialParsed.stem;
  const initialProfile:CsrProfileKind=(isTeapUserSlot&&!/^host\//i.test(initialRawSeed)&&(!initialRawSeed||!initialRawSeed.includes('.')))?'user':initialParsed.profile;
  const computeFields=(profile:CsrProfileKind,stem:string,domain:string,ep?:Endpoint)=>{
    const cleanDomain=domain.trim().replace(/^\.+|\.+$/g,'');
    const cleanStem=stem.trim().replace(/^host\//i,'');
    if(profile==='user'){
      const userStem=cleanStem.includes('@')?cleanStem.split('@')[0]:cleanStem;
      const fullUser=userStem&&cleanDomain?`${userStem}@${cleanDomain}`:'';
      return {
        label:(ep?ep.name:(fullUser||userStem)).slice(0,80),
        cn:userStem.slice(0,64),
        dns:'',
        upn:fullUser,
        email:fullUser&&cleanDomain.includes('.')?fullUser:'',
        key_type:'rsa2048',
      };
    }
    const hostStem=cleanStem.includes('@')?cleanStem.split('@')[0]:cleanStem;
    const dnsStem=dnsSafeStem(hostStem);
    const cnBase=cleanDomain?(hostStem?`${dnsStem||hostStem}.${cleanDomain}`:''):hostStem;
    const dnsBase=cleanDomain?(dnsStem?`${dnsStem}.${cleanDomain}`:''):dnsStem;
    return {
      label:(ep?ep.name:cnBase).slice(0,80),
      cn:cnBase.slice(0,64),
      dns:dnsBase,
      upn:'',
      email:'',
      key_type:'rsa2048',
    };
  };

  const cas=values<any>(labCas());
  const hasCas=cas.length>0;
  const initialCa=hasCas?cas[0]:undefined;
  const initialCaInfo=initialCa?getDiscoveredCa(initialCa.id):undefined;
  const caInitialDomain=initialCa?inferDomainForCa(initialCa,initialCaInfo):'';
  const initialDomain=initialParsed.domain||caInitialDomain||readSavedCsrDomain();
  const isStandaloneOrManual=(c:any,info:DiscoveredCaInfo|undefined)=>!c||info?.ca_type==='standalone';
  const presetSelectHtml=(chosen:CsrProfileKind)=>select('CSR preset','csr_profile',opt('machine','Machine (DNS SAN)',chosen==='machine')+opt('user','User (UPN / Email)',chosen==='user')+opt('custom','Custom',chosen==='custom'));
  const caSelectLabel=(c:any)=>isCaRpc(c)?`${c.label} (Native RPC)`:`${c.label} (${c.auth_mode.toUpperCase()} · /certsrv)`;

  let activeProfile:CsrProfileKind=initialProfile;
  let initialTpl='';
  let initialMatchedTpl:DiscoveredCaTemplate|undefined;
  if(initialCa&&!isStandaloneOrManual(initialCa,initialCaInfo)){
    initialTpl=pickDefaultTemplateForCa(initialCa,initialCaInfo,initialProfile);
    initialMatchedTpl=initialCaInfo?.templates.find(t=>t.id===initialTpl);
    if(initialTpl)activeProfile=inferProfileFromTemplate(initialTpl,initialMatchedTpl?.display_name??initialTpl,initialProfile);
  }
  const initialBuildFromAd=initialMatchedTpl?.enrollee_supplies_subject===false;
  const initialHeadsUp=renderSelectedTemplateHeadsUp(initialMatchedTpl,{caUsername:initialCa?.username});
  const initVals=computeFields(activeProfile,currentStem,initialDomain,currentEp);

  const csrCaHint=(c:any,overrideUser?:string)=>overrideUser
    ?`Will enroll as ${overrideUser} using one-shot credentials (never stored). Private key stays local.`
    :(c.has_password
      ?`Will submit CSR to ${c.label} using saved encrypted credentials. Private key stays local.`
      :`Will submit CSR to ${c.label} using a one-shot password (never stored). Private key stays local.`);

  const initialModeHtml=initialCa
    ?(isStandaloneOrManual(initialCa,initialCaInfo)
      ?presetSelectHtml(activeProfile)
      :caTemplateControlHtml(initialCa,initialCaInfo,initialTpl,'csr-ca'))
    :presetSelectHtml(activeProfile);

  const topFieldsHtml=hasCas
    ?`${select('Certificate authority','enroll_ca_id',cas.map(c=>opt(c.id,caSelectLabel(c),c.id===initialCa!.id)).join('')+opt('','Manual CSR (sign offline)',false))}<div id="csr-mode-slot" class="ca-mode-slot">${initialModeHtml}</div><div id="csr-tpl-heads-up" class="ca-trust-wide" ${initialHeadsUp?'':'hidden'}>${initialHeadsUp}</div>${adAccountOverrideHtml('csr',initialBuildFromAd)}<div id="csr-ca-pw-slot" class="ca-trust-wide" ${initialCa!.has_password?'hidden':''}>${secretInput('One-shot CA password','enroll_password','maxlength="1024" autocomplete="current-password" placeholder="Required — not stored"')}</div><p id="csr-enroll-status" class="hint ca-trust-wide">${esc(csrCaHint(initialCa!))}</p><div id="csr-domain-wrap">${input('Domain','csr_domain',initialDomain,'text','placeholder="corp.example"')}</div>${select('Endpoint','endpoint_id',opt('','None',!currentEp)+epList.map(item=>opt(item.id,item.name,item.id===currentEp?.id)).join(''))}${input('Label','label',initVals.label,'text','required maxlength="80" placeholder="e.g. workstation-01"')}${input('Common Name','common_name',initVals.cn,'text','required maxlength="64" placeholder="e.g. workstation-01.corp.example"')}${select('Key type','key_type',opt('rsa2048','RSA 2048',true)+opt('rsa3072','RSA 3072')+opt('ec256','ECDSA P-256'))}${input('DNS SANs','dns_names',initVals.dns,'text','placeholder="workstation-01.corp.example"')}${input('UPN','upn',initVals.upn,'text','placeholder="alice@corp.example"')}${input('Email SAN','email',initVals.email,'email','placeholder="alice@corp.example"')}`
    :`<div id="csr-mode-slot" class="ca-mode-slot">${initialModeHtml}</div><div id="csr-domain-wrap">${input('Domain','csr_domain',initialDomain,'text','placeholder="corp.example"')}</div>${input('Label','label',initVals.label,'text','required maxlength="80" placeholder="e.g. workstation-01"')}${input('Common Name','common_name',initVals.cn,'text','required maxlength="64" placeholder="e.g. workstation-01.corp.example"')}${select('Key type','key_type',opt('rsa2048','RSA 2048',true)+opt('rsa3072','RSA 3072')+opt('ec256','ECDSA P-256'))}${select('Endpoint','endpoint_id',opt('','None',!currentEp)+epList.map(item=>opt(item.id,item.name,item.id===currentEp?.id)).join(''))}${input('DNS SANs','dns_names',initVals.dns,'text','placeholder="workstation-01.corp.example"')}${input('UPN','upn',initVals.upn,'text','placeholder="alice@corp.example"')}${input('Email SAN','email',initVals.email,'email','placeholder="alice@corp.example"')}`;

  form(currentEp?`Generate CSR · ${esc(currentEp.name)}`:'Generate CSR',`<div class="form-grid">${topFieldsHtml}</div><details class="csr-subject-drawer"><summary>Subject attributes <span class="badge-tag">O / OU / C / DN</span></summary><div class="form-grid">${input('Organization','organization','','text','maxlength="64"')}${input('Organizational Unit','organizational_unit','','text','maxlength="64"')}${input('Country','country','','text','maxlength="2" placeholder="US"')}${input('Subject DN (optional override)','subject_dn','','text','maxlength="512" placeholder="Auto from AD (or CN=user,CN=Users,DC=corp,DC=example)"')}</div></details>`,async (f,commit)=>{
    const d=data(f);
    const body:any={
      label:String(d.label).trim(),
      common_name:String(d.common_name).trim(),
      key_type:d.key_type,
    };
    if(String(d.dns_names??'').trim())body.dns_names=String(d.dns_names).trim();
    if(String(d.upn??'').trim())body.upn=String(d.upn).trim();
    if(String(d.email??'').trim())body.email=String(d.email).trim();
    if(String(d.organization??'').trim())body.organization=String(d.organization).trim();
    if(String(d.organizational_unit??'').trim())body.organizational_unit=String(d.organizational_unit).trim();
    if(String(d.country??'').trim())body.country=String(d.country).trim();
    if(String(d.subject_dn??'').trim())body.subject_dn=String(d.subject_dn).trim();
    if(String(d.endpoint_id??'').trim())body.endpoint_id=String(d.endpoint_id).trim();
    const saveDomain=()=>{
      const profileVal=f.querySelector<HTMLSelectElement>('[name=csr_profile]')?.value;
      const explicitDomain=profileVal!=='custom'?String(d.csr_domain??'').trim():'';
      const upnDomain=body.upn&&body.upn.includes('@')?body.upn.split('@')[1]:'';
      const emailDomain=body.email&&body.email.includes('@')?body.email.split('@')[1]:'';
      const firstDns=body.dns_names?String(body.dns_names).split(/[\s,;]+/)[0]:'';
      const dnsDomain=firstDns.includes('.')?firstDns.slice(firstDns.indexOf('.')+1):'';
      const cnDomain=body.common_name.includes('.')?body.common_name.slice(body.common_name.indexOf('.')+1):'';
      const inferred=explicitDomain||upnDomain||emailDomain||dnsDomain||cnDomain;
      if(inferred)writeSavedCsrDomain(inferred);
    };
    const chosenCaId=String(d.enroll_ca_id??'').trim();
    if(chosenCaId){
      const chosenCa=labCas()[chosenCaId];
      if(!chosenCa)throw Error('Selected certificate authority no longer exists.');
      const useOverride=!!d.use_override_account;
      const overrideUser=useOverride?String(d.override_username??'').trim():'';
      const overridePw=useOverride?String(d.override_password??''):'';
      if(useOverride){
        if(!overrideUser)throw Error('Enter the AD username to enroll as.');
        if(!overridePw)throw Error('Enter the password for this AD account.');
      }
      const pw=useOverride?overridePw:String(d.enroll_password??'');
      if(!useOverride&&!chosenCa.has_password&&!pw)throw Error('Enter the one-shot CA password.');
      const info=getDiscoveredCa(chosenCaId);
      const slotEl=f.querySelector<HTMLElement>('#csr-mode-slot');
      const tpl=readCaTemplateFromSlot(slotEl,chosenCa,info).value;
      if(info?.ca_type==='enterprise'&&!tpl)throw Error('Select or enter a certificate template (required for Enterprise AD CS).');
      body.ca_id=chosenCaId;
      if(tpl)body.template=tpl;
      if(overrideUser)body.username=overrideUser;
      if(pw)body.password=pw;
      const statusEl=f.querySelector<HTMLElement>('#csr-enroll-status');
      if(statusEl){statusEl.hidden=false;statusEl.textContent=isCaRpc(chosenCa)?'Generating key & enrolling via AD CS Native RPC…':'Generating key & enrolling with AD CS /certsrv…';}
      let enrolled:any;
      try{
        enrolled=await commit('/radius/materials/enroll','POST',body);
      }catch(err){
        if(statusEl){statusEl.hidden=false;statusEl.textContent=csrCaHint(chosenCa,overrideUser||undefined);}
        throw err;
      }
      if(!enrolled)return;
      saveDomain();
      if(enrolled.status==='ready'){
        const n=enrolled.chain_length??1;
        const warn=typeof enrolled.subject_warning==='string'&&enrolled.subject_warning.trim()?enrolled.subject_warning.trim():'';
        if(warn){
          enrollmentSubjectWarning={materialId:enrolled.id,message:warn};
          if(returnTo){
            toast(warn,'warn');
            returnToDialog(returnTo,enrolled.id);
            return;
          }
          dismissForm();render();toast(warn,'warn');
          return;
        }
        const msg=`Issued & installed (chain: ${n} ${n===1?'cert':'certs'})`;
        if(returnTo){
          toast(msg);
          returnToDialog(returnTo,enrolled.id);
          return;
        }
        return msg;
      }
      const msg=`Request submitted · Pending CA manager approval (ReqID #${enrolled.enrollment_request_id}).`;
      toast(msg);
      managePendingCsrDialog(enrolled.id,returnTo,{kind:'pending',message:msg});
      return;
    }
    const created=await commit('/radius/materials/csr','POST',body);
    if(created){
      saveDomain();
      toast('CSR generated');
      showCsrResultDialog(created,returnTo);
    }
  },hasCas?'Generate & enroll':'Generate CSR',labRevision(),returnTo?()=>returnToDialog(returnTo):dismissForm);

  const f=dialog.querySelector('form')!;
  const enrollCaSel=f.querySelector<HTMLSelectElement>('[name=enroll_ca_id]');
  const modeSlot=f.querySelector<HTMLElement>('#csr-mode-slot')!;
  const csrHeadsUp=f.querySelector<HTMLElement>('#csr-tpl-heads-up');
  const csrOverrideWrap=f.querySelector<HTMLElement>('#csr-override-wrap');
  const csrOverrideCheck=f.querySelector<HTMLInputElement>('#csr-override-check');
  const csrOverrideFields=f.querySelector<HTMLElement>('#csr-override-fields');
  const csrOverrideUserInp=f.querySelector<HTMLInputElement>('[name=override_username]');
  const csrOverridePwInp=f.querySelector<HTMLInputElement>('[name=override_password]');
  const csrPwSlot=f.querySelector<HTMLElement>('#csr-ca-pw-slot');
  const csrEnrollStatus=f.querySelector<HTMLElement>('#csr-enroll-status');
  const csrSubmitBtn=dialog.querySelector<HTMLButtonElement>('button[type=submit]');
  const domainWrap=f.querySelector<HTMLElement>('#csr-domain-wrap')!;
  const domainInp=f.querySelector<HTMLInputElement>('[name=csr_domain]')!;
  const epSel=f.querySelector<HTMLSelectElement>('[name=endpoint_id]');
  const labelInp=f.querySelector<HTMLInputElement>('[name=label]')!;
  const cnInp=f.querySelector<HTMLInputElement>('[name=common_name]')!;
  const keyTypeSel=f.querySelector<HTMLSelectElement>('[name=key_type]')!;
  const dnsInp=f.querySelector<HTMLInputElement>('[name=dns_names]')!;
  const upnInp=f.querySelector<HTMLInputElement>('[name=upn]')!;
  const emailInp=f.querySelector<HTMLInputElement>('[name=email]')!;

  const dirty={label:false,cn:false,dns:false,upn:false,email:false,key_type:false,profile:false,template:false,domain:false};
  let discoverSeq=0;

  const clearCsrOverride=()=>{
    if(csrOverrideCheck)csrOverrideCheck.checked=false;
    if(csrOverrideFields)csrOverrideFields.hidden=true;
    if(csrOverrideUserInp)csrOverrideUserInp.value='';
    if(csrOverridePwInp)csrOverridePwInp.value='';
  };

  const getCurrentCa=()=>enrollCaSel?.value?labCas()[enrollCaSel.value]:undefined;
  const effectiveProfile=():CsrProfileKind=>{
    const pSel=modeSlot.querySelector<HTMLSelectElement>('[name=csr_profile]');
    if(pSel)return pSel.value as CsrProfileKind;
    return activeProfile;
  };
  const applyPreset=(skipField?:string)=>{
    const profile=effectiveProfile();
    domainWrap.hidden=profile==='custom';
    if(profile==='custom')return;
    const vals=computeFields(profile,currentStem,domainInp.value,currentEp);
    if(skipField!=='label'&&!dirty.label)labelInp.value=vals.label;
    if(skipField!=='cn'&&!dirty.cn)cnInp.value=vals.cn;
    if(skipField!=='dns'&&!dirty.dns)dnsInp.value=vals.dns;
    if(skipField!=='upn'&&!dirty.upn)upnInp.value=vals.upn;
    if(skipField!=='email'&&!dirty.email)emailInp.value=vals.email;
    if(skipField!=='key_type'&&!dirty.key_type)keyTypeSel.value=vals.key_type;
  };
  const applyCaDomainAutofill=(c:any,info?:DiscoveredCaInfo)=>{
    if(dirty.domain)return;
    const nextDomain=inferDomainForCa(c,info);
    if(nextDomain&&nextDomain!==domainInp.value.trim()){
      domainInp.value=nextDomain;
    }
  };
  const syncTemplateHeadsUp=(c?:any)=>{
    if(!csrHeadsUp)return;
    const activeCa=c??getCurrentCa();
    if(!activeCa){
      csrHeadsUp.innerHTML='';csrHeadsUp.hidden=true;
      if(csrOverrideWrap){clearCsrOverride();csrOverrideWrap.hidden=true;}
      return;
    }
    const info=getDiscoveredCa(activeCa.id);
    const {template}=readCaTemplateFromSlot(modeSlot,activeCa,info);
    const isBuildFromAd=template?.enrollee_supplies_subject===false;
    if(csrOverrideWrap&&csrOverrideCheck&&csrOverrideFields){
      if(!isBuildFromAd&&csrOverrideCheck.checked)clearCsrOverride();
      csrOverrideWrap.hidden=!isBuildFromAd;
      csrOverrideFields.hidden=!isBuildFromAd||!csrOverrideCheck.checked;
    }
    const overrideUser=csrOverrideCheck?.checked?(csrOverrideUserInp?.value.trim()??''):'';
    if(csrPwSlot)csrPwSlot.hidden=!!activeCa.has_password||!!csrOverrideCheck?.checked;
    const warningHtml=renderSelectedTemplateHeadsUp(template,{overrideAccount:!!overrideUser,caUsername:activeCa.username});
    csrHeadsUp.innerHTML=warningHtml;
    csrHeadsUp.hidden=!warningHtml;
    if(csrEnrollStatus&&!csrEnrollStatus.hidden){
      csrEnrollStatus.textContent=csrCaHint(activeCa,overrideUser||undefined);
    }
  };

  csrOverrideCheck?.addEventListener('change',()=>{
    const c=getCurrentCa();
    if(csrOverrideCheck.checked){
      if(csrOverrideFields)csrOverrideFields.hidden=false;
      if(csrOverrideUserInp&&!csrOverrideUserInp.value.trim()){
        const upnVal=upnInp.value.trim();
        const cnVal=cnInp.value.trim();
        const domVal=domainInp.value.trim().replace(/^\.+|\.+$/g,'');
        const suggested=upnVal||(cnVal&&(cnVal.includes('@')||cnVal.includes('\\'))?cnVal:(cnVal&&domVal&&!cnVal.includes('.')?`${cnVal}@${domVal}`:cnVal));
        if(suggested)csrOverrideUserInp.value=suggested;
      }
      csrOverrideUserInp?.focus();
    }else{
      clearCsrOverride();
    }
    if(c)syncTemplateHeadsUp(c);
  });
  csrOverrideUserInp?.addEventListener('input',()=>{
    const c=getCurrentCa();
    if(c)syncTemplateHeadsUp(c);
  });

  const wireModeSlot=()=>{
    const pSel=modeSlot.querySelector<HTMLSelectElement>('[name=csr_profile]');
    if(pSel){
      pSel.addEventListener('change',()=>{
        dirty.profile=true;
        activeProfile=pSel.value as CsrProfileKind;
        applyPreset();
      });
    }
    const tplSel=modeSlot.querySelector<HTMLSelectElement>('[name=template_select]');
    const tplCustom=modeSlot.querySelector<HTMLInputElement>('[name=template_custom]');
    const syncFromTemplate=()=>{
      const c=getCurrentCa();
      const info=c?getDiscoveredCa(c.id):undefined;
      const {value,displayName}=readCaTemplateFromSlot(modeSlot,c,info);
      const inferred=inferProfileFromTemplate(value,displayName,initialProfile);
      activeProfile=inferred;
      syncTemplateHeadsUp(c);
      applyPreset();
    };
    tplSel?.addEventListener('change',()=>{
      dirty.template=true;
      if(tplCustom){
        tplCustom.hidden=tplSel.value!=='__custom__';
        if(!tplCustom.hidden)tplCustom.focus();
      }
      syncFromTemplate();
    });
    tplCustom?.addEventListener('input',()=>{
      dirty.template=true;
      syncFromTemplate();
    });
    modeSlot.querySelector<HTMLButtonElement>('#csr-ca-refresh-tpls')?.addEventListener('click',()=>{
      const c=getCurrentCa();
      if(c)void discoverTemplatesFor(c,true,false);
    });
  };

  const renderModeForCa=(c:any,preferredTpl?:string,loading=false)=>{
    const info=c?getDiscoveredCa(c.id):undefined;
    if(isStandaloneOrManual(c,info)){
      modeSlot.innerHTML=presetSelectHtml(activeProfile);
      domainWrap.hidden=activeProfile==='custom';
      if(csrHeadsUp){csrHeadsUp.innerHTML='';csrHeadsUp.hidden=true;}
    }else{
      const tpl=preferredTpl!==undefined?preferredTpl:pickDefaultTemplateForCa(c,info,activeProfile==='custom'?initialProfile:activeProfile);
      modeSlot.innerHTML=caTemplateControlHtml(c,info,tpl,'csr-ca',{loading});
      const matched=info?.templates.find(t=>t.id===tpl);
      if(tpl)activeProfile=inferProfileFromTemplate(tpl,matched?.display_name??tpl,initialProfile);
      domainWrap.hidden=false;
    }
    wireModeSlot();
    syncTemplateHeadsUp(c);
  };

  const discoverTemplatesFor=async(c:any,manual:boolean,quiet=false)=>{
    if(!c?.has_password)return;
    const reqSeq=++discoverSeq;
    const prevInfo=getDiscoveredCa(c.id);
    if(!quiet){
      const prevTpl=readCaTemplateFromSlot(modeSlot,c,prevInfo).value;
      renderModeForCa(c,prevTpl,true);
      if(csrEnrollStatus){csrEnrollStatus.hidden=false;csrEnrollStatus.textContent=`Loading templates from ${c.label}…`;}
    }else{
      const btn=modeSlot.querySelector<HTMLButtonElement>('#csr-ca-refresh-tpls');
      if(btn)btn.disabled=true;
    }
    try{
      const res=await api('/radius/cas/test','POST',{ca_id:c.id});
      if(reqSeq!==discoverSeq||!dialog.open||enrollCaSel?.value!==c.id)return;
      const info=discoveryFromApiResponse(res);
      setDiscoveredCa(c.id,info);
      const fallbackTpl=pickDefaultTemplateForCa(c,info,activeProfile==='custom'?initialProfile:activeProfile);
      if(quiet&&updateSelectTemplateOptionsInPlace(modeSlot,info,fallbackTpl,dirty.template)){
        const btn=modeSlot.querySelector<HTMLButtonElement>('#csr-ca-refresh-tpls');
        if(btn)btn.disabled=false;
        applyCaDomainAutofill(c,info);
        syncTemplateHeadsUp(c);
        return;
      }
      const liveTpl=readCaTemplateFromSlot(modeSlot,c,info).value;
      const nextTpl=dirty.template?liveTpl:(liveTpl||fallbackTpl);
      renderModeForCa(c,nextTpl,false);
      applyCaDomainAutofill(c,info);
      applyPreset();
    }catch(err){
      if(reqSeq!==discoverSeq||!dialog.open||enrollCaSel?.value!==c.id)return;
      if(quiet){
        const btn=modeSlot.querySelector<HTMLButtonElement>('#csr-ca-refresh-tpls');
        if(btn)btn.disabled=false;
        return;
      }
      const liveTpl=readCaTemplateFromSlot(modeSlot,c,getDiscoveredCa(c.id)).value;
      renderModeForCa(c,liveTpl,false);
      if(csrEnrollStatus){
        csrEnrollStatus.hidden=false;
        csrEnrollStatus.textContent=manual?`Could not load templates: ${(err as Error).message}`:`${csrCaHint(c)} (Could not auto-load templates.)`;
      }
    }
  };

  wireModeSlot();
  syncTemplateHeadsUp(initialCa);
  if(initialCa&&initialCa.has_password){
    void discoverTemplatesFor(initialCa,false,!!initialCaInfo);
  }

  enrollCaSel?.addEventListener('change',()=>{
    const cid=enrollCaSel.value;
    const c=cid?labCas()[cid]:undefined;
    dirty.template=false;
    clearCsrOverride();
    if(!c){
      renderModeForCa(undefined);
      if(csrPwSlot)csrPwSlot.hidden=true;
      if(csrEnrollStatus)csrEnrollStatus.hidden=true;
      if(csrSubmitBtn)csrSubmitBtn.textContent='Generate CSR';
      applyPreset();
      return;
    }
    const info=getDiscoveredCa(c.id);
    if(csrEnrollStatus)csrEnrollStatus.hidden=false;
    renderModeForCa(c);
    applyCaDomainAutofill(c,info);
    if(csrSubmitBtn)csrSubmitBtn.textContent='Generate & enroll';
    applyPreset();
    if(c.has_password)void discoverTemplatesFor(c,false,!!info);
  });

  domainInp.addEventListener('input',()=>{
    dirty.domain=true;
    if(effectiveProfile()!=='custom')applyPreset();
  });
  cnInp.addEventListener('input',()=>{
    const profile=effectiveProfile();
    if(profile==='custom'){dirty.cn=true;return;}
    const v=cnInp.value.trim();
    if(profile==='machine'){
      const stripped=v.replace(/^host\//i,'');
      const dot=stripped.indexOf('.');
      if(dot>0){
        currentStem=stripped.slice(0,dot);
        domainInp.value=stripped.slice(dot+1);
        dirty.domain=true;
      }else{
        currentStem=stripped;
      }
      applyPreset('cn');
    }else{
      const at=v.indexOf('@');
      if(at>0){
        currentStem=v.slice(0,at);
        if(v.slice(at+1)){domainInp.value=v.slice(at+1);dirty.domain=true;}
      }else{
        currentStem=v;
      }
      applyPreset('cn');
    }
  });
  dnsInp.addEventListener('input',()=>{
    if(effectiveProfile()==='machine'){
      const raw=dnsInp.value.trim();
      const multi=/[\s,;]+/.test(raw);
      const dot=raw.indexOf('.');
      if(!multi&&dot>0){
        const h=raw.slice(0,dot),dom=raw.slice(dot+1);
        const curDnsStem=dnsSafeStem(currentStem);
        if(!curDnsStem||h.toLowerCase()===curDnsStem.toLowerCase()){
          if(!currentStem)currentStem=h;
          domainInp.value=dom;
          dirty.domain=true;
          dirty.dns=false;
          applyPreset('dns');
          return;
        }
      }
    }
    dirty.dns=true;
  });
  upnInp.addEventListener('input',()=>{
    if(effectiveProfile()==='user'){
      const raw=upnInp.value.trim();
      const at=raw.indexOf('@');
      if(at>0){
        const u=raw.slice(0,at),dom=raw.slice(at+1);
        if(!currentStem||u.toLowerCase()===currentStem.toLowerCase()){
          if(!currentStem)currentStem=u;
          domainInp.value=dom;
          dirty.domain=true;
          dirty.upn=false;
          applyPreset('upn');
          return;
        }
      }
    }
    dirty.upn=true;
  });
  emailInp.addEventListener('input',()=>{
    if(effectiveProfile()==='user'){
      const raw=emailInp.value.trim();
      const at=raw.indexOf('@');
      if(at>0){
        const u=raw.slice(0,at),dom=raw.slice(at+1);
        if(!currentStem||u.toLowerCase()===currentStem.toLowerCase()){
          if(!currentStem)currentStem=u;
          domainInp.value=dom;
          dirty.domain=true;
          dirty.email=false;
          applyPreset('email');
          return;
        }
      }
    }
    dirty.email=true;
  });
  labelInp.addEventListener('input',()=>{dirty.label=true;});
  keyTypeSel.addEventListener('change',()=>{dirty.key_type=true;});
  epSel?.addEventListener('change',()=>{
    currentEp=epSel.value?labEndpoints()[epSel.value]:undefined;
    if(currentEp){
      const parsed=parseCsrSeed(endpointSeed(currentEp));
      currentStem=parsed.stem;
      if(parsed.domain)domainInp.value=parsed.domain;
      const pSel=modeSlot.querySelector<HTMLSelectElement>('[name=csr_profile]');
      if(pSel){
        if(!dirty.profile&&pSel.value!=='custom'){
          pSel.value=parsed.profile;
          activeProfile=parsed.profile;
          domainWrap.hidden=false;
        }
      }else{
        const c=getCurrentCa();
        const info=c?getDiscoveredCa(c.id):undefined;
        if(c&&!dirty.template&&!c.default_template&&info?.ca_type==='enterprise'&&info.templates.length){
          const best=pickDefaultTemplateForCa(c,info,parsed.profile);
          renderModeForCa(c,best,false);
        }else if(!dirty.template){
          activeProfile=parsed.profile;
        }
      }
    }
    applyPreset();
  });
}
function importSignedCertDialog(id:string,returnTo?:CsrReturnTarget){
  const m=labMaterials()[id];
  if(!m){toast('Certificate record not found.',true);return;}
  const metaStrip=(m.csr_subject||m.key_type)?`<div class="target-strip csr-meta-strip"><code>${esc(m.csr_subject??'')}</code>${m.key_type?pill(keyTypeLabel(m.key_type)):''}</div>`:'';
  form(`Import signed certificate · ${esc(m.label)}`,`${metaStrip}<div class="pem-input" data-pem="signed_cert"><div class="pem-head"><span class="pem-title">Signed certificate / chain <span class="badge-tag">PEM / DER / P7B · ≤256 KiB</span></span><select name="signed_cert_input" class="pem-mode" aria-label="Signed certificate source">${opt('file','Upload file',true)+opt('paste','Paste PEM')}</select></div><div data-file><input name="signed_cert_file" type="file" aria-label="Signed certificate file" accept=".pem,.crt,.cer,.der,.p7b,application/x-pem-file,application/pkix-cert,application/x-pkcs7-certificates,application/x-x509-ca-cert,text/plain"></div><div data-paste hidden><textarea name="signed_cert" aria-label="Signed certificate PEM" rows="6" maxlength="262144" placeholder="-----BEGIN CERTIFICATE----- or -----BEGIN PKCS7-----" spellcheck="false" autocomplete="off"></textarea></div></div>`,async (f,commit)=>{
    const mode=f.querySelector<HTMLSelectElement>('[name=signed_cert_input]')!.value;
    let payload:{certificate?:string;certificate_der?:string};
    if(mode==='paste'){
      const value=(f.elements.namedItem('signed_cert') as HTMLTextAreaElement).value;
      if(!value.trim())throw Error('Paste a signed PEM certificate.');
      if(new TextEncoder().encode(value).length>262144)throw Error('Certificate exceeds its 256 KiB limit.');
      payload={certificate:value};
    }else{
      const file=(f.elements.namedItem('signed_cert_file') as HTMLInputElement).files?.[0];
      if(!file)throw Error('Choose a signed certificate file (.pem, .crt, .cer, or .der).');
      payload=await signedCertPayload(file);
    }
    const result=await commit(`/radius/materials/${encodeURIComponent(id)}/certificate`,'POST',payload);
    if(result&&returnTo){
      toast('Signed certificate imported');
      returnToDialog(returnTo,id);
      return;
    }
    return 'Signed certificate imported';
  },'Import certificate',labRevision(),returnTo?()=>returnToDialog(returnTo,id):dismissForm);
  const f=dialog.querySelector('form')!;
  const group=f.querySelector<HTMLElement>('.pem-input')!;
  const mode=group.querySelector<HTMLSelectElement>('select')!;
  mode.addEventListener('change',()=>{group.querySelector<HTMLElement>('[data-file]')!.hidden=mode.value!=='file';group.querySelector<HTMLElement>('[data-paste]')!.hidden=mode.value!=='paste';});
}

function teapModeFromProfile(profile:any):'user'|'machine'|'chained'{
  if(profile?.teap_mode==='user'||profile?.teap_mode==='machine'||profile?.teap_mode==='chained')return profile.teap_mode;
  if(profile?.machine_method&&profile?.inner_method)return 'chained';
  if(profile?.machine_method&&!profile?.inner_method)return 'machine';
  return 'user';
}
function supplicantCsrBar(endpointId:string|undefined,certField:'client_identity_id'|'machine_client_identity_id',heading:string){
  if(!can('security:write'))return '';
  const pendingCsrs=values<any>(labMaterials()).filter(m=>isPendingCsr(m));
  const matchingPending=endpointId?pendingCsrs.filter(m=>m.endpoint_id===endpointId):pendingCsrs;
  const visiblePending=matchingPending.length?matchingPending:pendingCsrs;
  return `<div class="supplicant-csr-bar"><div class="supplicant-csr-head"><span>${esc(heading)}</span><button type="button" class="icon-btn icon-btn-sm icon-btn-labeled csr-inline-generate" data-csr-endpoint="${esc(endpointId??'')}" data-csr-field="${certField}" aria-label="Generate CSR" data-tooltip="Generate new CSR & private key">${uiIcon('key')}<span>CSR</span></button></div>${visiblePending.length?`<div class="supplicant-pending-list">${visiblePending.map(m=>`<div class="supplicant-pending-row"><div class="supplicant-pending-info"><div><b>${esc(m.label)}</b> ${pill('CSR pending','amber')}</div><small>${esc(csrMetaSummary(m))}</small></div><div class="row-buttons"><button type="button" class="icon-btn icon-btn-sm copy-btn" data-copy="${esc(m.csr)}" data-copy-label="Copied CSR PEM" aria-label="Copy CSR" data-tooltip="Copy CSR PEM">${uiIcon('copy')}</button><button type="button" class="icon-btn icon-btn-sm" data-download-csr="${esc(m.id)}" aria-label="Download .csr" data-tooltip="Download .csr">${uiIcon('download')}</button><button type="button" class="icon-btn icon-btn-sm icon-btn-primary csr-inline-import" data-material-id="${esc(m.id)}" data-csr-field="${certField}" aria-label="Import signed cert" data-tooltip="Import signed certificate">${uiIcon('file-check')}</button></div></div>`).join('')}</div>`:''}</div>`;
}
function supplicantFields(profile:any,method:string,endpointId?:string){
  if(method==='none')return '';
  const mats=labMaterials();
  const caCerts=values<any>(mats).filter(m=>m.kind==='ca');
  const signedClients=values<any>(mats).filter(m=>isSignedClientCert(m));
  const pendingCsrs=values<any>(mats).filter(m=>isPendingCsr(m));
  const buildClientOptions=(selectedId?:string|null)=>opt('','None (attach later)',!selectedId)
    + signedClients.map(m=>opt(m.id,m.label,m.id===selectedId)).join('')
    + pendingCsrs.map(m=>opt(m.id,`${m.label} (CSR pending)`,m.id===selectedId)).join('');
  const noCaHint=!caCerts.length?'<p class="hint">Add a CA trust certificate on Certificates → Trusted CA certificates first.</p>':'';
  const trustSelect=select('CA trust certificate','trust_id',opt('','Select a CA certificate',!profile?.trust_id)+caCerts.map(m=>opt(m.id,m.label,m.id===profile?.trust_id)).join(''));
  const serverNameInput=input('Expected server DNS name','server_name',profile?.server_name??'','text','placeholder="radius.example.com (blank = CA only)"');

  if(method==='tls'){
    return `<div class="form-grid">${select('Client certificate','client_identity_id',buildClientOptions(profile?.client_identity_id))}${input('EAP identity','identity',profile?.identity??'','text','required')}${trustSelect}${serverNameInput}</div>${supplicantCsrBar(endpointId,'client_identity_id','Client CSR')}${noCaHint}`;
  }
  if(method==='peap'){
    return `<div class="form-grid">${input('Outer identity','identity',profile?.identity??'','text','required')}${trustSelect}${serverNameInput}${input('Inner username','username',profile?.username??'','text','required')}${input('Password','password',profile?.password??'','password',profile?.has_password?'placeholder="Leave blank to keep saved"':'required')}</div>${noCaHint}`;
  }
  if(method==='ttls'){
    const inner=profile?.inner_method??'pap';
    return `<div class="form-grid">${input('Outer identity','identity',profile?.identity??'','text','required')}${trustSelect}${serverNameInput}${select('Inner method','inner_method',opt('pap','PAP',inner==='pap')+opt('mschapv2','MSCHAPv2',inner==='mschapv2')+opt('eap-mschapv2','EAP-MSCHAPv2',inner==='eap-mschapv2'))}${input('Inner username','username',profile?.username??'','text','required')}${input('Password','password',profile?.password??'','password',profile?.has_password?'placeholder="Leave blank to keep saved"':'required')}</div>${noCaHint}`;
  }
  // EAP-TEAP (RFC 7170): single User, single Machine, or Chained Machine + User.
  const teapMode=teapModeFromProfile(profile);
  const hasMachine=teapMode==='machine'||teapMode==='chained';
  const hasUser=teapMode==='user'||teapMode==='chained';
  const machMethod=(profile?.machine_method==='mschapv2'?'mschapv2':'tls');
  const userMethod=(profile?.inner_method==='mschapv2'?'mschapv2':'tls');
  const machineSection=hasMachine?`<fieldset class="form-section"><legend>Machine authentication</legend><div class="form-grid">${select('Machine method','machine_method',opt('tls','EAP-TLS',machMethod==='tls')+opt('mschapv2','EAP-MSCHAPv2',machMethod==='mschapv2'))}${machMethod==='tls'?`${select('Machine client certificate','machine_client_identity_id',buildClientOptions(profile?.machine_client_identity_id))}${input('Machine identity','machine_identity',profile?.machine_identity??'','text','required placeholder="e.g. host/workstation-01.corp.example"')}`:`${input('Machine identity','machine_identity',profile?.machine_identity??'','text','required placeholder="e.g. host/workstation-01.corp.example"')}${input('Machine password','machine_password',profile?.machine_password??'','password',profile?.has_machine_password?'placeholder="Leave blank to keep saved"':'required')}`}</div>${machMethod==='tls'?supplicantCsrBar(endpointId,'machine_client_identity_id','Machine client CSR'):''}</fieldset>`:'';
  const userSection=hasUser?`<fieldset class="form-section"><legend>${teapMode==='chained'?'User authentication':'Inner authentication'}</legend><div class="form-grid">${select('Inner method','inner_method',opt('tls','EAP-TLS',userMethod==='tls')+opt('mschapv2','EAP-MSCHAPv2',userMethod==='mschapv2'))}${userMethod==='tls'?`${select('Client certificate','client_identity_id',buildClientOptions(profile?.client_identity_id))}${input('Inner identity','username',profile?.username??'','text','placeholder="Blank = same as outer identity"')}`:`${input('Inner username','username',profile?.username??'','text','required')}${input('Password','password',profile?.password??'','password',profile?.has_password?'placeholder="Leave blank to keep saved"':'required')}`}</div>${userMethod==='tls'?supplicantCsrBar(endpointId,'client_identity_id','Client CSR'):''}</fieldset>`:'';
  const compatToggle=teapMode==='chained'?`<div class="checks">${check('FreeRADIUS 3.2.x compound-MAC compatibility','teap_compat_freeradius',!!profile?.teap_compat_freeradius)}</div>`:'';
  return `<div class="form-grid">${input('Outer identity','identity',profile?.identity??'','text','required placeholder="e.g. anonymous@corp.example"')}${trustSelect}${serverNameInput}${select('TEAP authentication','teap_mode',opt('user','User only',teapMode==='user')+opt('machine','Machine only',teapMode==='machine')+opt('chained','Chained (Machine + User)',teapMode==='chained'))}</div>${machineSection}${userSection}${compatToggle}${noCaHint}`;
}
function profileData(f:HTMLFormElement){
  const d=data(f);
  const serverName=String(d.server_name??'').trim();
  const clientId=String(d.client_identity_id??'').trim();
  if(d.method==='tls'){
    return {method:'tls',identity:d.identity,trust_id:d.trust_id,server_name:serverName||null,client_identity_id:clientId||null};
  }
  if(d.method==='ttls'){
    return {method:'ttls',identity:d.identity,trust_id:d.trust_id,server_name:serverName||null,inner_method:String(d.inner_method||'pap'),username:d.username,password:d.password};
  }
  if(d.method==='teap'){
    const teapMode=String(d.teap_mode||'user');
    const hasUser=teapMode==='user'||teapMode==='chained';
    const hasMachine=teapMode==='machine'||teapMode==='chained';
    const innerMethod=hasUser?String(d.inner_method||'tls'):null;
    const machineMethod=hasMachine?String(d.machine_method||'tls'):null;
    const machineClientId=String(d.machine_client_identity_id??'').trim();
    return {
      method:'teap',
      identity:d.identity,
      trust_id:d.trust_id,
      server_name:serverName||null,
      inner_method:innerMethod,
      username:hasUser?String(d.username??''):'',
      password:innerMethod==='mschapv2'?String(d.password??''):null,
      client_identity_id:innerMethod==='tls'?(clientId||null):null,
      machine_method:machineMethod,
      machine_identity:hasMachine?String(d.machine_identity??''):'',
      machine_password:machineMethod==='mschapv2'?String(d.machine_password??''):null,
      machine_client_identity_id:machineMethod==='tls'?(machineClientId||null):null,
      teap_compat_freeradius:teapMode==='chained'&&!!d.teap_compat_freeradius,
    };
  }
  return {method:d.method,identity:d.identity,trust_id:d.trust_id,server_name:serverName||null,username:d.username,password:d.password};
}
function supplicantTypeOptions(selected:string,includeNone=false){
  return (includeNone?opt('none','No supplicant',selected==='none'):'')
    + opt('tls','EAP-TLS',selected==='tls')
    + opt('peap','PEAP-MSCHAPv2',selected==='peap')
    + opt('ttls','EAP-TTLS',selected==='ttls')
    + opt('teap','EAP-TEAP',selected==='teap');
}
function wireProfileFields(profile:any,endpointId?:string,captureReturn?:(certField?:'client_identity_id'|'machine_client_identity_id',autoIdentity?:boolean)=>CsrReturnTarget,savedProfile:any=profile){
  const method=dialog.querySelector<HTMLSelectElement>('[name=method]')!;
  const slot=dialog.querySelector<HTMLElement>('#profile-fields')!;
  let savedMethod=savedProfile?.method??'none';
  let savedHasPw=!!savedProfile?.has_password;
  let savedHasMachPw=!!savedProfile?.has_machine_password;
  const withSavedSecrets=(p:any,activeMethod:string)=>{
    const keep=activeMethod===savedMethod;
    return {...p,has_password:keep&&savedHasPw,has_machine_password:keep&&savedHasMachPw};
  };
  let draft=withSavedSecrets({...profile,password:'',machine_password:''},method.value);
  const autoIdentities=new Set<string>();
  const registerAuto=(val:string)=>{const t=val.trim();if(t)autoIdentities.add(t);};
  if(endpointId)registerAuto(defaultTlsIdentityForEndpoint(endpointId));
  registerAuto(materialSuggestedIdentity(profile?.client_identity_id));
  registerAuto(materialSuggestedIdentity(profile?.machine_client_identity_id));
  const isAutoIdentity=(currentVal:string,prevCertId?:string|null)=>{
    const cur=currentVal.trim();
    if(!cur)return true;
    if(autoIdentities.has(cur))return true;
    if(endpointId&&(cur===defaultTlsIdentityForEndpoint(endpointId)||isEndpointFallbackIdentity(cur,endpointId)))return true;
    if(prevCertId&&cur===materialSuggestedIdentity(prevCertId))return true;
    return false;
  };
  const captureCurrent=()=>{
    const f=dialog.querySelector('form')!;
    const current=data(f);
    draft=withSavedSecrets({...draft,...current,teap_compat_freeradius:!!current.teap_compat_freeradius},method.value);
  };
  const suggestEndpointDefaults=()=>{
    if(!endpointId)return;
    if(method.value==='tls'){
      if(!String(draft.client_identity_id??'').trim())draft.client_identity_id=endpointMatchingClientMaterial(endpointId)?.id??'';
      if(!String(draft.identity??'').trim()){
        const suggested=materialSuggestedIdentity(draft.client_identity_id)||defaultTlsIdentityForEndpoint(endpointId);
        draft.identity=suggested;
        registerAuto(suggested);
      }
    }else if(method.value==='teap'){
      const tm=teapModeFromProfile(draft);
      if((tm==='machine'||tm==='chained')&&!String(draft.machine_client_identity_id??'').trim()){
        draft.machine_client_identity_id=endpointMatchingClientMaterial(endpointId)?.id??'';
      }
      if((tm==='machine'||tm==='chained')&&!String(draft.machine_identity??'').trim()){
        const suggested=materialSuggestedIdentity(draft.machine_client_identity_id)||defaultTlsIdentityForEndpoint(endpointId);
        draft.machine_identity=suggested;
        registerAuto(suggested);
      }
    }
  };
  const wireSlotControls=()=>{
    const bindCertAutoSync=(selectName:'client_identity_id'|'machine_client_identity_id',inputName:'identity'|'username'|'machine_identity')=>{
      const sel=slot.querySelector<HTMLSelectElement>(`[name=${selectName}]`);
      if(!sel)return;
      let prevCertId=sel.value;
      registerAuto(materialSuggestedIdentity(prevCertId));
      sel.addEventListener('change',()=>{
        const inp=slot.querySelector<HTMLInputElement>(`[name=${inputName}]`);
        const nextSuggested=materialSuggestedIdentity(sel.value);
        if(inp&&nextSuggested&&isAutoIdentity(inp.value,prevCertId)){
          inp.value=nextSuggested;
          registerAuto(nextSuggested);
        }
        prevCertId=sel.value;
      });
    };
    if(method.value==='tls')bindCertAutoSync('client_identity_id','identity');
    else if(method.value==='teap'){
      bindCertAutoSync('client_identity_id','username');
      bindCertAutoSync('machine_client_identity_id','machine_identity');
    }
    const autoFlagFor=(certField:'client_identity_id'|'machine_client_identity_id')=>{
      const inputName=method.value==='teap'?(certField==='machine_client_identity_id'?'machine_identity':'username'):'identity';
      const inp=slot.querySelector<HTMLInputElement>(`[name=${inputName}]`);
      const sel=slot.querySelector<HTMLSelectElement>(`[name=${certField}]`);
      return inp?isAutoIdentity(inp.value,sel?.value):true;
    };
    slot.querySelectorAll<HTMLButtonElement>('.csr-inline-generate').forEach(btn=>btn.addEventListener('click',()=>{
      const certField=(btn.dataset.csrField as 'client_identity_id'|'machine_client_identity_id'|undefined)??'client_identity_id';
      generateCsrDialog(endpointId||undefined,captureReturn?.(certField,autoFlagFor(certField)));
    }));
    slot.querySelectorAll<HTMLButtonElement>('.csr-inline-import').forEach(btn=>btn.addEventListener('click',()=>{
      const certField=(btn.dataset.csrField as 'client_identity_id'|'machine_client_identity_id'|undefined)??'client_identity_id';
      importSignedCertDialog(btn.dataset.materialId!,captureReturn?.(certField,autoFlagFor(certField)));
    }));
    for(const name of ['teap_mode','inner_method','machine_method']){
      slot.querySelector<HTMLSelectElement>(`[name=${name}]`)?.addEventListener('change',()=>{
        captureCurrent();
        if(method.value==='teap'){
          suggestEndpointDefaults();
          slot.innerHTML=supplicantFields(withSavedSecrets(draft,method.value),method.value,endpointId);
          wireSlotControls();
        }
      });
    }
  };
  method.addEventListener('change',()=>{
    captureCurrent();
    draft.password='';
    draft.machine_password='';
    if(method.value==='ttls'&&!['pap','mschapv2','eap-mschapv2'].includes(String(draft.inner_method??''))){
      draft.inner_method='pap';
    }else if(method.value==='teap'){
      if(!['tls','mschapv2'].includes(String(draft.inner_method??'')))draft.inner_method='tls';
      if(!['tls','mschapv2'].includes(String(draft.machine_method??'')))draft.machine_method='tls';
    }
    suggestEndpointDefaults();
    slot.innerHTML=supplicantFields(withSavedSecrets(draft,method.value),method.value,endpointId);
    wireSlotControls();
  });
  wireSlotControls();
  return (nextProfile?:any)=>{
    savedMethod=nextProfile?.method??'none';
    savedHasPw=!!nextProfile?.has_password;
    savedHasMachPw=!!nextProfile?.has_machine_password;
    draft=withSavedSecrets({...nextProfile,password:'',machine_password:''},savedMethod);
    registerAuto(materialSuggestedIdentity(nextProfile?.client_identity_id));
    registerAuto(materialSuggestedIdentity(nextProfile?.machine_client_identity_id));
    wireSlotControls();
  };
}
function editRadiusTemplate(id?:string,restored?:{label:string;profile:any}){
  const t=id?labTemplates()[id]:undefined;
  const savedProfile=t?.profile;
  const rawProfile=restored?.profile??savedProfile;
  const initialLabel=restored?.label??t?.label??'';
  const initialMethod=rawProfile?.method??'tls';
  const keepSavedSecrets=!!savedProfile&&initialMethod===savedProfile.method;
  const p=rawProfile?{...rawProfile,has_password:keepSavedSecrets&&!!savedProfile?.has_password,has_machine_password:keepSavedSecrets&&!!savedProfile?.has_machine_password}:undefined;
  form(t?'Edit supplicant template':'Add supplicant template',`${input('Template label','label',initialLabel,'text','required maxlength="80"')}${select('Supplicant type','method',supplicantTypeOptions(initialMethod,false))}<div id="profile-fields">${supplicantFields(p,initialMethod)}</div>`,async (f,commit)=>{await commit('/radius/templates','POST',{...(id?{id}:{}),label:data(f).label,profile:profileData(f)});},'Save changes',labRevision(),dismissForm,id?{label:'Delete',onClick:()=>openDeleteRadiusRecord('radius-template-delete',id)}:undefined);
  wireProfileFields(p,undefined,(certField,autoIdentity)=>{
    const f=dialog.querySelector('form')!;
    const d=data(f);
    return {kind:'template',tid:id,label:String(d.label??''),draft:{...profileData(f),teap_mode:d.teap_mode},certField,autoIdentity};
  },savedProfile);
}
function editSupplicant(eid:string,sid?:string,restored?:{profile:any;templateId:string;restart:boolean}){
  const e=labEndpoints()[eid],s=e?.sources.find(s=>s.id===sid)??e?.sources[0];
  if(!e||!s){toast('Add a source to this endpoint first.',true);return;}
  const savedProfile=restored?.templateId?labTemplates()[restored.templateId]?.profile:s.supplicant;
  const rawProfile=restored?.profile??savedProfile;
  const initialMethod=rawProfile?.method??'none';
  const keepSavedSecrets=!!savedProfile&&initialMethod===savedProfile.method;
  const profile=rawProfile?{...rawProfile,has_password:keepSavedSecrets&&!!savedProfile?.has_password,has_machine_password:keepSavedSecrets&&!!savedProfile?.has_machine_password}:null;
  form('Supplicant profiles · '+esc(s.mac),`${select('Traffic source','source_id',e.sources.map(s2=>opt(s2.id,s2.mac,s2.id===s.id)).join(''))}${select('Copy from template','template_id',opt('','Keep/edit this copy',!restored?.templateId)+values<any>(labTemplates()).map(t=>opt(t.id,`${t.label} · revision ${t.revision}`,t.id===restored?.templateId)).join(''))}${select('Supplicant type','method',supplicantTypeOptions(initialMethod,true))}<div id="profile-fields">${supplicantFields(profile,initialMethod,eid)}</div>${check('Restart authentication after saving','restart',restored?.restart??false)}<p class="hint">Restart re-runs auth without bouncing link carrier.</p>`,async (f,commit)=>{const d=data(f);const body:any={source_id:s.id,restart:!!d.restart,profile:d.method==='none'?null:profileData(f)};if(d.template_id&&d.method!=='none')body.template_id=d.template_id;await commit(`/endpoints/${encodeURIComponent(eid)}/supplicant`,'POST',body);},'Save changes',labRevision());
  const resetProfileControls=wireProfileFields(profile,eid,(certField,autoIdentity)=>{
    const f=dialog.querySelector('form')!;
    const d=data(f);
    return {kind:'supplicant',eid,sid:s.id!,templateId:String(d.template_id??''),restart:!!d.restart,draft:{...profileData(f),teap_mode:d.teap_mode},certField,autoIdentity};
  },savedProfile);
  dialog.querySelector<HTMLSelectElement>('[name=source_id]')!.addEventListener('change',e2=>{const id=(e2.target as HTMLSelectElement).value;dialog.close();editSupplicant(eid,id);});
  dialog.querySelector<HTMLSelectElement>('[name=template_id]')!.addEventListener('change',e2=>{const id=(e2.target as HTMLSelectElement).value;const selected=id?labTemplates()[id].profile:s.supplicant;dialog.querySelector<HTMLSelectElement>('[name=method]')!.value=selected?.method??'none';dialog.querySelector('#profile-fields')!.innerHTML=supplicantFields(selected,selected?.method??'none',eid);resetProfileControls(selected);});
}
function radiusSessionAction(id:string,action:string){const cur=state!;const session=cur.authentication_sessions.find(s=>s.id===id);if(!session)return;const p=cur.ports[session.port_id];form(action==='restart'?'Restart authentication':'Reauthenticate session',`<p>${esc(session.mac)} on ${esc(p.name)}${p.authentication.host_mode==='multi-host'?' (shared port session)':''}. ${action==='restart'?'Ends current authorization; carrier unchanged.':'Renews without dropping access.'}</p>`,async (_f,commit)=>{await commit(`/radius/sessions/${encodeURIComponent(id)}`,'POST',{action});},action==='restart'?'Restart authentication':'Reauthenticate');}
function speedPresetSelect(currentBps:number){
  const matched=SPEED_PRESETS.some(([v])=>v===currentBps);
  return select('Link speed preset','speed_preset',SPEED_PRESETS.map(([v,label])=>opt(String(v),label,v===currentBps)).join('')+opt('custom','Custom (bits/s)',!matched));
}
function wireSpeedPreset(container:ParentNode){
  const preset=container.querySelector<HTMLSelectElement>('[name=speed_preset]'),speed=container.querySelector<HTMLInputElement>('[name=speed]');
  if(!preset||!speed)return;
  preset.addEventListener('change',()=>{if(preset.value!=='custom')speed.value=preset.value;});
  speed.addEventListener('input',()=>{const n=Number(speed.value);preset.value=SPEED_PRESETS.some(([v])=>v===n)?String(n):'custom';});
}
function addPort(){
  form('Add port',`${input('Name','name','','text','maxlength="255" placeholder="Auto (EthernetN)"')}<div class="form-grid">${speedPresetSelect(1000000000)}${input('Speed (bps)','speed',1000000000,'number','min="1" max="400000000000" required')}${input('MTU','mtu',1500,'number','min="64" max="9216" required')}</div>`,async (f,commit)=>{const d=data(f),result=await commit('/ports','POST',{...(d.name?{name:d.name}:{}),speed:Number(d.speed),mtu:Number(d.mtu)});if(result){selected=result.id;page='overview';}return 'Port added';},'Add port');
  wireSpeedPreset(dialog);
}
function renderLldpTlvCheckboxes(prefix:string,tlvs:LldpTxTlvs,heading='TLVs to transmit'):string{
  return `<div class="lldp-tlv-block">
    <div class="lldp-tlv-head">
      <span>${esc(heading)}</span>
      <span class="lldp-tlv-presets" role="group" aria-label="LLDP TLV presets">
        <button type="button" class="mode-btn lldp-tlv-preset" data-lldp-prefix="${esc(prefix)}" data-lldp-preset="all">All</button>
        <button type="button" class="mode-btn lldp-tlv-preset" data-lldp-prefix="${esc(prefix)}" data-lldp-preset="basic">Basic</button>
        <button type="button" class="mode-btn lldp-tlv-preset" data-lldp-prefix="${esc(prefix)}" data-lldp-preset="none">None</button>
      </span>
    </div>
    ${LLDP_TLV_GROUPS.map(g=>`<div class="lldp-tlv-group"><div class="lldp-tlv-group-label">${esc(g.label)}</div><div class="checks lldp-tlv-checks">${g.items.map(item=>check(item.label,`${prefix}${item.key}`,Boolean(tlvs[item.key]))).join('')}</div></div>`).join('')}
  </div>`;
}
function wireLldpTlvPresets(root:ParentNode,prefix:string){
  const boxes=()=>LLDP_TLV_KEYS.map(k=>[k,root.querySelector<HTMLInputElement>(`input[name="${prefix}${k}"]`)] as const);
  const read=():LldpTxTlvs=>{
    const out={...DEFAULT_LLDP_TX_TLVS};
    for(const [k,el] of boxes())if(el)out[k]=el.checked;
    return out;
  };
  const syncButtons=()=>{
    const active=activeLldpTlvPreset(read());
    root.querySelectorAll<HTMLButtonElement>(`button[data-lldp-prefix="${prefix}"][data-lldp-preset]`).forEach(btn=>{
      btn.classList.toggle('active',btn.dataset.lldpPreset===active);
    });
  };
  root.querySelectorAll<HTMLButtonElement>(`button[data-lldp-prefix="${prefix}"][data-lldp-preset]`).forEach(btn=>{
    btn.addEventListener('click',()=>{
      const next=applyLldpTlvPreset(btn.dataset.lldpPreset as LldpTlvPreset);
      for(const [k,el] of boxes())if(el)el.checked=next[k];
      syncButtons();
    });
  });
  for(const [,el] of boxes())el?.addEventListener('change',syncButtons);
  syncButtons();
}
function editPort(id:string){
  const cur=state!;
  const p=cur.ports[id];let untaggedEdited=false;
  const allVlans=values(cur.vlans).sort((a,b)=>a.vid-b.vid);
  const parseVlans=(value:FormDataEntryValue)=>String(value).trim()?String(value).split(',').map(x=>Number(x.trim())):[];
  const safeVids=(value:string)=>value.trim()?value.split(',').map(x=>Number(x.trim())).filter(n=>Number.isInteger(n)&&n>=1&&n<=4094):[];
  const initialTlvs=normalizeLldpTxTlvs(p.lldp_tx_tlvs);
  const initialSubtype:LldpPortIdSubtype=p.lldp_port_id_subtype??'interfaceName';
  const initialNotify=Boolean(p.lldp_notification_enable);
  let lldpState=initialLldpDisclosureState(p.lldp_mode,Boolean(cur.switch.lldp_enabled));
  form(`Configure ${esc(p.name)}`,`
    <fieldset class="form-section"><legend>Identity &amp; Link</legend>
      <div class="form-grid">${input('Name','name',p.name)}${input('Alias','alias',p.alias)}${speedPresetSelect(p.speed)}${input('Speed (bps)','speed',p.speed,'number','min="1"')}${input('MTU','mtu',p.mtu,'number','min="64" max="9216"')}</div>
      <div class="checks">${check('Enable port','admin_up',p.admin_up)}${check('Force link down','forced_down',p.forced_down)}${check('Send standard link notifications','link_notifications',p.link_notifications)}</div>
    </fieldset>
    <fieldset class="form-section"><legend>VLAN membership</legend>
      <div class="vlan-mode-bar" role="group" aria-label="802.1Q VLAN mode"><button type="button" class="mode-btn" data-vlan-mode="access">Access port</button><button type="button" class="mode-btn" data-vlan-mode="trunk">Trunk port</button><button type="button" class="mode-btn" data-vlan-mode="custom">Custom 802.1Q</button></div>
      <div id="vlan-matrix" class="vlan-matrix"></div>
      <div class="form-grid vlan-raw-grid">${select('PVID','pvid',allVlans.map(v=>opt(v.vid,`${v.vid} · ${v.name}`,p.pvid===v.vid)).join(''))}${input('Allowed','admitted',p.admitted.join(', '),'text','placeholder="e.g. 1, 100"')}${input('Untagged','untagged',p.untagged.join(', '),'text','placeholder="e.g. 1"')}${input('Forbidden','forbidden',p.forbidden.join(', '),'text','placeholder="None"')}</div>
    </fieldset>
    <fieldset class="form-section"><legend>Attachment / Link Mode</legend>
      <div class="form-grid">${select('Attachment mode','mode',opt('direct','Direct · one endpoint',p.mode==='direct')+opt('shared','Shared · explicit partner',p.mode==='shared'))}<div id="port-shared-wrap" class="inline-check-slot">${check('Shared link partner present','shared_partner',p.shared_partner)}</div></div>
    </fieldset>
    <fieldset class="form-section"><legend>Port access control</legend>
      <div class="form-grid">${select('Access control','auth_control',opt('force-authorized','Force authorized',p.authentication.control==='force-authorized')+opt('auto','Auto',p.authentication.control==='auto')+opt('force-unauthorized','Force unauthorized',p.authentication.control==='force-unauthorized'))}</div>
      <div id="port-auth-details">
        <div class="form-grid">${select('Method','auth_method',opt('dot1x','802.1X',p.authentication.method==='dot1x')+opt('mab','MAB',p.authentication.method==='mab')+opt('dot1x-mab','802.1X + MAB',p.authentication.method==='dot1x-mab'))}${select('Host mode','auth_host_mode',opt('single-host','Single-host',p.authentication.host_mode==='single-host')+opt('multi-auth','Multi-auth',p.authentication.host_mode==='multi-auth')+opt('multi-host','Multi-host',p.authentication.host_mode==='multi-host'))}</div>
        <div class="checks">${check('MAB fallback after no supplicant response','auth_no_supplicant',p.authentication.fallback_no_supplicant)}${check('MAB fallback after RADIUS Access-Reject','auth_reject',p.authentication.fallback_reject)}</div>
      </div>
    </fieldset>
    <details id="port-lldp-section" class="form-section form-section-collapsible" ${lldpState.open?'open':''}>
      <summary>${uiIcon('chevron-right','disclosure-chevron')}<span>LLDP</span></summary>
      <div class="form-section-body">
        ${cur.switch.lldp_enabled?'':'<p class="hint lldp-disabled-hint">Switch-wide LLDP is disabled in Settings. Port LLDP settings are saved until re-enabled.</p>'}
        <div class="form-grid">
          ${select('Mode','lldp_mode',opt('txAndRx','TX and RX',p.lldp_mode==='txAndRx')+opt('txOnly','TX only',p.lldp_mode==='txOnly')+opt('rxOnly','RX only',p.lldp_mode==='rxOnly')+opt('disabled','Disabled',p.lldp_mode==='disabled'))}
          <div id="port-lldp-notify-wrap" class="inline-check-slot">${check('Topology change notifications','lldp_notification_enable',initialNotify)}</div>
        </div>
        <div id="port-lldp-tx-details">
          <div class="form-grid">
            ${select('Port ID subtype','lldp_port_id_subtype',LLDP_PORT_ID_SUBTYPES.map(s=>opt(s.value,s.label,initialSubtype===s.value)).join(''))}
            ${input('Port ID override','lldp_port_id_override',p.lldp_port_id_override??'','text','maxlength="255"')}
          </div>
          <div class="lldp-preview-row"><span>Advertised Port ID</span><code id="port-lldp-preview"></code></div>
          ${input('Port description override','lldp_port_desc_override',p.lldp_port_desc_override??'','text','maxlength="255"')}
          ${renderLldpTlvCheckboxes('lldp_tlv_',initialTlvs)}
        </div>
      </div>
    </details>`,async (f,commit)=>{
    const d=data(f);
    const lldp_tx_tlvs:Record<string,boolean>={};
    for(const k of LLDP_TLV_KEYS)lldp_tx_tlvs[k]=Boolean(d[`lldp_tlv_${k}`]);
    const payload:any={
      name:d.name,
      alias:d.alias,
      mode:d.mode,
      lldp_mode:d.lldp_mode,
      lldp_notification_enable:!!d.lldp_notification_enable,
      lldp_port_id_subtype:d.lldp_port_id_subtype,
      lldp_port_id_override:String(d.lldp_port_id_override??'').trim()||null,
      lldp_port_desc_override:String(d.lldp_port_desc_override??'').trim()||null,
      lldp_tx_tlvs,
      pvid:Number(d.pvid),
      admitted:parseVlans(d.admitted),
      forbidden:parseVlans(d.forbidden),
      speed:Number(d.speed),
      mtu:Number(d.mtu),
      admin_up:!!d.admin_up,
      forced_down:!!d.forced_down,
      shared_partner:!!d.shared_partner,
      link_notifications:!!d.link_notifications,
      authentication:{control:d.auth_control,method:d.auth_method,host_mode:d.auth_host_mode,fallback_no_supplicant:!!d.auth_no_supplicant,fallback_reject:!!d.auth_reject},
    };
    if(untaggedEdited)payload.untagged=parseVlans(d.untagged);
    await commit(`/ports/${id}`,'PATCH',payload);
  },'Apply',cur.configuration_revision,dismissForm,{label:'Delete port',onClick:()=>openDeletePort(id)});
  wireSpeedPreset(dialog);
  wireLldpTlvPresets(dialog,'lldp_tlv_');
  const pvid=dialog.querySelector<HTMLSelectElement>('[name=pvid]')!,admitted=dialog.querySelector<HTMLInputElement>('[name=admitted]')!,untagged=dialog.querySelector<HTMLInputElement>('[name=untagged]')!,forbidden=dialog.querySelector<HTMLInputElement>('[name=forbidden]')!;
  const matrix=dialog.querySelector<HTMLDivElement>('#vlan-matrix')!;
  const nameInp=dialog.querySelector<HTMLInputElement>('[name=name]')!,aliasInp=dialog.querySelector<HTMLInputElement>('[name=alias]')!;
  const modeSel=dialog.querySelector<HTMLSelectElement>('[name=mode]')!,sharedWrap=dialog.querySelector<HTMLElement>('#port-shared-wrap')!;
  const authControl=dialog.querySelector<HTMLSelectElement>('[name=auth_control]')!,authDetails=dialog.querySelector<HTMLElement>('#port-auth-details')!;
  const lldpSection=dialog.querySelector<HTMLDetailsElement>('#port-lldp-section')!;
  const lldpModeSel=dialog.querySelector<HTMLSelectElement>('[name=lldp_mode]')!;
  const lldpNotifyWrap=dialog.querySelector<HTMLElement>('#port-lldp-notify-wrap')!;
  const lldpTxDetails=dialog.querySelector<HTMLElement>('#port-lldp-tx-details')!;
  const lldpSubtypeSel=dialog.querySelector<HTMLSelectElement>('[name=lldp_port_id_subtype]')!;
  const lldpOverrideInp=dialog.querySelector<HTMLInputElement>('[name=lldp_port_id_override]')!;
  const lldpDescOverrideInp=dialog.querySelector<HTMLInputElement>('[name=lldp_port_desc_override]')!;
  const lldpPreviewEl=dialog.querySelector<HTMLElement>('#port-lldp-preview')!;
  const applyLldpDom=()=>{
    lldpSection.open=lldpState.open;
    lldpTxDetails.hidden=!lldpState.showTx;
    lldpNotifyWrap.hidden=!lldpState.showNotify;
  };
  const syncLldpPreview=()=>{
    const subtype=lldpSubtypeSel.value as LldpPortIdSubtype;
    const baseParams={
      subtype,
      portName:nameInp.value,
      portAlias:aliasInp.value,
      bridgePort:p.bridge_port,
      ifIndex:p.if_index,
      switchName:cur.switch.name,
      baseMac:cur.switch.base_mac,
      managementIp:cur.switch.management_ip,
      snmpHost:cur.snmp.host,
      vlans:allVlans,
    };
    const autoId=resolveAutoLldpPortId(baseParams);
    lldpOverrideInp.placeholder=`Auto (${autoId})`;
    lldpOverrideInp.title=portIdSubtypeMeta(subtype).hint;
    lldpPreviewEl.textContent=resolveLldpPortId({...baseParams,override:lldpOverrideInp.value});
    const autoDesc=resolveLldpPortDesc({portAlias:aliasInp.value,portName:nameInp.value});
    lldpDescOverrideInp.placeholder=`Auto (${autoDesc})`;
  };
  const syncVisibility=()=>{
    sharedWrap.hidden=modeSel.value!=='shared';
    authDetails.hidden=authControl.value==='force-authorized';
  };
  lldpSection.addEventListener('toggle',()=>{
    lldpState=applyManualLldpToggle(lldpState,lldpSection.open);
  });
  lldpModeSel.addEventListener('change',()=>{
    lldpState=applyLldpModeChange(lldpState,lldpModeSel.value as LldpMode);
    applyLldpDom();
  });
  for(const el of [lldpSubtypeSel,lldpOverrideInp,nameInp,aliasInp]){
    el.addEventListener(el.tagName==='SELECT'?'change':'input',syncLldpPreview);
  }
  modeSel.addEventListener('change',syncVisibility);
  authControl.addEventListener('change',syncVisibility);
  syncVisibility();
  applyLldpDom();
  syncLldpPreview();
  const renderMatrix=()=>{
    const curPvid=Number(pvid.value),adm=new Set(safeVids(admitted.value)),unt=new Set(safeVids(untagged.value)),forb=new Set(safeVids(forbidden.value));
    const allVids=allVlans.map(v=>v.vid);
    const isAccess=adm.size===1&&adm.has(curPvid)&&unt.size===1&&unt.has(curPvid)&&forb.size===0;
    const isTrunk=allVids.length>1&&allVids.every(v=>adm.has(v))&&unt.size===1&&unt.has(curPvid)&&forb.size===0;
    const activeMode=isAccess?'access':isTrunk?'trunk':'custom';
    dialog.querySelectorAll<HTMLButtonElement>('[data-vlan-mode]').forEach(btn=>btn.classList.toggle('active',btn.dataset.vlanMode===activeMode));
    matrix.innerHTML=`<table class="vlan-matrix-table"><thead><tr><th>VLAN</th><th>PVID</th><th>802.1Q egress / membership</th></tr></thead><tbody>${allVlans.map(v=>{
      const stateKind=forb.has(v.vid)?'forbidden':adm.has(v.vid)?(unt.has(v.vid)?'untagged':'tagged'):'excluded';
      const isPvid=v.vid===curPvid;
      return `<tr data-vid="${v.vid}"><td><b>${v.vid}</b> <span class="muted">${esc(v.name)}</span></td><td><input type="radio" name="_matrix_pvid" value="${v.vid}" aria-label="Set PVID ${v.vid}" ${isPvid?'checked':''}></td><td><div class="seg-group">${(['untagged','tagged','excluded','forbidden'] as const).map(k=>{
        const lbl={untagged:'Untagged',tagged:'Tagged',excluded:'Excluded',forbidden:'Forbidden'}[k];
        const blocked=isPvid&&(k==='excluded'||k==='forbidden');
        return `<button type="button" class="seg-btn ${stateKind===k?'active':''} ${k==='forbidden'&&stateKind===k?'seg-danger':''}" data-vid="${v.vid}" data-vlan-state="${k}" ${blocked?'disabled title="Change PVID before excluding or forbidding this VLAN"':''}>${lbl}</button>`;
      }).join('')}</div></td></tr>`;
    }).join('')}</tbody></table>`;
  };
  const writeSets=(adm:Set<number>,unt:Set<number>,forb:Set<number>)=>{
    admitted.value=[...adm].sort((a,b)=>a-b).join(', ');
    untagged.value=[...unt].sort((a,b)=>a-b).join(', ');
    forbidden.value=[...forb].sort((a,b)=>a-b).join(', ');
    untaggedEdited=true;
    renderMatrix();
  };
  dialog.querySelectorAll<HTMLButtonElement>('[data-vlan-mode]').forEach(btn=>btn.addEventListener('click',()=>{
    const curPvid=Number(pvid.value);
    if(btn.dataset.vlanMode==='access')writeSets(new Set([curPvid]),new Set([curPvid]),new Set());
    else if(btn.dataset.vlanMode==='trunk')writeSets(new Set(allVlans.map(v=>v.vid)),new Set([curPvid]),new Set());
  }));
  matrix.addEventListener('change',e=>{
    const radio=(e.target as HTMLElement).closest<HTMLInputElement>('input[name=_matrix_pvid]');
    if(!radio)return;
    const prevPvid=Number(pvid.value),nextPvid=Number(radio.value);
    const adm=new Set(safeVids(admitted.value)),unt=new Set(safeVids(untagged.value)),forb=new Set(safeVids(forbidden.value));
    pvid.value=String(nextPvid);
    adm.add(nextPvid);forb.delete(nextPvid);
    if(unt.has(prevPvid))unt.delete(prevPvid);
    unt.add(nextPvid);
    writeSets(adm,unt,forb);
  });
  matrix.addEventListener('click',e=>{
    const btn=(e.target as HTMLElement).closest<HTMLButtonElement>('[data-vlan-state]');
    if(!btn||btn.disabled)return;
    const vid=Number(btn.dataset.vid),kind=btn.dataset.vlanState!;
    const adm=new Set(safeVids(admitted.value)),unt=new Set(safeVids(untagged.value)),forb=new Set(safeVids(forbidden.value));
    adm.delete(vid);unt.delete(vid);forb.delete(vid);
    if(kind==='untagged'){adm.add(vid);unt.add(vid);}
    else if(kind==='tagged'){adm.add(vid);}
    else if(kind==='forbidden'){forb.add(vid);}
    writeSets(adm,unt,forb);
  });
  untagged.addEventListener('input',()=>{untaggedEdited=true;renderMatrix();});
  admitted.addEventListener('input',renderMatrix);
  forbidden.addEventListener('input',renderMatrix);
  pvid.addEventListener('change',()=>{
    if(!untaggedEdited){const next=Number(pvid.value);untagged.value=(next===p.pvid?p.untagged:[...new Set([...p.untagged.filter(v=>v!==p.pvid),next])].sort((a,b)=>a-b)).join(', ');}
    renderMatrix();
  });
  renderMatrix();
}
function bulkConfigurePorts(){
  const cur=state!;
  const ids=[...selectedPorts].filter(id=>!!cur.ports[id]);
  if(!ids.length){toast('Select at least one port first.',true);return;}
  const allVlans=values(cur.vlans).sort((a,b)=>a.vid-b.vid);
  const names=ids.map(id=>cur.ports[id].name);
  const preview=names.length<=6?names.join(', '):`${names.slice(0,6).join(', ')} + ${names.length-6} more`;
  form(`Bulk configure ${ids.length} port${ids.length===1?'':'s'}`,`
    <div class="target-strip">${esc(preview)}</div>
    <div class="form-grid">
      ${select('Admin state','bulk_admin',opt('','Leave unchanged',true)+opt('up','Admin up')+opt('down','Admin down'))}
      ${select('Forced link fault','bulk_fault',opt('','Leave unchanged',true)+opt('off','Clear link fault')+opt('on','Force link down'))}
      ${select('Link speed','bulk_speed',opt('','Leave unchanged',true)+SPEED_PRESETS.map(([v,lbl])=>opt(String(v),lbl)).join(''))}
    </div>
    <fieldset class="form-section"><legend>VLAN assignment</legend>
      ${select('Preset','bulk_vlan_mode',opt('','Leave unchanged',true)+opt('access','Access port')+opt('trunk','Trunk port'))}
      <div id="bulk-vlan-access" class="form-grid" hidden>${select('Access VLAN','bulk_access_vid',allVlans.map(v=>opt(v.vid,`${v.vid} · ${v.name}`,v.vid===1)).join(''))}</div>
      <div id="bulk-vlan-trunk" class="form-grid" hidden>${select('Native PVID','bulk_trunk_pvid',allVlans.map(v=>opt(v.vid,`${v.vid} · ${v.name}`,v.vid===1)).join(''))}${input('Allowed','bulk_trunk_admitted',allVlans.map(v=>v.vid).join(', '),'text','placeholder="e.g. 1, 100"')}</div>
    </fieldset>
    <details id="bulk-lldp-section" class="form-section form-section-collapsible">
      <summary>${uiIcon('chevron-right','disclosure-chevron')}<span>LLDP</span></summary>
      <div class="form-section-body">
        <div class="form-grid">
          ${select('Mode','bulk_lldp',opt('','Leave unchanged',true)+opt('txAndRx','TX and RX')+opt('txOnly','TX only')+opt('rxOnly','RX only')+opt('disabled','Disabled'))}
          <div id="bulk-lldp-notify-wrap">${select('Notifications','bulk_lldp_notify',opt('','Leave unchanged',true)+opt('on','Enabled')+opt('off','Disabled'))}</div>
        </div>
        <div id="bulk-lldp-tx-details">
          <div class="form-grid">
            ${select('Port ID subtype','bulk_lldp_subtype',opt('','Leave unchanged',true)+LLDP_PORT_ID_SUBTYPES.map(s=>opt(s.value,s.label)).join(''))}
            ${select('TLVs to transmit','bulk_lldp_tlv_mode',opt('','Leave unchanged',true)+opt('replace','Replace selected TLVs…'))}
          </div>
          <div id="bulk-lldp-tlv-picker" hidden>${renderLldpTlvCheckboxes('bulk_lldp_tlv_',DEFAULT_LLDP_TX_TLVS,'Selected TLVs')}</div>
        </div>
      </div>
    </details>`,async (f,commit)=>{
    const d=data(f),body:any={port_ids:ids};
    if(d.bulk_admin==='up')body.admin_up=true;
    else if(d.bulk_admin==='down')body.admin_up=false;
    if(d.bulk_fault==='on')body.forced_down=true;
    else if(d.bulk_fault==='off')body.forced_down=false;
    if(d.bulk_speed)body.speed=Number(d.bulk_speed);
    const bulkMode=(d.bulk_lldp as LldpMode|'');
    const bulkVis=bulkLldpSectionVisibility(bulkMode);
    if(bulkMode)body.lldp_mode=bulkMode;
    if(bulkVis.showNotify){
      if(d.bulk_lldp_notify==='on')body.lldp_notification_enable=true;
      else if(d.bulk_lldp_notify==='off')body.lldp_notification_enable=false;
    }
    if(bulkVis.showTx){
      if(d.bulk_lldp_subtype)body.lldp_port_id_subtype=d.bulk_lldp_subtype;
      if(d.bulk_lldp_tlv_mode==='replace'){
        const tlvs:Record<string,boolean>={};
        for(const k of LLDP_TLV_KEYS)tlvs[k]=Boolean(d[`bulk_lldp_tlv_${k}`]);
        body.lldp_tx_tlvs=tlvs;
      }
    }
    if(d.bulk_vlan_mode==='access'){
      const vid=Number(d.bulk_access_vid);
      body.pvid=vid;body.admitted=[vid];body.untagged=[vid];body.forbidden=[];
    }else if(d.bulk_vlan_mode==='trunk'){
      const pvidVal=Number(d.bulk_trunk_pvid);
      const adm=String(d.bulk_trunk_admitted).trim()?String(d.bulk_trunk_admitted).split(',').map(x=>Number(x.trim())):[];
      if(!adm.includes(pvidVal))adm.push(pvidVal);
      body.pvid=pvidVal;body.admitted=[...new Set(adm)].sort((a,b)=>a-b);body.untagged=[pvidVal];body.forbidden=[];
    }
    if(Object.keys(body).length===1)throw Error('Choose at least one setting to update.');
    await commit('/ports/bulk','POST',body);
    selectedPorts.clear();
    return `Updated ${ids.length} port${ids.length===1?'':'s'}`;
  },'Apply to selected ports');
  wireLldpTlvPresets(dialog,'bulk_lldp_tlv_');
  const vmode=dialog.querySelector<HTMLSelectElement>('[name=bulk_vlan_mode]')!,acc=dialog.querySelector<HTMLElement>('#bulk-vlan-access')!,trk=dialog.querySelector<HTMLElement>('#bulk-vlan-trunk')!;
  const syncV=()=>{acc.hidden=vmode.value!=='access';trk.hidden=vmode.value!=='trunk';};
  vmode.addEventListener('change',syncV);syncV();
  const bulkLldpSection=dialog.querySelector<HTMLDetailsElement>('#bulk-lldp-section')!;
  const bulkLldpSel=dialog.querySelector<HTMLSelectElement>('[name=bulk_lldp]')!;
  const bulkLldpNotify=dialog.querySelector<HTMLElement>('#bulk-lldp-notify-wrap')!;
  const bulkLldpTx=dialog.querySelector<HTMLElement>('#bulk-lldp-tx-details')!;
  const bulkLldpTlvMode=dialog.querySelector<HTMLSelectElement>('[name=bulk_lldp_tlv_mode]')!;
  const bulkLldpTlvPicker=dialog.querySelector<HTMLElement>('#bulk-lldp-tlv-picker')!;
  const syncBulkLldp=(fromModeChange=false)=>{
    const m=bulkLldpSel.value as LldpMode|'';
    const vis=bulkLldpSectionVisibility(m);
    if(fromModeChange&&(m==='txAndRx'||m==='txOnly'))bulkLldpSection.open=true;
    bulkLldpTx.hidden=!vis.showTx;
    bulkLldpNotify.hidden=!vis.showNotify;
    bulkLldpTlvPicker.hidden=bulkLldpTlvMode.value!=='replace';
  };
  bulkLldpSel.addEventListener('change',()=>syncBulkLldp(true));
  bulkLldpTlvMode.addEventListener('change',()=>syncBulkLldp(false));
  syncBulkLldp(false);
}
function occupiedLabIps(extra:Iterable<string>=[]):Set<string>{
  const used=new Set<string>(extra);
  for(const iface of state?.l3_interfaces??[])used.add(iface.ip_address);
  for(const sw of topology.switches){
    for(const iface of sw.l3_interfaces??[])used.add(iface.ip_address);
  }
  for(const ep of values(labEndpoints())){
    for(const src of ep.sources)if(src.ip_address)used.add(src.ip_address);
  }
  return used;
}
function nextSuggestedLabIp(vid:number,used:Set<string>):string{
  const third=Math.max(1,Math.min(254,vid));
  const second=vid<=254?10:(10+Math.floor((vid-1)/254))%250+1;
  for(let host=10;host<=250;host++){
    const cand=`10.${second}.${third}.${host}`;
    if(!used.has(cand))return cand;
  }
  for(let b=11;b<=250;b++){
    for(let h=10;h<=250;h++){
      const cand=`10.${b}.${third}.${h}`;
      if(!used.has(cand))return cand;
    }
  }
  return '10.250.1.10';
}
function targetIpPickerOptions(currentTarget:string,excludeSourceId?:string):{html:string;isCustom:boolean}{
  const knownIps=new Set<string>();
  const switchOpts:string[]=[];
  const seenSw=new Set<string>();
  const swList=topology.switches.length?topology.switches:(state&&activeSwitch?[{id:activeSwitch,name:state.switch.name,l3_interfaces:state.l3_interfaces??[]} as TopologySwitch]:[]);
  for(const sw of swList){
    for(const iface of sw.l3_interfaces??[]){
      const key=`${sw.id}:${iface.ip_address}`;
      if(seenSw.has(key))continue;
      seenSw.add(key);
      knownIps.add(iface.ip_address);
      switchOpts.push(opt(iface.ip_address,`${iface.ip_address} — ${sw.name} (${iface.label}, VLAN ${iface.vid})`,currentTarget===iface.ip_address));
    }
  }
  const epOpts:string[]=[];
  const seenEp=new Set<string>();
  for(const ep of values(labEndpoints())){
    const att=endpointAttachment(ep.id);
    const where=att?(topology.switches.length>1?`${att.switch_name} · ${att.port_name}`:att.port_name):'unattached';
    for(const src of ep.sources){
      if(!src.ip_address)continue;
      if(excludeSourceId&&src.id===excludeSourceId)continue;
      if(seenEp.has(src.ip_address))continue;
      seenEp.add(src.ip_address);
      knownIps.add(src.ip_address);
      const vtag=src.tag==='untagged'?'untagged':`VLAN ${src.tag}`;
      epOpts.push(opt(src.ip_address,`${src.ip_address} — ${ep.name} (${where}, ${vtag})`,currentTarget===src.ip_address));
    }
  }
  const isCustom=Boolean(currentTarget)&&!knownIps.has(currentTarget);
  let html=opt('','Broadcast (L2 flood)',!currentTarget);
  if(switchOpts.length)html+=`<optgroup label="Switch IPs">${switchOpts.join('')}</optgroup>`;
  if(epOpts.length)html+=`<optgroup label="Endpoint IPs">${epOpts.join('')}</optgroup>`;
  html+=opt('__custom__','Custom IPv4…',isCustom);
  return {html,isCustom};
}
function sourceRow(s?:Source,suggestedIp?:string){
  const mid=`mac-${++fieldSeq}`;
  const allVlans=state?values(state.vlans).sort((a,b)=>a.vid-b.vid):[{vid:1,name:'default',fdb_id:1}];
  const tagVal=s?.tag??'untagged';
  const knownVlan=typeof tagVal==='number'&&allVlans.some(v=>v.vid===tagVal);
  const isCustom=tagVal!=='untagged'&&!knownVlan;
  const presetVal=tagVal==='untagged'?'untagged':knownVlan?String(tagVal):'__custom__';
  const ipVal=s?(s.ip_address??''):(suggestedIp??'');
  const targetVal=s?.target_ip??'';
  const targetPicker=targetIpPickerOptions(targetVal,s?.id);
  return `<div class="source-row" data-source-id="${esc(s?.id??'')}">
    <div class="source-row-main">
      <div class="mac-field"><label for="${mid}">MAC address</label><div class="mac-input-row"><input id="${mid}" name="mac" type="text" value="${esc(s?.mac??'')}" required placeholder="02:00:00:00:00:10"><button type="button" class="icon-btn icon-btn-sm gen-mac" aria-label="Generate MAC" data-tooltip="Generate random unicast MAC">${uiIcon('shuffle')}</button></div></div>
      <div class="tag-field"><label>VLAN tag<select name="tag_preset">${opt('untagged','Untagged',presetVal==='untagged')}${allVlans.map(v=>opt(String(v.vid),`VLAN ${v.vid} · ${v.name}`,presetVal===String(v.vid))).join('')}${opt('__custom__','Custom VID…',presetVal==='__custom__')}</select></label><input name="tag_custom" type="number" min="1" max="4094" placeholder="VID (1–4094)" value="${isCustom?esc(tagVal):''}" ${isCustom?'':'hidden'}></div>
      ${input('IPv4 address','ip_address',ipVal,'text','placeholder="Blank = L2 only"')}
      <div class="target-ip-field"><label>Target IP<select name="target_ip_preset">${targetPicker.html}</select></label><input name="target_ip_custom" type="text" placeholder="e.g. 10.10.1.11" value="${targetPicker.isCustom?esc(targetVal):''}" ${targetPicker.isCustom?'':'hidden'}></div>
      <button type="button" class="icon-btn icon-btn-sm icon-btn-danger remove-source" aria-label="Remove source" data-tooltip="Remove source">${uiIcon('x')}</button>
    </div>
    <div class="source-row-meta">
      ${input('Initial delay (ms)','delay',s?.initial_delay_ms??1000,'number','min="1" required')}
      ${input('Interval (ms)','interval',s?.interval_ms??30000,'number','min="1" required')}
      ${input('Frame size (bytes)','octets',s?.octets??64,'number','min="64" max="9216" required')}
    </div>
  </div>`;
}
function editEndpoint(id?:string,attachPortId?:string){
  const allEps=labEndpoints();
  const e=id?allEps[id]:undefined;
  const attachPort=attachPortId&&state?state.ports[attachPortId]:undefined;
  const existingEps=!e?values(allEps):[];
  const hasMeta=!!(e&&Object.keys(e.metadata??{}).length);
  const initialExplicit=e?.metadata?.icon?.trim().toLowerCase();
  const initialIcon=(initialExplicit&&initialExplicit in ENDPOINT_ICONS)?initialExplicit:'';
  let iconChanged=false;
  const title=e?'Edit endpoint':attachPort?`Create & attach endpoint · ${esc(attachPort.name)}`:'Create endpoint';
  const submitLabel=e?'Save endpoint':attachPort?'Create & attach endpoint':'Create endpoint';
  const iconOptions=opt('','Auto',!initialIcon)+ENDPOINT_ICON_OPTIONS.map(([k,lbl])=>opt(k,lbl,initialIcon===k)).join('');
  const certStatus=e?endpointCertStatus(e):{badge:'',pendingCsrId:undefined};
  const startFromBlock=existingEps.length
    ? `<div class="start-from-bar">${select('Start from','start_from',opt('','New blank endpoint',true)+existingEps.map(item=>opt(item.id,item.name)).join(''))}</div>`
    : '';
  const relatedStrip=e
    ? `<div class="dialog-related"><span class="dialog-related-label">802.1X &amp; certificates</span><div class="actions"><button type="button" id="ep-open-supplicants">Supplicant profiles…</button>${certStatus.pendingCsrId&&can('security:write')?'<button type="button" id="ep-import-csr" class="subtle">Import signed cert…</button>':''}</div></div>`
    : '';
  const initialVid=attachPort?attachPort.pvid:1;
  const initialSuggestedIp=e?undefined:nextSuggestedLabIp(initialVid,occupiedLabIps());
  form(title,`${startFromBlock}<div class="form-grid">${input('Display name','name',e?.name??'','text','required maxlength="255"')}<div id="ep-icon-field" class="field-wrap"><label for="ep-icon-select">Device icon</label><div class="icon-select-row"><span id="ep-icon-preview"></span><select id="ep-icon-select" name="icon_type">${iconOptions}</select></div></div></div>${existingEps.length?`<div id="clone-endpoint-fields" hidden>${check('Preserve MAC addresses','preserve_macs',false)}</div>`:''}<div id="new-endpoint-fields">${check('Generate simulated traffic','active',e?.active??true)}<div class="section-label"><span>TRAFFIC SOURCES</span><button type="button" id="add-source" class="icon-btn icon-btn-sm icon-btn-quiet" aria-label="Add traffic source" data-tooltip="Add traffic source">${uiIcon('plus')}</button></div><div id="source-rows">${e?e.sources.map(s=>sourceRow(s)).join(''):sourceRow(undefined,initialSuggestedIp)}</div>${relatedStrip}<details class="metadata-drawer" ${hasMeta?'open':''}><summary>Metadata <span class="badge-tag">JSON</span>${hasMeta?` <span class="count">${Object.keys(e!.metadata).length}</span>`:''}</summary><textarea name="metadata" class="metadata-input" aria-label="JSON metadata" rows="3" placeholder='{"role": "workstation"}' spellcheck="false">${esc(JSON.stringify(e?.metadata??{},null,2))}</textarea></details></div>`,async (f,commit)=>{
    const d=data(f);
    const startFrom=String(d.start_from??'').trim();
    if(!id&&startFrom){
      const cloneName=String(d.name??'').trim();
      if(!cloneName)throw Error('Display name is required.');
      const cloned=await commit(`/endpoints/${encodeURIComponent(startFrom)}/clone`,'POST',{name:cloneName,preserve_macs:!!d.preserve_macs});
      if(attachPort&&cloned?.id){
        await commit(`/endpoints/${encodeURIComponent(cloned.id)}/attachment`,'PUT',{port_id:attachPort.id},cloned.configuration_revision);
        return `Cloned and attached to ${attachPort.name}`;
      }
      return 'Endpoint cloned';
    }
    const sources=[...f.querySelectorAll<HTMLElement>('.source-row')].map(row=>{
      const v=(name:string)=>row.querySelector<HTMLInputElement>(`[name=${name}]`)!.value;
      const preset=row.querySelector<HTMLSelectElement>('[name=tag_preset]')!.value;
      const tag=preset==='untagged'?'untagged':preset==='__custom__'?Number(v('tag_custom')):Number(preset);
      const ipAddress=v('ip_address').trim()||null;
      const targetPreset=row.querySelector<HTMLSelectElement>('[name=target_ip_preset]')!.value;
      const targetIp=(targetPreset==='__custom__'?v('target_ip_custom').trim():targetPreset.trim())||null;
      const source:any={mac:v('mac'),tag,initial_delay_ms:Number(v('delay')),interval_ms:Number(v('interval')),octets:Number(v('octets')),ip_address:ipAddress,target_ip:targetIp};
      if(row.dataset.sourceId)source.id=row.dataset.sourceId;
      return source;
    });
    const metadata=JSON.parse(String(d.metadata));
    if(iconChanged){
      const chosen=String(d.icon_type||'').trim();
      if(chosen)metadata.icon=chosen;
      else delete metadata.icon;
    }
    const created=await commit(id?`/endpoints/${id}`:'/endpoints',id?'PATCH':'POST',{name:d.name,active:!!d.active,metadata,sources});
    if(attachPort&&created?.id){
      await commit(`/endpoints/${encodeURIComponent(created.id)}/attachment`,'PUT',{port_id:attachPort.id},created.configuration_revision);
      return `Created and attached to ${attachPort.name}`;
    }
  },submitLabel,labRevision(),dismissForm,id?{label:'Delete endpoint',onClick:()=>openDeleteRecord('delete-endpoint',id)}:undefined);
  const nameInp=dialog.querySelector<HTMLInputElement>('[name=name]')!;
  const iconSel=dialog.querySelector<HTMLSelectElement>('[name=icon_type]')!;
  const metaArea=dialog.querySelector<HTMLTextAreaElement>('[name=metadata]')!;
  const previewSlot=dialog.querySelector<HTMLElement>('#ep-icon-preview')!;
  const syncIconPreview=()=>{
    let parsed:Record<string,string>={};
    try{const obj=JSON.parse(metaArea.value||'{}');if(obj&&typeof obj==='object'&&!Array.isArray(obj))parsed=obj;}catch{/* ignore invalid draft JSON */}
    const draftMeta=iconSel.value?{...parsed,icon:iconSel.value}:iconChanged?Object.fromEntries(Object.entries(parsed).filter(([k])=>k!=='icon')):parsed;
    previewSlot.innerHTML=endpointIcon({name:nameInp.value,metadata:draftMeta,active:true});
  };
  iconSel.addEventListener('change',()=>{iconChanged=true;syncIconPreview();});
  nameInp.addEventListener('input',syncIconPreview);
  metaArea.addEventListener('input',syncIconPreview);
  syncIconPreview();
  dialog.querySelector('#add-source')!.addEventListener('click',()=>{
    const draftIps=[...dialog.querySelectorAll<HTMLInputElement>('.source-row [name=ip_address]')].map(el=>el.value.trim()).filter(Boolean);
    const suggested=nextSuggestedLabIp(initialVid,occupiedLabIps(draftIps));
    dialog.querySelector('#source-rows')!.insertAdjacentHTML('beforeend',sourceRow(undefined,suggested));
  });
  dialog.querySelector('#ep-open-supplicants')?.addEventListener('click',()=>{if(id)editSupplicant(id);});
  dialog.querySelector('#ep-import-csr')?.addEventListener('click',()=>{if(certStatus.pendingCsrId)importSignedCertDialog(certStatus.pendingCsrId);});
  const startFromSel=dialog.querySelector<HTMLSelectElement>('[name=start_from]');
  if(startFromSel){
    const newFields=dialog.querySelector<HTMLElement>('#new-endpoint-fields')!;
    const iconField=dialog.querySelector<HTMLElement>('#ep-icon-field')!;
    const cloneFields=dialog.querySelector<HTMLElement>('#clone-endpoint-fields')!;
    const submitBtn=dialog.querySelector<HTMLButtonElement>('footer button[type=submit]')!;
    let lastAutoName='';
    const syncStartFrom=()=>{
      const srcId=startFromSel.value;
      const cloning=!!srcId;
      newFields.hidden=cloning;
      iconField.hidden=cloning;
      cloneFields.hidden=!cloning;
      for(const el of newFields.querySelectorAll<HTMLInputElement|HTMLSelectElement|HTMLTextAreaElement>('input,select,textarea'))el.disabled=cloning;
      iconSel.disabled=cloning;
      for(const el of cloneFields.querySelectorAll<HTMLInputElement>('input'))el.disabled=!cloning;
      if(cloning){
        const suggested=`${allEps[srcId]?.name??'Endpoint'} copy`;
        if(!nameInp.value.trim()||nameInp.value===lastAutoName)nameInp.value=suggested;
        lastAutoName=suggested;
      }else{
        if(nameInp.value===lastAutoName)nameInp.value='';
        lastAutoName='';
      }
      submitBtn.textContent=cloning?(attachPort?'Clone & attach endpoint':'Clone endpoint'):submitLabel;
    };
    startFromSel.addEventListener('change',syncStartFrom);
    syncStartFrom();
  }
}
function attachment(id?:string,port?:string){
  const cur=state;
  if(!cur){toast('Add a virtual switch before attaching endpoints.',true);return;}
  if(!values(cur.ports).length){form('Attach endpoint','<p>No ports available. Add a port before connecting an endpoint.</p><button type="button" id="attachment-add-port">Add port</button>',async()=>{},'Connect endpoint');dialog.querySelector<HTMLButtonElement>('[type=submit]')!.disabled=true;dialog.querySelector('#attachment-add-port')!.addEventListener('click',addPort);return;}
  const eps=values(labEndpoints());
  if(!eps.length){editEndpoint(undefined,port);return;}
  const localTarget=port??cur.attachments[id??''];
  const endpointOptions=eps.map(e=>{
    const att=endpointAttachment(e.id);
    const tag=!att?'Unattached':att.switch_id===activeSwitch?(att.port_id===localTarget?`On ${att.port_name}`:`On ${att.port_name} — will move`):`On ${att.switch_name} · ${att.port_name} — will move`;
    return opt(e.id,`${e.name} — ${tag}`,e.id===id);
  }).join('');
  const portOptions=values(cur.ports).map(p=>{
    if(p.link)return opt(p.id,`${p.name} · Inter-switch link to ${p.link.peer_switch_name} (unavailable)`,false,true);
    const occ=p.attachments.length?p.mode==='direct'?`Occupied (${labEndpoints()[p.attachments[0]]?.name??'1 attached'})`:`${p.attachments.length} attached`:'Available';
    return opt(p.id,`${p.name} · ${p.mode} · ${occ}`,p.id===localTarget);
  }).join('');
  const currentAtt=id?endpointAttachment(id):null;
  form('Attach or move endpoint',`${select('Endpoint','endpoint',endpointOptions)}<div id="attach-ep-preview" class="ep-preview-bar"></div>${select('Destination port','port',portOptions)}<div class="attach-new-row"><button type="button" id="create-and-attach-btn" class="subtle">+ Create &amp; attach new endpoint</button></div>${currentAtt?'<button type="submit" formnovalidate id="detach" class="danger">Disconnect endpoint</button>':''}`,async (f,commit,submitter)=>{if(submitter?.id==='detach'){await commit(`/endpoints/${id}/attachment`,'DELETE');return 'Endpoint disconnected';}const d=data(f);await commit(`/endpoints/${d.endpoint}/attachment`,'PUT',{port_id:d.port});},'Connect endpoint');
  const epSel=dialog.querySelector<HTMLSelectElement>('[name=endpoint]')!;
  const epPreview=dialog.querySelector<HTMLElement>('#attach-ep-preview')!;
  const syncAttachPreview=()=>{
    const ep=labEndpoints()[epSel.value];
    if(!ep){epPreview.innerHTML='';return;}
    const mac0=ep.sources[0]?.mac;
    epPreview.innerHTML=`${endpointIcon(ep)}<div class="ep-identity-text"><b>${esc(ep.name)}</b><small>${ep.sources.length} source${ep.sources.length===1?'':'s'}${mac0?` · ${esc(mac0)}`:''} · ${ep.active?'Traffic enabled':'Traffic disabled'}</small></div>`;
  };
  epSel.addEventListener('change',syncAttachPreview);
  syncAttachPreview();
  dialog.querySelector('#create-and-attach-btn')!.addEventListener('click',()=>{
    const chosenPort=dialog.querySelector<HTMLSelectElement>('[name=port]')?.value||port;
    dismissForm();
    editEndpoint(undefined,chosenPort);
  });
  const detach=dialog.querySelector('#detach');if(detach){const footer=dialog.querySelector('footer')!;footer.append(detach);footer.style.flexWrap='wrap';} // Connect stays first for implicit Enter; all actions fit narrow dialogs.
}
function editSwitchSettings(){const s=state!.switch;form('Switch settings',`<div class="form-grid">${input('System name','name',s.name)}${input('Contact','contact',s.contact)}${input('Location','location',s.location)}${input('Bridge base MAC','base_mac',s.base_mac)}${input('Management IP','management_ip',s.management_ip??'','text','placeholder="Auto (SNMP listen IP)"')}${input('MAC aging (sim s)','aging_seconds',s.aging_seconds,'number','min="10" max="1000000"')}${input('ARP aging (sim s)','arp_aging_seconds',s.arp_aging_seconds??300,'number','min="10" max="1000000"')}${input('Dynamic FDB capacity','fdb_limit',s.fdb_limit,'number','min="1" max="100000"')}</div><div class="checks">${check('Enable LLDP','lldp_enabled',s.lldp_enabled)}</div>`,async (f,commit)=>{const d=data(f);await commit('/switch','PATCH',{name:d.name,contact:d.contact,location:d.location,base_mac:d.base_mac,management_ip:String(d.management_ip).trim()||null,lldp_enabled:!!d.lldp_enabled,aging_seconds:Number(d.aging_seconds),arp_aging_seconds:Number(d.arp_aging_seconds),fdb_limit:Number(d.fdb_limit)});});}
function addSwitch(){
  const existingIds=new Set(topology.switches.map(sw=>sw.id));
  let nextNum=1;
  while(existingIds.has(`sw-${nextNum}`))nextNum++;
  const cur=state,srcId=activeSwitch;
  const curSw=srcId?topology.switches.find(sw=>sw.id===srcId):undefined;
  const hasAccess=cur?(curSw?.has_snmp_access??(Object.keys(cur.credentials).length>0||!!cur.switch.identity.sys_object_id)):false;
  const hasRadius=cur?(curSw?.has_radius_settings??(cur.radius.servers.length>0||cur.radius.accounting.enabled||cur.radius.accounting.targets.length>0||cur.radius.dynamic_authorization.enabled||cur.radius.dynamic_authorization.senders.length>0)):false;
  const hasVlans=cur?(curSw?.has_custom_vlans??Object.keys(cur.vlans).some(v=>Number(v)!==1)):false;
  const copyChecks=cur&&srcId?`${can('security:write')?`${check(`Copy SNMP access from ${esc(cur.switch.name)}`,'copy_access',hasAccess)}${check(`Copy RADIUS settings from ${esc(cur.switch.name)}`,'copy_radius',hasRadius)}`:''}${check(`Copy VLAN definitions from ${esc(cur.switch.name)}`,'copy_vlans',hasVlans)}`:'';
  const fixedSnmp=labFixedPorts().snmp;
  const wasEmpty=topology.switches.length===0;
  form('Add virtual switch',`<div class="form-grid">${input('Switch name','name',`Switch ${nextNum}`,'text','required maxlength="255"')}${input('Switch ID','id','','text',`maxlength="64" placeholder="Auto (e.g. sw-${nextNum})"`)}${input('Initial ports','port_count',8,'number','min="0" max="256" required')}${input('Base MAC','base_mac','','text','placeholder="Auto unique MAC"')}${input('Management IP','management_ip','','text','placeholder="e.g. 10.0.1.12"')}${input('SNMP listen IP','snmp_host','','text','placeholder="Defaults to management IP"')}${fixedSnmp?`<div class="kv"><span>SNMP UDP port</span><code>${fixedSnmp}</code></div>`:input('SNMP UDP port','snmp_port',161,'number','min="1" max="65535"')}${input('sysObjectID','sys_object_id','','text','placeholder="e.g. 1.3.6.1.4.1.x.y"')}</div><div class="checks">${check('Enable LLDP','lldp_enabled',true)}${check('Enable SNMP listener','snmp_enabled',false)}${copyChecks}</div><p class="hint">Host-network mode: assign distinct host IPs to share UDP 161.</p>`,async f=>{
    const d=data(f),body:any={name:d.name,port_count:Number(d.port_count),lldp_enabled:!!d.lldp_enabled,snmp_enabled:!!d.snmp_enabled};
    if(String(d.id).trim())body.id=String(d.id).trim();
    if(String(d.base_mac).trim())body.base_mac=String(d.base_mac).trim();
    if(String(d.management_ip).trim())body.management_ip=String(d.management_ip).trim();
    if(String(d.snmp_host).trim())body.snmp_host=String(d.snmp_host).trim();
    if(!fixedSnmp&&d.snmp_port)body.snmp_port=Number(d.snmp_port);
    if(String(d.sys_object_id).trim())body.sys_object_id=String(d.sys_object_id).trim();
    if(srcId&&d.copy_access)body.copy_snmp_access_from=srcId;
    if(srcId&&d.copy_radius)body.copy_radius_settings_from=srcId;
    if(srcId&&d.copy_vlans)body.copy_vlans_from=srcId;
    const result=await api('/switches','POST',{...body,expected_configuration_revision:labRevision()});
    if(result?.id){setActiveSwitch(result.id);if(wasEmpty)page='overview';}
    await refresh();
    return `Added switch ${body.name}`;
  },'Create switch',labRevision());
}
function copySwitchSettingsDialog(preset:'snmp'|'radius'|'vlans'='radius',targetSwitchId=activeSwitch){
  if(!targetSwitchId)return;
  const targetSw=topology.switches.find(sw=>sw.id===targetSwitchId);
  const others=topology.switches.filter(sw=>sw.id!==targetSwitchId);
  if(!targetSw||!others.length){toast('Add another switch first to copy settings.',true);return;}
  const preferredSource=others.find(sw=>preset==='radius'?sw.has_radius_settings:preset==='vlans'?sw.has_custom_vlans:sw.has_snmp_access)?.id??others[0].id;
  const rev=targetSwitchId===activeSwitch&&state?state.configuration_revision:targetSw.configuration_revision;
  form(`Copy settings to ${esc(targetSw.name)}`,`${select('Source switch','source_switch_id',others.map(sw=>opt(sw.id,`${sw.name} (${sw.id}) · ${sw.vlan_count} VLAN${sw.vlan_count===1?'':'s'}`,sw.id===preferredSource)).join(''))}<div class="checks">${check('VLAN definitions','copy_vlans',preset==='vlans')}${check('RADIUS settings','copy_radius',preset==='radius')}${check('SNMP access','copy_snmp',preset==='snmp')}</div><p class="hint">Preserves ${esc(targetSw.name)}'s listen IPs/ports, NAS identity, port assignments, and existing VLAN SVI IPs; marks configuration unsaved.</p>`,async (f,commit)=>{
    const d=data(f),snmp=!!d.copy_snmp,radius=!!d.copy_radius,vlansCopy=!!d.copy_vlans;
    if(!snmp&&!radius&&!vlansCopy)throw Error('Select VLANs, SNMP access, RADIUS settings, or a combination to copy.');
    await commit(`/switches/${encodeURIComponent(targetSwitchId)}/copy-settings`,'POST',{source_switch_id:d.source_switch_id,snmp,radius,vlans:vlansCopy},rev);
    const chosen=[vlansCopy&&'VLANs',snmp&&'SNMP',radius&&'RADIUS'].filter(Boolean) as string[];
    return `Copied ${chosen.join(', ')} to ${targetSw.name}`;
  },'Copy settings',rev);
}
function manageSwitchDialog(id:string){
  hideTooltip();
  const sw=topology.switches.find(x=>x.id===id);
  if(!sw)return;
  const multi=topology.switches.length>1;
  const off=sw.powered_on===false;
  dialog.innerHTML=`<div><div class="dialog-head"><h2>Manage · ${esc(sw.name)}</h2><button type="button" class="close" aria-label="Close dialog" data-tooltip="Close dialog">${uiIcon('x')}</button></div><div class="dialog-body"><div class="target-strip"><code>${esc(sw.id)}</code> · <code>${esc(sw.base_mac)}</code> · ${off?'Powered off':`${sw.ports_up}/${sw.port_count} ports up`}</div><div class="manage-actions"><button type="button" id="sw-manage-open" class="btn-with-icon">${uiIcon('arrow-up-right')} ${sw.id===activeSwitch?'Open overview':'Open switch'}</button>${off?`<button type="button" id="sw-manage-power-on" class="primary btn-with-icon">${uiIcon('power')} Power on switch</button>`:`<button type="button" id="sw-manage-shutdown" class="danger btn-with-icon">${uiIcon('power')} Shut down switch…</button><button type="button" id="sw-manage-reboot" class="btn-with-icon">${uiIcon('rotate-ccw')} Reboot switch…</button>`}${multi&&can('security:write')?`<button type="button" id="sw-manage-copy" class="btn-with-icon">${uiIcon('copy-switch')} Copy settings from switch…</button>`:''}</div></div><footer><button type="button" id="sw-manage-delete" class="danger footer-danger">Delete switch…</button><button type="button" class="cancel">Done</button></footer></div>`;
  dialog.querySelector('.close')!.addEventListener('click',dismissForm);
  dialog.querySelector('.cancel')!.addEventListener('click',dismissForm);
  dialog.oncancel=e=>{e.preventDefault();dismissForm();};
  dialog.querySelector('#sw-manage-open')!.addEventListener('click',async()=>{dismissForm();setActiveSwitch(id);page='overview';await refresh();});
  dialog.querySelector('#sw-manage-shutdown')?.addEventListener('click',()=>openShutdownSwitch(id));
  dialog.querySelector('#sw-manage-power-on')?.addEventListener('click',()=>openPowerOnSwitch(id));
  dialog.querySelector('#sw-manage-reboot')?.addEventListener('click',()=>openRebootSwitch(id));
  dialog.querySelector('#sw-manage-copy')?.addEventListener('click',()=>copySwitchSettingsDialog('radius',id));
  dialog.querySelector('#sw-manage-delete')?.addEventListener('click',()=>openDeleteSwitch(id));
  if(!dialog.open)dialog.showModal();
}
async function addLink(){
  if(topology.switches.length<2){toast('Add at least two switches before creating an inter-switch link.',true);return;}
  const swStates=new Map<string,State>();
  const fetched=await Promise.all(topology.switches.map(sw=>api(`/switches/${encodeURIComponent(sw.id)}`)));
  topology.switches.forEach((sw,i)=>swStates.set(sw.id,fetched[i]));
  const freePorts=(sid:string)=>{
    const st=swStates.get(sid);
    if(!st)return [];
    return values(st.ports).filter(p=>!p.link&&!p.attachments.length).sort((a,b)=>a.bridge_port-b.bridge_port);
  };
  const swOptions=(chosen:string)=>topology.switches.map(sw=>opt(sw.id,`${sw.name} (${sw.id})`,sw.id===chosen)).join('');
  const portOptions=(sid:string)=>{
    const free=freePorts(sid);
    return free.length?free.map(p=>opt(p.id,`${p.name} (PVID ${p.pvid}, allowed ${p.admitted.join(',')})`)).join(''):opt('','No free ports available');
  };
  const firstA=topology.switches[0].id,firstB=topology.switches[1].id;
  form('Connect switches',`<div class="form-grid">${select('Switch A','a_switch_id',swOptions(firstA))}${select('Port A','a_port_id',portOptions(firstA))}${select('Switch B','b_switch_id',swOptions(firstB))}${select('Port B','b_port_id',portOptions(firstB))}${input('Speed (Mbps)','speed_mbps',1000,'number','min="1" max="400000" required')}${input('Label','label','','text','maxlength="128" placeholder="e.g. Core-Access trunk"')}</div><div class="checks">${check('Link enabled','admin_up',true)}${check('Manually STP-blocked','stp_blocked',false)}</div><div id="link-vlan-options"></div><p class="hint">Free ports only · redundant rings auto-block via STP.</p>`,async (f,commit)=>{
    const d=data(f);
    if(!d.a_port_id||!d.b_port_id)throw Error('Select a free port on both switches.');
    await commit('/links','POST',{a_switch_id:d.a_switch_id,a_port_id:d.a_port_id,b_switch_id:d.b_switch_id,b_port_id:d.b_port_id,speed_mbps:Number(d.speed_mbps),admin_up:!!d.admin_up,stp_blocked:!!d.stp_blocked,label:String(d.label??''),admit_common_vlans:!!d.admit_common_vlans},labRevision());
    return 'Inter-switch link connected';
  },'Connect link',labRevision());
  const selA=dialog.querySelector<HTMLSelectElement>('[name=a_switch_id]')!,portA=dialog.querySelector<HTMLSelectElement>('[name=a_port_id]')!;
  const selB=dialog.querySelector<HTMLSelectElement>('[name=b_switch_id]')!,portB=dialog.querySelector<HTMLSelectElement>('[name=b_port_id]')!;
  const vlanSlot=dialog.querySelector<HTMLElement>('#link-vlan-options')!;
  const syncVlanOptions=()=>{
    const stA=swStates.get(selA.value),stB=swStates.get(selB.value);
    if(!stA||!stB||selA.value===selB.value){vlanSlot.innerHTML='';return;}
    const vidsA=new Set(Object.values(stA.vlans).map(v=>v.vid));
    const vidsB=new Set(Object.values(stB.vlans).map(v=>v.vid));
    const common=[...vidsA].filter(v=>v!==1&&vidsB.has(v)).sort((a,b)=>a-b);
    const onlyA=[...vidsA].filter(v=>!vidsB.has(v)).sort((a,b)=>a-b);
    const onlyB=[...vidsB].filter(v=>!vidsA.has(v)).sort((a,b)=>a-b);
    const parts:string[]=[];
    if(common.length)parts.push(check(`Admit common VLANs as tagged trunk (${common.join(', ')})`,'admit_common_vlans',true));
    if(onlyA.length||onlyB.length){
      const single:string[]=[];
      if(onlyA.length)single.push(`${stA.switch.name} (${onlyA.join(', ')})`);
      if(onlyB.length)single.push(`${stB.switch.name} (${onlyB.join(', ')})`);
      parts.push(`<p class="hint">VLANs only on one switch will not cross this link: ${esc(single.join('; '))}.</p>`);
    }
    vlanSlot.innerHTML=parts.join('');
  };
  selA.addEventListener('change',()=>{portA.innerHTML=portOptions(selA.value);syncVlanOptions();});
  selB.addEventListener('change',()=>{portB.innerHTML=portOptions(selB.value);syncVlanOptions();});
  syncVlanOptions();
}
function editLink(id:string){
  const l=topology.links.find(x=>x.id===id);
  if(!l)return;
  form(`Edit link · ${esc(l.a_switch_name)} ↔ ${esc(l.b_switch_name)}`,`<div class="target-strip">${esc(l.a_switch_name)}:${esc(l.a_port_name)} ↔ ${esc(l.b_switch_name)}:${esc(l.b_port_name)}</div><div class="form-grid">${input('Speed (Mbps)','speed_mbps',l.speed_mbps,'number','min="1" max="400000" required')}${input('Label','label',l.label,'text','maxlength="128" placeholder="e.g. Core-Access trunk"')}</div><div class="checks">${check('Link enabled','admin_up',l.admin_up)}${check('Manually STP-blocked','stp_blocked',l.stp_blocked)}</div>`,async (f,commit)=>{
    const d=data(f);
    await commit(`/links/${encodeURIComponent(id)}`,'PATCH',{speed_mbps:Number(d.speed_mbps),label:String(d.label??''),admin_up:!!d.admin_up,stp_blocked:!!d.stp_blocked},labRevision());
    return 'Link updated';
  },'Apply',labRevision());
}
// Quick setup applies changes in order. A retry edits the credential/group created by this dialog.
function quickSetup(){const cur=state!,s=cur.switch;let revision=cur.configuration_revision;
  let credentialId=quickSetupCredential&&cur.credentials[quickSetupCredential]?quickSetupCredential:undefined;
  let groupId=quickSetupGroup&&cur.groups[quickSetupGroup]?quickSetupGroup:undefined;
  form('Quick SNMP setup',`<div class="form-grid">${select('SNMP protocol','quick_version',opt('2c','SNMPv2c (community)',true)+opt('3','SNMPv3 (authPriv · SHA-256 / AES-128)',false))}${input('sysObjectID','oid',s.identity.sys_object_id??'','text','required placeholder="e.g. 1.3.6.1.4.1.x.y"')}</div><div id="quick-setup-fields" class="form-grid"></div>`,async (f,commit)=>{
    const d=data(f);
    const viewId=defaultViewId();
    if(!viewId)throw Error('Create at least one OID view before running Quick setup.');
    const apply=async(name:string,path:string,method:string,body:unknown)=>{
      try{const result=await commit(path,method,body,revision);if(result)revision=result.configuration_revision;return result;}
      catch(err){throw Error(`${name}: ${(err as Error).message}`);}
    };
    if(!await apply('System object ID','/switch','PATCH',{identity:{sys_descr:s.identity.sys_descr,sys_object_id:String(d.oid).trim()}}))return;
    if(d.quick_version==='3'){
      const rw=d.quick_access==='read-write';
      const group=await apply('VACM group',groupId?`/snmp/groups/${encodeURIComponent(groupId)}`:'/snmp/groups',groupId?'PUT':'POST',{label:`${d.username} (${rw?'RW':'RO'})`,minimum_security_level:'authPriv',polling:{enabled:true,view_id:viewId,networks:[]},writing:{enabled:rw,view_id:rw?viewId:null,networks:[]}});
      if(!group)return;
      quickSetupGroup=groupId=group.id;
      const credential=await apply('SNMPv3 user',credentialId?`/snmp/credentials/${encodeURIComponent(credentialId)}`:'/snmp/credentials',credentialId?'PUT':'POST',{label:`SNMPv3 ${d.username}`,version:'3',username:d.username,security_level:'authPriv',auth_protocol:'sha256',priv_protocol:'aes128',auth_key:d.auth_key,priv_key:d.priv_key,group_id:groupId,enabled:true});
      if(!credential)return;
      quickSetupCredential=credentialId=credential.id;
    }else{
      const credential=await apply('Community',credentialId?`/snmp/credentials/${encodeURIComponent(credentialId)}`:'/snmp/credentials',credentialId?'PUT':'POST',{label:'Read-only community',version:'2c',community:d.community,enabled:true,polling:{enabled:true,view_id:viewId,networks:[]},writing:{enabled:false,view_id:null,networks:[]}});
      if(!credential)return;
      quickSetupCredential=credentialId=credential.id;
    }
    if(!await apply('Enable SNMP','/snmp/settings','PATCH',{enabled:true}))return;
    const status=await api('/snmp/status');
    if(!status.ready){
      const message=status.reason==='listener_bind_failed'
        ? 'Could not bind the SNMP listener. Free the UDP port and retry, or check the listen address and port under SNMP service → Configure.'
        : `SNMP listener is not ready (${status.reason}). Check SNMP service and retry.`;
      throw Error(`Enable SNMP: ${message} Nothing was saved to startup configuration.`);
    }
    if(!await apply('Save configuration','/switch/save','POST',{}))return;
    quickSetupCredential=undefined;quickSetupGroup=undefined;
    return 'SNMP is set up and saved';
  },'Set up SNMP');
  const ver=dialog.querySelector<HTMLSelectElement>('[name=quick_version]')!,fields=dialog.querySelector<HTMLDivElement>('#quick-setup-fields')!;
  const renderQuick=()=>{
    if(ver.value==='3'){
      fields.innerHTML=`${input('Username','username','monitor','text','required')}${select('VACM access','quick_access',opt('read','Read-only (all/iso view)',true)+opt('read-write','Read/write (all/iso view)',false))}${secretInput('Authentication passphrase (SHA-256)','auth_key','required minlength="8" autocomplete="new-password" placeholder="≥ 8 characters (RFC 3414)"')}${secretInput('Privacy passphrase (AES-128)','priv_key','required minlength="8" autocomplete="new-password" placeholder="≥ 8 characters (RFC 3414)"')}`;
    }else{
      fields.innerHTML=secretInput('Read-only community','community','required autocomplete="new-password"');
    }
  };
  ver.addEventListener('change',renderQuick);renderQuick();
}
function editIdentity(){const cur=state!,s=cur.switch;form('SNMP identity',`<div class="form-grid">${input('sysObjectID','oid',s.identity.sys_object_id??'','text','placeholder="e.g. 1.3.6.1.4.1.x.y (blank disables)"')}${input('Description','descr',s.identity.sys_descr)}${select('BRIDGE-MIB VLAN','legacy_vlan',values(cur.vlans).map(v=>opt(v.vid,`${v.vid} · ${v.name}`,v.vid===s.legacy_vlan)).join(''))}${input('Notification queue capacity','queue_limit',s.queue_limit,'number','min="1" max="10000"')}</div>`,async (f,commit)=>{const d=data(f);await commit('/switch','PATCH',{identity:{sys_descr:d.descr,sys_object_id:d.oid||null},legacy_vlan:Number(d.legacy_vlan),queue_limit:Number(d.queue_limit)});});}
function credentialData(d:Record<string,FormDataEntryValue>){
  const payload:any={label:d.label,version:d.version};
  if(d.version==='2c'){if(d.community)payload.community=d.community;}
  else{payload.username=d.username;payload.security_level=d.security_level;if(d.auth_protocol)payload.auth_protocol=d.auth_protocol;if(d.priv_protocol)payload.priv_protocol=d.priv_protocol;if(d.auth_key)payload.auth_key=d.auth_key;if(d.priv_key)payload.priv_key=d.priv_key;}
  return payload;
}
function credentialProtocol(container:HTMLElement,version:string,c?:any){
  if(version==='2c'){container.innerHTML=secretInput('Community','community',`autocomplete="new-password"${c?' placeholder="Leave blank to keep saved"':''}`);return;}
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
      section.querySelector('.credential-secret')!.innerHTML=active?secretInput(label,`${use}_key`,`autocomplete="new-password" placeholder="${c?'Leave blank to keep saved':'≥ 8 characters (RFC 3414)'}"`):'';
    }
    showWarning();
  };
  auth.addEventListener('change',showWarning);priv.addEventListener('change',showWarning);
  level.addEventListener('change',renderKeys);renderKeys();
}
function accessEditor(container:HTMLElement,policy:any,initialMode:'none'|'read'|'read-write'|'write'='read'){
  const saved=policy??defaultAccess();
  const preferredView=defaultViewId();
  const startMode=policy?accessMode(saved):(preferredView?initialMode:'none');
  container.innerHTML=select('Access','access_mode',['none','read','read-write','write'].map(m=>opt(m,{'none':'None (traps only)','read':'Read','read-write':'Read/write','write':'Write only'}[m],m===startMode)).join(''))+
    (['polling','writing'] as const).map(use=>{
      const p=saved[use],label=use==='polling'?'Read':'Write',views=values(state!.views);
      const selectedView=policy?p.view_id:(use==='polling'?(preferredView??p.view_id):null);
      const options=(use==='writing'?opt('','Select a view',selectedView===null):'')+(selectedView!==null&&!views.some(v=>v.id===selectedView)?opt(selectedView,'Missing view',true):'')+views.map(v=>opt(v.id,v.name,v.id===selectedView)).join('');
      return `<div data-access-section="${use}" class="form-grid">${select(`${label} view`,`${use}_view`,options)}${input(`${label} source CIDRs`,`${use}_networks`,p.networks.join(', '),'text','placeholder="Any source IP"')}</div>`;
    }).join('');
  const mode=container.querySelector<HTMLSelectElement>('[name=access_mode]')!;
  const writeSel=container.querySelector<HTMLSelectElement>('[name=writing_view]')!;
  const active=(use:string)=>use==='polling'?['read','read-write'].includes(mode.value):['write','read-write'].includes(mode.value);
  const show=(autoSelectWrite=false)=>{
    if(autoSelectWrite&&active('writing')&&writeSel.value===''){
      const def=defaultViewId();
      if(def&&[...writeSel.options].some(o=>o.value===def))writeSel.value=def;
    }
    container.querySelectorAll<HTMLElement>('[data-access-section]').forEach(el=>el.style.display=active(el.dataset.accessSection!)?'':'none');
  };
  mode.addEventListener('change',()=>show(true));show(false);
  return ()=>{
    const result:any={};
    for(const use of ['polling','writing'] as const){
      const before=saved[use],enabled=active(use),patch:any={};
      if(enabled!==before.enabled)patch.enabled=enabled;
      if(enabled){
        const value=container.querySelector<HTMLSelectElement>(`[name=${use}_view]`)!.value;
        const view_id=use==='writing'?(value||null):value;
        const networks=container.querySelector<HTMLInputElement>(`[name=${use}_networks]`)!.value.split(',').map(v=>v.trim()).filter(Boolean);
        if(view_id!==before.view_id||(!policy&&enabled))patch.view_id=view_id;
        if(JSON.stringify(networks)!==JSON.stringify(before.networks))patch.networks=networks;
      }
      if(Object.keys(patch).length)result[use]=patch;
    }
    return result;
  };
}
function editCredential(id?:string,initialVersion='2c'){
  const cur=state!;
  const c=id?cur.credentials[id]:undefined,consumers=c?values(cur.targets).filter(t=>t.credential_id===id):[];
  let readAccess=()=>({});
  form(c?'Edit credential':initialVersion==='3'?'Add user':'Add community',`${c&&consumers.length?`<p class="hint">Trap destinations: ${esc(consumers.map(destinationLabel).join(', '))}.</p>`:c?'<p class="hint">Trap destinations: none.</p>':''}<div class="form-grid">${input('Label','label',c?.label??'','text','required')}${select('SNMP version','version',opt('2c','v2c',(c?.version??initialVersion)==='2c')+opt('3','v3',(c?.version??initialVersion)==='3'))}</div><div id="credential-protocol" class="form-grid"></div><div id="credential-access"></div>${check('Credential enabled','enabled',c?.enabled??true)}`,async (f,commit)=>{
    const d=data(f),payload:any={...credentialData(d),enabled:!!d.enabled};
    const converting=!!c&&d.version!==c.version;
    let revision:number|undefined;
    let createdGroupId:string|undefined;
    if(d.version==='3'){
      const choice=String(d.group_choice);
      if(converting&&choice==='')throw Error('Choose incoming access for the protocol change.');
      if(choice==='keep')payload.access_transfer='keep';
      else if(converting&&choice==='none')payload.access_transfer='none';
      else if(choice==='create:read'||choice==='create:read-write'){
        const viewId=defaultViewId();
        if(!viewId)throw Error('Create an OID view before creating a VACM group.');
        if(!String(d.username??'').trim())throw Error('Username is required for SNMPv3 users.');
        if((!c||converting)&&d.security_level!=='noAuthNoPriv'&&String(d.auth_key??'').length<8)throw Error('Authentication passphrase must be at least 8 characters (RFC 3414).');
        if((!c||converting)&&d.security_level==='authPriv'&&String(d.priv_key??'').length<8)throw Error('Privacy passphrase must be at least 8 characters (RFC 3414).');
        const rw=choice==='create:read-write';
        const created=await commit('/snmp/groups','POST',{
          label:`${String(d.label).trim()} (${rw?'RW':'RO'})`,
          minimum_security_level:d.security_level,
          polling:{enabled:true,view_id:viewId,networks:[]},
          writing:{enabled:rw,view_id:rw?viewId:null,networks:[]},
        },revision);
        if(!created)return;
        createdGroupId=created.id;
        revision=created.configuration_revision;
        payload.group_id=createdGroupId;
      }else{
        const group_id=choice==='none'?null:choice.slice(6);
        if(converting||!c||group_id!==c.group_id)payload.group_id=group_id;
      }
    }else if(converting){
      if(!d.access_transfer)throw Error('Choose incoming access for the protocol change.');
      payload.access_transfer=d.access_transfer;
    }else Object.assign(payload,readAccess());
    try{
      await commit(id?`/snmp/credentials/${id}`:'/snmp/credentials',id?'PUT':'POST',payload,revision);
    }catch(err){
      if(createdGroupId&&revision!==undefined){try{await api(`/snmp/groups/${encodeURIComponent(createdGroupId)}`,'DELETE',{expected_configuration_revision:revision});await refresh();}catch{/* best-effort rollback */}}
      throw err;
    }
  },'Apply',cur.configuration_revision,dismissForm,id?{label:'Delete',onClick:()=>openDeleteRecord('delete-credential',id)}:undefined);
  const protocol=dialog.querySelector<HTMLDivElement>('#credential-protocol')!,version=dialog.querySelector<HTMLSelectElement>('[name=version]')!,access=dialog.querySelector<HTMLDivElement>('#credential-access')!;
  function renderAccess(){
    const converting=!!c&&version.value!==c.version;
    if(version.value==='3'){
      const defView=defaultViewId();
      const viewName=defView?(cur.views[defView]?.name??defView):'';
      const selected=converting?'':c?(c.group_id?`group:${c.group_id}`:'none'):(defView?'create:read':'none');
      const inlineCreate=defView?opt('create:read',`Create matching Read-Only group (${viewName} view)`,selected==='create:read')+opt('create:read-write',`Create matching Read-Write group (${viewName} view)`,selected==='create:read-write'):'';
      access.innerHTML=select('Group','group_choice',(converting?opt('','Choose incoming access',true)+opt('keep','Keep current access (create group)'):'')+inlineCreate+opt('none','None (traps only)',selected==='none')+values(cur.groups).map(g=>opt(`group:${g.id}`,`${g.label} · ${accessLabel(g)} · minimum ${g.minimum_security_level}`,selected===`group:${g.id}`)).join(''))+'<p class="hint" id="group-profile-hint"></p>';
      const group=access.querySelector<HTMLSelectElement>('[name=group_choice]')!;
      group.required=converting;
      const hint=()=>{
        const profile=protocol.querySelector<HTMLSelectElement>('[name=security_level]')!.value,g=cur.groups[group.value.slice(6)],levels=['noAuthNoPriv','authNoPriv','authPriv'];
        const el=access.querySelector<HTMLElement>('#group-profile-hint')!;
        if(g&&levels.indexOf(profile)<levels.indexOf(g.minimum_security_level))el.textContent="This user's security level does not meet the group's minimum; incoming management is unavailable.";
        else el.textContent='';
        el.hidden=!el.textContent;
      };
      group.addEventListener('change',hint);protocol.onchange=hint;hint();
    }else{
      protocol.onchange=null;
      if(converting){
        access.innerHTML=select('Incoming access','access_transfer',opt('','Choose incoming access',true)+opt('keep','Keep current access')+opt('none','None (traps only)'))+'<p class="hint">Keeping access copies the group policy into this community. Access can become usable even if the old user did not meet the group minimum.</p>';
        access.querySelector<HTMLSelectElement>('[name=access_transfer]')!.required=true;
      }else readAccess=accessEditor(access,c,'read');
    }
  }
  const renderProtocol=()=>{credentialProtocol(protocol,version.value,c?.version===version.value?c:undefined);renderAccess();};
  version.addEventListener('change',renderProtocol);renderProtocol();
}
function editGroup(id?:string){
  const cur=state!;
  const g=id?cur.groups[id]:undefined,members=values(cur.credentials).filter(c=>c.version==='3'&&c.group_id===id);
  let readAccess=()=>({});
  form(g?'Edit group':'Add group',`${input('Label','label',g?.label??'','text','required')}${select('Minimum security level','minimum_security_level',securityOptions(g?.minimum_security_level??'authPriv'))}<div id="group-access"></div><p class="hint">Members: ${esc(members.map(c=>`${c.label} (${c.security_level}${c.enabled?'':', disabled'})`).join(', ')||'none')}.</p><p class="hint" id="group-members-hint"></p>`,async (f,commit)=>{
    const d=data(f);await commit(id?`/snmp/groups/${id}`:'/snmp/groups',id?'PUT':'POST',{label:d.label,minimum_security_level:d.minimum_security_level,...readAccess()});
  },'Apply',cur.configuration_revision,dismissForm,id?{label:'Delete',onClick:()=>openDeleteRecord('delete-group',id)}:undefined);
  readAccess=accessEditor(dialog.querySelector<HTMLDivElement>('#group-access')!,g);
  const minimum=dialog.querySelector<HTMLSelectElement>('[name=minimum_security_level]')!;
  const showMismatch=()=>{
    const levels=['noAuthNoPriv','authNoPriv','authPriv'],below=members.filter(c=>levels.indexOf(c.security_level)<levels.indexOf(minimum.value));
    const el=dialog.querySelector<HTMLElement>('#group-members-hint')!;
    el.textContent=below.length?`Below selected minimum: ${below.map(c=>c.label).join(', ')}. These users cannot use this group's incoming access.`:'';
    el.hidden=!el.textContent;
  };
  minimum.addEventListener('change',showMismatch);showMismatch();
}
function editTarget(id?:string){
  const cur=state!;
  const t=id?cur.targets[id]:undefined,initial=t?cur.credentials[t.credential_id]:undefined;
  form(t?'Edit trap destination':'Add trap destination',`<div class="form-grid">${input('Destination IP address','address',t?.address??'127.0.0.1','text','required')}${input('UDP port','port',t?.port??162,'number','min="1" max="65535"')}${select('SNMP version','version',opt('2c','v2c',initial?.version!=='3')+opt('3','v3',initial?.version==='3'))}${select('Credential','credential_mode',opt('existing','Select existing')+opt('new','Create new'))}</div><div id="target-credential"></div>${input('Local source IP','source_address',t?.source_address??'','text','placeholder="Auto"')}<div class="checks">${check('Destination enabled','enabled',t?.enabled??true)}${['coldStart','linkUp','linkDown'].map(kind=>check(kind,kind,t?.types.includes(kind)??true)).join('')}${check('lldpRemTablesChange','lldpRemTablesChange',t?.types.includes('lldpRemTablesChange')??false)}</div>`,async (f,commit)=>{
    const d=data(f);const payload:any={address:d.address,port:Number(d.port),source_address:d.source_address||null,enabled:!!d.enabled,types:['coldStart','linkUp','linkDown','lldpRemTablesChange'].filter(k=>d[k])};
    if(d.credential_mode==='new')payload.new_credential=credentialData(d);else payload.credential_id=d.credential_id;
    await commit(id?`/notifications/targets/${id}`:'/notifications/targets',id?'PUT':'POST',payload);
  },'Apply',cur.configuration_revision,dismissForm,id?{label:'Delete',onClick:()=>openDeleteRecord('delete-target',id)}:undefined);
  const version=dialog.querySelector<HTMLSelectElement>('[name=version]')!,mode=dialog.querySelector<HTMLSelectElement>('[name=credential_mode]')!,fields=dialog.querySelector<HTMLDivElement>('#target-credential')!;
  function renderChoice(){
    const choices=values(cur.credentials).filter(c=>c.version===version.value);
    if(!choices.length)mode.value='new';
    if(mode.value==='existing')fields.innerHTML=select('Saved credential','credential_id',choices.map(c=>opt(c.id,`${c.label}${c.enabled?'':' (disabled)'}`,c.id===t?.credential_id)).join(''));
    else{
      fields.innerHTML=`${input('Label','label','','text','required')}<div class="inline-protocol form-grid"></div><p class="hint">Trap-only credential (no incoming SNMP access).</p>`;
      // This fragment is recreated on every version/mode change; unsaved keys are not carried over.
      credentialProtocol(fields.querySelector<HTMLDivElement>('.inline-protocol')!,version.value);
    }
  }
  mode.addEventListener('change',renderChoice);version.addEventListener('change',renderChoice);renderChoice();
}

function editOidView(id?:string){
  const cur=state!;
  const v=id?cur.views[id]:undefined;
  form(v?'Edit OID view':'Add OID view',`${input('Name','name',v?.name??'','text','required')}${input('OID prefixes','includes',v?.includes.join(', ')??'1','text','placeholder="e.g. 1.3.6.1.2.1.2, 1.0.8802.1.1.2"')}<div class="mib-chips-wrap"><div class="mib-chips">${MIB_CHIPS.map((c,i)=>`<button type="button" class="chip" data-mib-chip="${i}">${esc(c.label)}</button>`).join('')}</div></div>`,async (f,commit)=>{
    const d=data(f);
    await commit(id?`/snmp/views/${id}`:'/snmp/views',id?'PUT':'POST',{...(id?{id}:{}),name:d.name,includes:String(d.includes).split(',').map(x=>x.trim()).filter(Boolean)});
  },'Apply',cur.configuration_revision,dismissForm,id?{label:'Delete',onClick:()=>openDeleteRecord('delete-view',id)}:undefined);
  const inp=dialog.querySelector<HTMLInputElement>('[name=includes]')!;
  const currentList=()=>inp.value.split(',').map(x=>x.trim()).filter(Boolean);
  const syncChips=()=>{
    const cur=new Set(currentList());
    dialog.querySelectorAll<HTMLButtonElement>('[data-mib-chip]').forEach(btn=>{
      const chip=MIB_CHIPS[Number(btn.dataset.mibChip)];
      btn.classList.toggle('active',chip.oids.every(o=>cur.has(o)));
    });
  };
  dialog.querySelectorAll<HTMLButtonElement>('[data-mib-chip]').forEach(btn=>btn.addEventListener('click',()=>{
    const chip=MIB_CHIPS[Number(btn.dataset.mibChip)];
    let list=currentList();
    const allPresent=chip.oids.every(o=>list.includes(o));
    if(allPresent){list=list.filter(o=>!chip.oids.includes(o));}
    else{
      if(chip.oids.length===1&&chip.oids[0]==='1'){list=['1'];}
      else{list=list.filter(o=>o!=='1');for(const o of chip.oids)if(!list.includes(o))list.push(o);}
    }
    inp.value=list.join(', ');
    syncChips();
  }));
  inp.addEventListener('input',syncChips);
  syncChips();
}
function recordReferences(action:string,id:string):string[]{
  if(action==='delete-endpoint'){
    const att=endpointAttachment(id);
    if(att)return [topology.switches.length>1?`Attached to ${att.switch_name} · ${att.port_name}`:`Attached to port ${att.port_name}`];
    return [];
  }
  if(!state)return [];
  if(action==='delete-credential'){
    return values(state.targets).filter(t=>t.credential_id===id).map(t=>`Trap destination ${destinationLabel(t)}`);
  }
  if(action==='delete-group'){
    return values(state.credentials).filter(c=>c.version==='3'&&c.group_id===id).map(c=>`SNMPv3 user "${c.label}" (${c.username})`);
  }
  if(action==='delete-view'){
    const refs:string[]=[];
    for(const c of values(state.credentials)){
      if(c.version!=='2c')continue;
      const roles:string[]=[];
      if(c.polling?.enabled&&c.polling.view_id===id)roles.push('Read');
      if(c.writing?.enabled&&c.writing.view_id===id)roles.push('Write');
      if(roles.length)refs.push(`SNMPv2c community "${c.label}" (${roles.join('/')} view)`);
    }
    for(const g of values(state.groups)){
      const roles:string[]=[];
      if(g.polling?.enabled&&g.polling.view_id===id)roles.push('Read');
      if(g.writing?.enabled&&g.writing.view_id===id)roles.push('Write');
      if(roles.length)refs.push(`SNMPv3 group "${g.label}" (${roles.join('/')} view)`);
    }
    return refs;
  }
  return [];
}
function openDeletePort(id:string){
  const p=state?.ports[id];
  if(!p)return;
  form(`Delete ${esc(p.name)}`,`<p>Delete <b>${esc(p.name)}</b> (ifIndex ${p.if_index})? Attached endpoints will be disconnected; library entries and supplicant profiles are kept.</p>`,async (_f,commit)=>{await commit(`/ports/${id}`,'DELETE');return 'Port deleted';},'Delete port');
}
function openDeleteSwitch(id:string){
  const sw=topology.switches.find(x=>x.id===id);
  if(!sw)return;
  form(`Delete ${esc(sw.name)}`,`<p>Delete virtual switch <b>${esc(sw.name)}</b> (<code>${esc(sw.id)}</code>) permanently? Any links connected to it will be disconnected, attached endpoints will return to the shared library, and its SNMP listener will stop.</p>`,async ()=>{
    await api(`/switches/${encodeURIComponent(id)}`,'DELETE',{expected_configuration_revision:labRevision()});
    if(activeSwitch===id){setActiveSwitch(null);}
    await refresh();
    return 'Switch deleted';
  },'Delete switch',labRevision());
}
function openRebootSwitch(id:string){
  const sw=topology.switches.find(x=>x.id===id);
  if(!sw)return;
  form(`Reboot ${esc(sw.name)}`,`<p>Restore saved configuration and reset dynamic MAC entries, counters, uptime, and SNMP boots on <b>${esc(sw.name)}</b> only. Connected peers will refresh link carrier and LLDP.</p>`,async (_f,commit)=>{await commit(`/switches/${encodeURIComponent(id)}/reboot`,'POST',{},sw.configuration_revision);return `Rebooted ${sw.name}`;},'Reboot switch',sw.configuration_revision);
}
function openShutdownSwitch(id:string){
  const sw=topology.switches.find(x=>x.id===id);
  if(!sw)return;
  form(`Shut down ${esc(sw.name)}`,`<p>Power off <b>${esc(sw.name)}</b>? Its SNMP and CoA listeners will stop, ports will go down, dynamic MAC and ARP tables will clear, and connected neighbor links will drop carrier.</p>`,async (_f,commit)=>{await commit(`/switches/${encodeURIComponent(id)}/shutdown`,'POST',{},sw.configuration_revision);return `Shut down ${sw.name}`;},'Shut down switch',sw.configuration_revision);
}
async function openPowerOnSwitch(id:string){
  const sw=topology.switches.find(x=>x.id===id);
  if(!sw)return;
  dismissForm();
  await api(`/switches/${encodeURIComponent(id)}/power-on`,'POST',{expected_configuration_revision:sw.configuration_revision});
  await refresh();
  toast(`Powered on ${sw.name}`);
}
async function openDeleteVlan(id:string){
  const p=await api(`/vlans/${id}/deletion-preview`);
  form(`Delete VLAN ${id}`,`<dl class="facts"><div><dt>PVID fallback → VLAN 1</dt><dd>${esc(p.fallback_ports.join(', ')||'None')}</dd></div><div><dt>Removed from ports</dt><dd>${esc(p.membership_ports.join(', ')||'None')}</dd></div></dl>`,async (_f,commit)=>{await commit(`/vlans/${id}`,'DELETE',{});},'Delete VLAN',p.configuration_revision);
}
function editVlan(id?:string){
  const cur=state!;
  const vidNum=id?Number(id):undefined;
  const existing=id?cur.vlans[id]:undefined;
  form(id?`Edit VLAN ${id}`:'Add VLAN',`<div class="form-grid">${!id?input('VLAN ID','vid','','number','min="1" max="4094" required'):''}${input('Name','name',existing?.name??'')}${input('SVI IPv4 address','svi_ip',existing?.svi_ip??'','text','placeholder="Optional, e.g. 10.10.20.1"')}</div><p class="hint">Assigning an SVI IP lets endpoints target this switch on this VLAN or route between VLANs that have SVIs on the same switch.</p>`,async (f,commit)=>{const d=data(f);const svi=String(d.svi_ip??'').trim()||null;await commit(!id?'/vlans':`/vlans/${id}`,!id?'POST':'PATCH',!id?{vid:Number(d.vid),name:d.name,...(svi?{svi_ip:svi}:{})}:{name:d.name,svi_ip:svi});},'Apply',cur.configuration_revision,dismissForm,id&&vidNum!==1?{label:'Delete VLAN',onClick:()=>openDeleteVlan(id)}:undefined);
}
function addStaticArp(){
  const cur=state!;
  const ports=values(cur.ports).sort((a,b)=>a.bridge_port-b.bridge_port);
  const vlansList=values(cur.vlans).sort((a,b)=>a.vid-b.vid);
  if(!ports.length){toast('Add a port before creating a static ARP entry.',true);return;}
  form('Add static ARP entry',`<div class="form-grid">${input('IPv4 address','ip_address','','text','required placeholder="e.g. 10.10.1.50"')}<div class="mac-field"><label>MAC address</label><div class="mac-input-row"><input name="mac" type="text" required placeholder="02:00:00:00:00:50"><button type="button" class="icon-btn icon-btn-sm gen-mac" aria-label="Generate MAC" data-tooltip="Generate random unicast MAC">${uiIcon('shuffle')}</button></div></div>${select('VLAN','vid',vlansList.map(v=>opt(v.vid,`${v.vid} · ${v.name}`,v.vid===1)).join(''))}${select('Port','port_id',ports.map(p=>opt(p.id,`${p.name} (ifIndex ${p.if_index})`)).join(''))}</div><p class="hint">Static ARP entries survive aging and dynamic ARP clear, and appear as static(4) in IP-MIB.</p>`,async (f,commit)=>{const d=data(f);await commit('/arp/static','POST',{ip_address:String(d.ip_address).trim(),mac:String(d.mac).trim(),vid:Number(d.vid),port_id:String(d.port_id)});return 'Static ARP entry saved';},'Save static ARP');
}
function clearArpDialog(){
  const cur=state!;
  form('Clear dynamic ARP entries',`${select('Port scope','port',opt('','All ports')+values(cur.ports).map(p=>opt(p.id,p.name)).join(''))}${select('VLAN scope','vid',opt('','All VLANs')+values(cur.vlans).map(v=>opt(v.vid,`${v.vid} · ${v.name}`)).join(''))}<p class="hint">Static ARP entries are kept.</p>`,async (f,commit)=>{const d=data(f);await commit('/arp/clear','POST',{port_id:d.port||null,vid:d.vid?Number(d.vid):null});return 'Dynamic ARP entries cleared';},'Clear dynamic ARP');
}
function confirmShutdown(){
  const cur=state!;
  const multi=topology.switches.length>1;
  form(multi?`Shut down ${esc(cur.switch.name)}`:'Shut down switch','<p>Power off this switch? Its SNMP and CoA listeners will stop, ports will go down, dynamic MAC and ARP tables will clear, and connected neighbor links will drop carrier.</p>',async (_f,commit)=>{await commit('/switch/shutdown','POST',{});return `Shut down ${cur.switch.name}`;},'Shut down switch');
}
function openDeleteRecord(action:string,id:string){
  const route=({'delete-endpoint':'endpoints','delete-credential':'snmp/credentials','delete-target':'notifications/targets','delete-view':'snmp/views','delete-group':'snmp/groups'} as any)[action];
  const refs=recordReferences(action,id);
  const refBox=refs.length?`<div class="ref-warning"><strong>Currently referenced by:</strong><ul>${refs.map(r=>`<li>${esc(r)}</li>`).join('')}</ul><small>Remove or reassign these references before deleting.</small></div>`:'<p>Permanently remove this record?</p>';
  form('Delete saved record',refBox,async (_f,commit)=>{await commit(`/${route}/${id}`,'DELETE',{});},'Delete record');
}
type MaterialReference = {
  kind:'endpoint'|'template'|'ca';
  label:string;
  detail?:string;
  roles:string[];
  onEdit?:()=>void;
};
function radiusMaterialReferences(id:string):MaterialReference[]{
  const refs:MaterialReference[]=[];
  const canEditSec=can('security:write');
  for(const ep of values(labEndpoints())){
    for(const src of ep.sources){
      if(!src.supplicant)continue;
      const roles:string[]=[];
      if(src.supplicant.trust_id===id)roles.push('Trust CA');
      if(src.supplicant.client_identity_id===id)roles.push('Client cert');
      if(src.supplicant.machine_client_identity_id===id)roles.push('Machine cert');
      if(roles.length){
        refs.push({
          kind:'endpoint',
          label:ep.name,
          detail:src.mac,
          roles,
          onEdit:canEditSec?()=>editSupplicant(ep.id,src.id):undefined,
        });
      }
    }
  }
  for(const t of values<any>(labTemplates())){
    const roles:string[]=[];
    if(t.profile?.trust_id===id)roles.push('Trust CA');
    if(t.profile?.client_identity_id===id)roles.push('Client cert');
    if(t.profile?.machine_client_identity_id===id)roles.push('Machine cert');
    if(roles.length){
      refs.push({
        kind:'template',
        label:t.label,
        roles,
        onEdit:canEditSec?()=>editRadiusTemplate(t.id):undefined,
      });
    }
  }
  for(const ca of values<any>(labCas())){
    if(ca.tls_verify==='trust_bundle'&&ca.tls_trust_id===id){
      refs.push({
        kind:'ca',
        label:ca.label,
        roles:['TLS trust'],
        onEdit:canEditSec?()=>editCaDialog(ca.id):undefined,
      });
    }
  }
  return refs;
}
function openDeleteRadiusRecord(action:string,id:string){
  if(action==='accounting-target-delete'){
    const target=state?.radius?.accounting?.targets?.find((t:any)=>t.id===id);
    const nameHtml=target?` <b>${esc(target.label)}</b> (<code>${esc(target.address)}:${target.port}</code>)`:' this accounting server';
    form('Delete accounting server',`<p>Delete${nameHtml}? Queued accounting work for this server is canceled.</p>`,async (_f,commit)=>{await commit(`/radius/accounting/targets/${encodeURIComponent(id)}`,'DELETE',{});},'Delete');
    return;
  }
  if(action==='dynamic-sender-delete'){
    const sender=state?.radius?.dynamic_authorization?.senders?.find((s:any)=>s.id===id);
    const nameHtml=sender?` <b>${esc(sender.label)}</b> (<code>${esc(sender.address)}</code>)`:' this dynamic authorization client';
    form('Delete dynamic authorization client',`<p>Delete${nameHtml}? Existing grants are retained.</p>`,async (_f,commit)=>{await commit(`/radius/dynamic/senders/${encodeURIComponent(id)}`,'DELETE',{});},'Delete');
    return;
  }
  if(action==='ca-delete'){
    const ca=labCas()[id];
    const linkedCsrs=values<any>(labMaterials()).filter(m=>isPendingCsr(m)&&m.enrollment_ca_id===id);
    const csrNote=linkedCsrs.length
      ?`<div class="ref-warning"><strong>Pending CSRs linked to this CA</strong><ul>${linkedCsrs.map(m=>`<li>${esc(m.label)}${m.enrollment_request_id?` (ReqID #${esc(m.enrollment_request_id)})`:''}</li>`).join('')}</ul><small>Pending CSRs are kept and retain their ReqID for manual import.</small></div>`
      :'';
    form('Delete certificate authority',`<p>Delete certificate authority${ca?` <b>${esc(ca.label)}</b>`:''}? Already-issued certificates are kept.</p>${csrNote}`,async (_f,commit)=>{await commit(`/radius/cas/${encodeURIComponent(id)}`,'DELETE',{});deleteDiscoveredCa(id);},'Delete');
    return;
  }
  if(action==='radius-server-delete'){
    const srv=state?.radius?.servers?.find((s:any)=>s.id===id);
    const nameHtml=srv?` <b>${esc(srv.label)}</b> (<code>${esc(srv.address)}:${srv.port}</code>)`:' this authentication server';
    form('Delete authentication server',`<p>Delete${nameHtml}? Active sessions are kept; new requests will use remaining servers.</p>`,async (_f,commit)=>{await commit(`/radius/servers/${encodeURIComponent(id)}`,'DELETE',{});},'Delete');
    return;
  }
  if(action==='radius-template-delete'){
    const tpl=labTemplates()[id];
    form('Delete supplicant template',`<p>Delete supplicant template${tpl?` <b>${esc(tpl.label)}</b>`:''}? Existing endpoint supplicant copies are kept.</p>`,async (_f,commit)=>{await commit(`/radius/templates/${encodeURIComponent(id)}`,'DELETE',{});},'Delete');
    return;
  }
  const m=labMaterials()[id];
  const title=m?(m.kind==='ca'?'Delete CA certificate':(isPendingCsr(m)?'Delete pending CSR':'Delete client certificate')):'Delete certificate';
  const refs=radiusMaterialReferences(id);
  const kindLabel=(k:MaterialReference['kind'])=>k==='endpoint'?'Endpoint':k==='template'?'Template':'CA';
  const body=refs.length
    ?`<div class="ref-warning"><strong>In use by</strong><ul class="ref-list">${refs.map((r,i)=>`<li class="ref-item"><span class="ref-item-main"><span class="ref-kind">${kindLabel(r.kind)}</span><b>${esc(r.label)}</b>${r.detail?`<code>${esc(r.detail)}</code>`:''}<span class="ref-role">· ${esc(r.roles.join(', '))}</span></span>${r.onEdit?`<button type="button" class="text-button ref-jump" data-ref-idx="${i}">Edit</button>`:''}</li>`).join('')}</ul><small>Reassign or remove these references before deleting${m?` "${esc(m.label)}"`:''}.</small></div>`
    :`<p>Delete ${m?`<b>${esc(m.label)}</b>`:'this certificate'}?${m&&isPendingCsr(m)?' Its stored private key and CSR will be removed.':''}</p>`;
  form(title,body,async (_f,commit)=>{await commit(`/radius/materials/${encodeURIComponent(id)}`,'DELETE',{});},'Delete');
  if(refs.length){
    const submitBtn=dialog.querySelector<HTMLButtonElement>('button[type=submit]');
    if(submitBtn)submitBtn.disabled=true;
    dialog.querySelectorAll<HTMLButtonElement>('[data-ref-idx]').forEach(btn=>{
      const ref=refs[Number(btn.dataset.refIdx)];
      if(ref?.onEdit)btn.addEventListener('click',()=>{ref.onEdit!();});
    });
  }
}
function confirmReboot(){
  const cur=state!;
  const multi=topology.switches.length>1;
  form(multi?`Reboot ${esc(cur.switch.name)}`:'Reboot switch','<p>Discard unsaved switch settings, restore startup-config, and reset dynamic MACs, counters, and uptime. Endpoints and attachments stay connected.</p>',async (_f,commit)=>{await commit('/switch/reboot','POST',{});return `Rebooted ${cur.switch.name}`;},'Reboot switch');
}

app.addEventListener('change',e=>{
  const el=e.target as HTMLInputElement;
  if(el.id==='active-switch'){setActiveSwitch(el.value);void refresh().catch(err=>toast((err as Error).message,true));}
  else if(el.id==='radius-accept-non-rfc'){
    if(!can('security:write')||!state){el.checked=!(el.checked);return;}
    const nextVal=el.checked;
    el.disabled=true;
    el.setAttribute('aria-checked',String(nextVal));
    void write('/radius/settings','PATCH',{accept_non_rfc_attributes:nextVal})
      .then(()=>toast(nextVal?'Accepting non-RFC & vendor attributes (VSAs)':'Strict RFC attribute policy enabled'))
      .catch(err=>{el.checked=!nextVal;el.setAttribute('aria-checked',String(!nextVal));toast((err as Error).message,true);})
      .finally(()=>{if(el.isConnected)el.disabled=!can('security:write');});
  }
  else if(el.id==='select-all-ports'&&state){if(el.checked)for(const p of values(state.ports))selectedPorts.add(p.id);else selectedPorts.clear();render();}
  else if(el.classList.contains('port-select-cb')){const pid=el.dataset.portId!;if(el.checked)selectedPorts.add(pid);else selectedPorts.delete(pid);render();}
  else if(el.id==='event-follow'){if(el.checked){historyView.follow=true;historyView.page=0;window.scrollTo(0,0);}else historyPause();render();}
  else if(el.id==='event-group'){historyPause();historyView.group=el.checked;render();}
  else if(el.id==='event-category'||el.id==='event-outcome'){historyPause();historyView[el.id==='event-category'?'category':'outcome']=el.value;historyView.page=0;render();}
});
app.addEventListener('input',e=>{const el=e.target as HTMLInputElement;if(el.id==='event-subject'||el.id==='event-text'){historyPause();historyView[el.id==='event-subject'?'subject':'text']=el.value;historyView.page=0;const pos=el.selectionStart;render();const next=document.getElementById(el.id) as HTMLInputElement;next.focus();next.setSelectionRange(pos,pos);}});
app.addEventListener('click',e=>{if(page==='events'&&(e.target as HTMLElement).closest('.event-list summary')){historyPause();const follow=document.querySelector<HTMLInputElement>('#event-follow');if(follow)follow.checked=false;}});
window.addEventListener('scroll',()=>{if(page==='events'&&historyView.follow&&scrollY>350){historyPause();const follow=document.querySelector<HTMLInputElement>('#event-follow');if(follow)follow.checked=false;}},{passive:true});
document.addEventListener('click',e=>{if(!simulation()?.contains(e.target as Node))closeSimulation();});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&simulation()?.open){e.preventDefault();closeSimulation(true);}});
app.addEventListener('input',e=>{if((e.target as HTMLElement).id==='search'){search=(e.target as HTMLInputElement).value;const pos=(e.target as HTMLInputElement).selectionStart;render();const el=document.querySelector<HTMLInputElement>('#search')!;el.focus();el.setSelectionRange(pos,pos);}});
function toggleSecretInput(toggle:HTMLButtonElement){
  const inp=toggle.previousElementSibling as HTMLInputElement|null;
  if(!inp)return;
  const reveal=inp.type==='password';
  inp.type=reveal?'text':'password';
  toggle.innerHTML=uiIcon(reveal?'eye-off':'eye');
  toggle.setAttribute('aria-label',reveal?'Hide secret':'Show secret');
  toggle.dataset.tooltip=reveal?'Hide':'Show';
  toggle.setAttribute('aria-pressed',String(reveal));
}
dialog.addEventListener('click',async e=>{
  const el=e.target as HTMLElement;
  const copyBtn=el.closest<HTMLElement>('[data-copy]');
  if(copyBtn){await copyText(copyBtn.dataset.copy!,copyBtn.dataset.copyLabel);return;}
  const dlCsr=el.closest<HTMLElement>('[data-download-csr]');
  if(dlCsr){const m=labMaterials()[dlCsr.dataset.downloadCsr!];if(m?.csr)downloadCsr(m.csr,m.label);return;}
  const rm=el.closest('.remove-source');if(rm){rm.closest('.source-row')?.remove();return;}
  const toggle=el.closest<HTMLButtonElement>('.secret-toggle');
  if(toggle){toggleSecretInput(toggle);return;}
  const gen=el.closest<HTMLButtonElement>('.gen-mac');
  if(gen){
    const inp=gen.previousElementSibling as HTMLInputElement|null;
    if(inp){inp.value=generateMac();inp.dispatchEvent(new Event('input',{bubbles:true}));}
  }
});
dialog.addEventListener('change',e=>{
  const sel=(e.target as HTMLElement).closest<HTMLSelectElement>('select[name=tag_preset]');
  if(sel){
    const custom=sel.closest('.tag-field')?.querySelector<HTMLInputElement>('[name=tag_custom]');
    if(custom){const show=sel.value==='__custom__';custom.hidden=!show;custom.required=show;if(show&&!custom.value)custom.focus();}
  }
  const tsel=(e.target as HTMLElement).closest<HTMLSelectElement>('select[name=target_ip_preset]');
  if(tsel){
    const custom=tsel.closest('.target-ip-field')?.querySelector<HTMLInputElement>('[name=target_ip_custom]');
    if(custom){const show=tsel.value==='__custom__';custom.hidden=!show;custom.required=show;if(show&&!custom.value)custom.focus();}
  }
});
dialog.addEventListener('close',()=>{if(ready)void refresh();});
app.addEventListener('dblclick',e=>{
  const portBtn=(e.target as HTMLElement).closest<HTMLElement>('button.port[data-action="select-port"]');
  if(portBtn&&state&&can('configuration:write')&&!dialog.open){lastPortClickId='';lastPortClickAt=0;selectedPorts.clear();selected=portBtn.dataset.id!;lastClickedPort=selected;editPort(selected);}
});
app.addEventListener('click',async e=>{
  const secretBtn=(e.target as HTMLElement).closest<HTMLElement>('[data-toggle-secrets]');
  if(secretBtn){
    const key=secretBtn.dataset.toggleSecrets!;
    if(revealedSecretBlocks.has(key))revealedSecretBlocks.delete(key);
    else revealedSecretBlocks.add(key);
    render();
    return;
  }
  const toggle=(e.target as HTMLElement).closest<HTMLButtonElement>('.secret-toggle');
  if(toggle){toggleSecretInput(toggle);return;}
  const copyBtn=(e.target as HTMLElement).closest<HTMLElement>('[data-copy]');
  if(copyBtn){await copyText(copyBtn.dataset.copy!,copyBtn.dataset.copyLabel);return;}
  const dlCsr=(e.target as HTMLElement).closest<HTMLElement>('[data-download-csr]');
  if(dlCsr){const m=labMaterials()[dlCsr.dataset.downloadCsr!];if(m?.csr)downloadCsr(m.csr,m.label);return;}
  const viewBtn=(e.target as HTMLElement).closest<HTMLElement>('[data-port-view]');
  if(viewBtn){portView=viewBtn.dataset.portView as 'faceplate'|'counters';render();return;}
  const clearSel=(e.target as HTMLElement).closest<HTMLElement>('[data-clear-selection]');
  if(clearSel){selectedPorts.clear();render();return;}
  const rmSel=(e.target as HTMLElement).closest<HTMLElement>('[data-remove-selected-port]');
  if(rmSel){selectedPorts.delete(rmSel.dataset.removeSelectedPort!);if(selectedPorts.size===1)selected=[...selectedPorts][0];render();return;}
  const target=(e.target as HTMLElement).closest<HTMLElement>('[data-action]');if(!target)return;const a=target.dataset.action!,id=target.dataset.id!;if(!actionAllowed(a)){e.preventDefault();return;}if(a!=='select-port'){lastPortClickId='';lastPortClickAt=0;}try{
  if(a==='toggle-theme'){hideTooltip();applyTheme(currentTheme()==='dark'?'light':'dark',true);if(ready&&!dialog.open)render();}
  else if(a==='nav'){closeSimulation();page=id;search='';render();}
  else if(a==='event-port'){selectedPorts.clear();selected=id;lastClickedPort=id;page='overview';render();document.querySelector('.port-detail')?.scrollIntoView({block:'start'});}
  else if(a==='event-client'){selectedPorts.clear();selected=id;lastClickedPort=id;page='overview';render();const row=document.querySelector<HTMLElement>(`[data-client-mac="${CSS.escape(target.dataset.mac??'')}"]`);(row??document.querySelector('.port-detail'))?.scrollIntoView({block:'center'});}
  else if(a==='event-endpoint'){page='endpoints';search=labEndpoints()[id]?.name??'';render();}
  else if(a==='event-latest'){historyView.follow=true;historyView.page=0;window.scrollTo(0,0);render();}
  else if(a==='event-next'||a==='event-previous'){historyPause();historyView.page+=a==='event-next'?1:-1;render();}
  else if(a==='select-port'&&state){
    const ordered=values(state.ports).sort((a,b)=>a.bridge_port-b.bridge_port);
    if(e.shiftKey&&can('configuration:write')&&(lastClickedPort||selected)){
      lastPortClickId='';lastPortClickAt=0;
      const anchor=lastClickedPort||selected;
      const i1=ordered.findIndex(p=>p.id===anchor),i2=ordered.findIndex(p=>p.id===id);
      if(i1>=0&&i2>=0){
        if(!e.ctrlKey&&!e.metaKey)selectedPorts.clear();
        for(let i=Math.min(i1,i2);i<=Math.max(i1,i2);i++)selectedPorts.add(ordered[i].id);
        selected=id;
      }else{selectedPorts.clear();selected=id;lastClickedPort=id;}
      render();
    }else if((e.ctrlKey||e.metaKey)&&can('configuration:write')){
      lastPortClickId='';lastPortClickAt=0;
      if(selectedPorts.size===0&&selected&&selected!==id)selectedPorts.add(selected);
      if(selectedPorts.has(id)){selectedPorts.delete(id);if(selectedPorts.size===1)selected=[...selectedPorts][0];}
      else{selectedPorts.add(id);selected=id;lastClickedPort=id;}
      render();
    }else{
      const now=Date.now(),isFaceplate=target.classList.contains('port');
      if(isFaceplate&&can('configuration:write')&&e.detail>=2&&id===lastPortClickId&&now-lastPortClickAt<600){
        lastPortClickId='';lastPortClickAt=0;selectedPorts.clear();selected=id;lastClickedPort=id;
        if(!dialog.open)editPort(id);
        return;
      }
      lastPortClickId=isFaceplate?id:'';lastPortClickAt=isFaceplate?now:0;
      const changed=selected!==id||selectedPorts.size>0;
      selectedPorts.clear();selected=id;lastClickedPort=id;
      if(changed)render();
    }
  }
  else if(a==='select-switch'){setActiveSwitch(id);page='overview';await refresh();}
  else if(a==='new-switch')addSwitch();
  else if(a==='manage-switch')manageSwitchDialog(id);
  else if(a==='copy-switch-settings')copySwitchSettingsDialog(id==='snmp'?'snmp':id==='vlans'?'vlans':'radius');
  else if(a==='delete-switch')openDeleteSwitch(id);
  else if(a==='reboot-switch')openRebootSwitch(id);
  else if(a==='shutdown-switch')openShutdownSwitch(id);
  else if(a==='power-on-switch')await openPowerOnSwitch(id);
  else if(a==='new-link')await addLink();
  else if(a==='edit-link')editLink(id);
  else if(a==='delete-link'){const l=topology.links.find(x=>x.id===id);form('Disconnect inter-switch link',`<p>Remove the link between <b>${esc(l?.a_switch_name??'')}</b> (${esc(l?.a_port_name??'')}) and <b>${esc(l?.b_switch_name??'')}</b> (${esc(l?.b_port_name??'')})?</p>`,async (_f,commit)=>{await commit(`/links/${encodeURIComponent(id)}`,'DELETE',{},labRevision());return 'Link disconnected';},'Disconnect link',labRevision());}
  else if(a==='new-port')addPort();
  else if(a==='bulk-ports')bulkConfigurePorts();
  else if((a==='bulk-admin-up'||a==='bulk-admin-down')&&state){const ids=[...selectedPorts].filter(pid=>!!state!.ports[pid]);if(!ids.length)return;const up=a==='bulk-admin-up';await write('/ports/bulk','POST',{port_ids:ids,admin_up:up});toast(`${ids.length} port${ids.length===1?'':'s'} set to Admin ${up?'Up':'Down'}`);}
  else if(a==='port-toggle-admin'&&state){const p=state.ports[id];if(!p)return;await write(`/ports/${encodeURIComponent(id)}`,'PATCH',{admin_up:!p.admin_up});toast(`${p.name} set to Admin ${!p.admin_up?'Up':'Down'}`);}
  else if(a==='port-toggle-fault'&&state){const p=state.ports[id];if(!p)return;await write(`/ports/${encodeURIComponent(id)}`,'PATCH',{forced_down:!p.forced_down});toast(`${p.name} forced link fault ${!p.forced_down?'active':'cleared'}`);}
  else if(a==='delete-port')openDeletePort(id);
  else if(a==='new-endpoint')editEndpoint();else if(a==='edit-endpoint')editEndpoint(id);else if(a==='edit-port')editPort(id);
  else if(a==='attachment')attachment(id);else if(a==='attach-port')attachment(undefined,id);
  else if(a==='detach'){if(disconnecting.has(id))return;disconnecting.add(id);render();try{await write(`/endpoints/${encodeURIComponent(id)}/attachment`,'DELETE');toast('Endpoint disconnected');}finally{disconnecting.delete(id);render('async');}}
  else if(a==='viewer-access')await editViewerAccess();
  else if(a==='switch-settings')editSwitchSettings();else if(a==='identity'||a==='readiness-identity')editIdentity();else if(a==='quick-setup')quickSetup();else if(a==='readiness-enable'){await write('/snmp/settings','PATCH',{enabled:true});toast('SNMP listener enabled');}else if(a==='credential'||a==='readiness-community')editCredential(id||undefined);else if(a==='user'||a==='readiness-user')editCredential(undefined,'3');else if(a==='group')editGroup(id||undefined);else if(a==='target')editTarget(id||undefined);
  else if(a==='accounting-settings')editAccountingSettings();
  else if(a==='accounting-target')editRadiusServer(id||undefined,true);
  else if(a==='dynamic-settings')editDynamicSettings();
  else if(a==='dynamic-sender')editDynamicSender(id||undefined);
  else if(a==='accounting-target-delete'||a==='dynamic-sender-delete')openDeleteRadiusRecord(a,id);
  else if(a==='radius-settings')editRadiusSettings();
  else if(a==='radius-server')editRadiusServer(id||undefined);
  else if(a==='radius-material')editRadiusMaterial(id||undefined);
  else if(a==='radius-material-ca')editRadiusMaterial(undefined,'ca');
  else if(a==='radius-material-client')editRadiusMaterial(undefined,'client');
  else if(a==='radius-material-csr')generateCsrDialog(id||undefined);
  else if(a==='radius-material-manage-csr')managePendingCsrDialog(id);
  else if(a==='radius-material-complete-csr')importSignedCertDialog(id);
  else if(a==='radius-material-enroll-csr')enrollExistingCsrDialog(id);
  else if(a==='radius-material-check-enrollment')await checkEnrollmentAction(id);
  else if(a==='dismiss-subject-warning'){enrollmentSubjectWarning=null;render();}
  else if(a==='ca-edit')editCaDialog(id||undefined);
  else if(a==='ca-test')testCaDialog(id);
  else if(a==='ca-delete')openDeleteRadiusRecord(a,id);
  else if(a==='radius-template')editRadiusTemplate(id||undefined);
  else if(a==='supplicants')editSupplicant(id);
  else if(a==='radius-restart'||a==='radius-reauthenticate')radiusSessionAction(id,a==='radius-restart'?'restart':'reauthenticate');
  else if(a==='radius-server-delete'||a==='radius-material-delete'||a==='radius-template-delete')openDeleteRadiusRecord(a,id);
  else if(a==='pause'||a==='resume')await write('/clock/'+a,'POST');
  else if(a==='cancel-advance'){await write(`/clock/advance/${id}/cancel`,'POST');toast('Remaining advance canceled');}
  else if(a==='advance1'){if(!labPaused())throw Error('Pause the clock before manual advancement.');const result=await write('/clock/advance','POST',{duration_ms:1000});if(result.advance?.status==='waiting')toast('Advance waiting for authentication');}
  else if(a==='advance'){if(!labPaused())throw Error('Pause the clock before manual advancement.');closeSimulation(true);form('Advance simulation time',input('Duration (ms)','duration',1000,'number','min="1" max="86400000"'),async (f,commit)=>{const result=await commit('/clock/advance','POST',{duration_ms:Number(data(f).duration)});return result?.advance?.status==='waiting'?'Advance waiting for authentication':'Advance completed';},'Advance time');}
  else if(a==='clone'){const ep=labEndpoints()[id];if(!ep)return;form('Clone endpoint',`${input('Display name','name',ep.name+' copy')}${check('Preserve MACs for duplication testing','preserve_macs',false)}`,async (f,commit)=>{const d=data(f);await commit(`/endpoints/${id}/clone`,'POST',{name:d.name,preserve_macs:!!d.preserve_macs});},'Clone endpoint');}
  else if(a==='new-vlan')editVlan();
  else if(a==='edit-vlan')editVlan(id);
  else if(a==='delete-vlan')await openDeleteVlan(id);
  else if(a==='delete-endpoint'||a==='delete-credential'||a==='delete-target'||a==='delete-view'||a==='delete-group')openDeleteRecord(a,id);
  else if(a==='clear'&&state)form('Clear dynamic MAC entries',`${select('Port scope','port',opt('','All ports')+values(state.ports).map(p=>opt(p.id,p.name)).join(''))}${select('VLAN scope','vid',opt('','All VLANs')+values(state.vlans).map(v=>opt(v.vid,`${v.vid} · ${v.name}`)).join(''))}`,async (f,commit)=>{const d=data(f);await commit('/fdb/clear','POST',{port_id:d.port||null,vid:d.vid?Number(d.vid):null});},'Clear matching entries');
  else if(a==='arp-clear')clearArpDialog();
  else if(a==='arp-static-add')addStaticArp();
  else if(a==='arp-static-delete'){await write(`/arp/static/${encodeURIComponent(id)}`,'DELETE');toast('Static ARP entry deleted');}
  else if(a==='shutdown-top')confirmShutdown();
  else if(a==='power-on-top'&&state){const name=state.switch.name;await write('/switch/power-on','POST');toast(`Powered on ${name}`);}
  else if((a==='snmp'||a==='readiness-snmp')&&state){const cur=state;form('SNMP listener',`${check('Enable SNMP','enabled',cur.snmp.enabled)}<div class="form-grid">${input('Listen IP address','host',cur.snmp.host)}${fixedPortField('snmp',cur.snmp.port,'SWITCHLAB_SNMP_PORT')}${input('Maximum response varbinds','max_varbinds',cur.snmp.max_varbinds,'number','min="1" max="1000"')}</div>`,async (f,commit)=>{const d=data(f);await commit('/snmp/settings','PATCH',{enabled:!!d.enabled,host:d.host,...(cur.fixed_ports.snmp?{}:{port:Number(d.port)}),max_varbinds:Number(d.max_varbinds)});});}
  else if(a==='view')editOidView(id||undefined);
  else if(a==='test-target'){await write(`/notifications/targets/${id}/test`,'POST');toast('Test coldStart queued. See event history for send status.');}
  else if(a==='save-configuration'&&state){const revision=state.configuration_revision;(target as HTMLButtonElement).disabled=true;try{await write('/switch/save','POST',{},revision);toast('Configuration saved');}finally{if(target.isConnected)(target as HTMLButtonElement).disabled=!state?.configuration_status.unsaved;}}
  else if(a==='reboot'||a==='reboot-top')confirmReboot();
  else if(a==='export'){const scenario=await api('/scenarios/export');const url=URL.createObjectURL(new Blob([JSON.stringify(scenario,null,2)],{type:'application/json'}));const link=document.createElement('a');link.href=url;link.download='switchlab-scenario.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  else if(a==='import')form('Import lab scenario',`<label>Scenario JSON<input name="file" type="file" accept=".json" required></label><p class="hint">Replaces lab state; preserves identity, credentials, and trap destinations.</p>`,async (f,commit)=>{const file=(f.querySelector('[name=file]') as HTMLInputElement).files![0];if(file.size>8*1024*1024)throw Error('File exceeds 8 MiB');await commit('/scenarios/import','POST',{scenario:JSON.parse(await file.text())},labRevision());},'Apply scenario',labRevision());
  else if(a==='logout'){await api('/auth/logout','POST',{});clearSession();await authenticate();}
}catch(err){toast((err as Error).message,true);}});

function beginPointer(e:MouseEvent){
  if(e.button!==0)return;
  clearTimeout(pointerReleaseTimer);pointerReleaseTimer=undefined;pointerState='down';
}
function endPointer(){
  if(pointerState==='idle')return;
  pointerState='settling';
  clearTimeout(pointerReleaseTimer);
  pointerReleaseTimer=window.setTimeout(()=>{
    pointerReleaseTimer=undefined;pointerState='idle';
    if(deferredRender){deferredRender=false;render('async');}
  },0);
}
app.addEventListener('pointerdown',beginPointer);
app.addEventListener('mousedown',beginPointer);
window.addEventListener('pointerup',endPointer);
window.addEventListener('mouseup',endPointer);
window.addEventListener('pointercancel',endPointer);
window.addEventListener('blur',endPointer);
window.addEventListener('contextmenu',endPointer);

applyTheme(readStoredTheme()??systemTheme(),false);
{
  const mq=window.matchMedia?.('(prefers-color-scheme: dark)');
  const onMediaChange=(e:MediaQueryListEvent)=>{if(!readStoredTheme())applyTheme(e.matches?'dark':'light',false);};
  if(mq?.addEventListener)mq.addEventListener('change',onMediaChange);
  else if(mq?.addListener)mq.addListener(onMediaChange);
}
void authenticate().catch(e=>toast(e.message,true));
// Applied switch settings are lost on restart unless saved; warn before leaving with them unsaved.
addEventListener('beforeunload',e=>{if(ready&&(topology.switches.some(sw=>sw.unsaved)||state?.configuration_status?.unsaved)&&can('configuration:write')){e.preventDefault();e.returnValue='';}});
let polling=false;
setInterval(()=>{
  if(ready)patchLiveMetrics();
},250);
setInterval(()=>{
  if(!ready||polling)return;polling=true;
  void (async()=>{
    const epoch=sessionEpoch,auth:ManagementAuth=await api('/auth/status');
    if(epoch!==sessionEpoch)return;
    if(!auth.authenticated){recoverAuthentication();return;}
    acceptSession(auth);
    if(!dialog.open&&document.activeElement?.tagName!=='INPUT'&&document.activeElement?.id!=='active-switch')await refresh(true);
  })().catch(e=>toast(e.message,true)).finally(()=>polling=false);
},1500);

