// Unified inline 16x16 SVG icon library (currentColor, stroke-width 1.75, zero external assets/emojis).

export type UiIconName =
  | 'brand'
  | 'nav-overview'
  | 'nav-topology'
  | 'nav-endpoints'
  | 'nav-vlans'
  | 'nav-fdb'
  | 'nav-arp'
  | 'nav-events'
  | 'nav-snmp'
  | 'nav-radius'
  | 'nav-settings'
  | 'plus'
  | 'pencil'
  | 'sliders'
  | 'x'
  | 'copy'
  | 'copy-switch'
  | 'eraser'
  | 'plug'
  | 'plug-plus'
  | 'unplug'
  | 'link-plus'
  | 'power'
  | 'power-off'
  | 'zap'
  | 'key'
  | 'file-plus'
  | 'file-check'
  | 'refresh-cw'
  | 'rotate-ccw'
  | 'send'
  | 'terminal'
  | 'save'
  | 'download'
  | 'upload'
  | 'log-out'
  | 'play'
  | 'pause'
  | 'fast-forward'
  | 'clock'
  | 'grid'
  | 'table'
  | 'eye'
  | 'eye-off'
  | 'shuffle'
  | 'arrow-right'
  | 'arrow-up-right'
  | 'chevron-left'
  | 'chevron-right'
  | 'info'
  | 'alert-triangle'
  | 'shield'
  | 'inbox';

const UI_ICON_PATHS: Record<UiIconName, string> = {
  // Brand mark: compact 3x2 rack switch port faceplate
  brand:
    '<rect x="1.5" y="3" width="13" height="10" rx="2"/>' +
    '<rect x="3.5" y="5.25" width="2.2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="6.9" y="5.25" width="2.2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="10.3" y="5.25" width="2.2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="3.5" y="8.75" width="2.2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="6.9" y="8.75" width="2.2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="10.3" y="8.75" width="2.2" height="2" rx=".4" fill="currentColor" stroke="none"/>',

  // Navigation
  'nav-overview':
    '<rect x="2" y="2" width="5" height="5" rx="1.1"/><rect x="9" y="2" width="5" height="5" rx="1.1"/>' +
    '<rect x="2" y="9" width="5" height="5" rx="1.1"/><rect x="9" y="9" width="5" height="5" rx="1.1"/>',
  'nav-topology':
    '<rect x="1.75" y="2.25" width="4.75" height="4.25" rx="1"/><rect x="9.5" y="2.25" width="4.75" height="4.25" rx="1"/>' +
    '<rect x="5.6" y="9.5" width="4.8" height="4.25" rx="1"/><path d="M6.5 4.4h3M4.2 6.5v1.6L6.6 9.5M11.8 6.5v1.6L9.4 9.5"/>',
  'nav-endpoints':
    '<rect x="2" y="2.5" width="12" height="8" rx="1.3"/><path d="M8 10.5v3M5 13.5h6"/>',
  'nav-vlans':
    '<path d="M8 2.25 14 5.5 8 8.75 2 5.5 8 2.25z"/><path d="M2 8.75 8 12l6-3.25"/><path d="M2 11.75 8 15l6-3.25"/>',
  'nav-fdb':
    '<rect x="2" y="2.5" width="12" height="11" rx="1.5"/><path d="M2 6h12M2 9.75h12M6.25 6v7.5"/>',
  'nav-arp':
    '<circle cx="4.25" cy="4.75" r="2"/><circle cx="11.75" cy="11.25" r="2"/><path d="M6.25 4.75h4.25M9 3l1.75 1.75L9 6.5M9.75 11.25H5.5M7 9.5l-1.75 1.75L7 13"/>',
  'nav-events':
    '<circle cx="8" cy="8" r="5.75"/><path d="M8 4.75V8l2.25 1.5"/>',
  'nav-snmp':
    '<path d="M4.5 4.75h9m-2.5-2.5 2.5 2.5-2.5 2.5M11.5 11.25h-9m2.5-2.5-2.5 2.5 2.5 2.5"/>',
  'nav-radius':
    '<path d="M8 1.75 13.25 4v3.75c0 3.3-2.2 5.5-5.25 6.5-3.05-1-5.25-3.2-5.25-6.5V4L8 1.75z"/><path d="m5.75 8.1 1.5 1.5 3-3.1"/>',
  'nav-settings':
    '<circle cx="8" cy="8" r="2.25"/><path d="M8 2v1.4M8 12.6V14M2 8h1.4M12.6 8H14M3.75 3.75l1 1M11.25 11.25l1 1M12.25 3.75l-1 1M4.75 11.25l-1 1"/>',

  // CRUD & actions
  plus: '<path d="M8 3.25v9.5M3.25 8h9.5"/>',
  pencil: '<path d="M11.25 2.5a1.6 1.6 0 0 1 2.25 2.25L5.75 12.5 2.5 13.5l1-3.25z"/><path d="m9.75 4 2.25 2.25"/>',
  sliders:
    '<path d="M2.25 4.25h4.25M9.75 4.25h4M2.25 8h7.5M13 8h.75M2.25 11.75h2.25M7.75 11.75h6"/>' +
    '<circle cx="8.1" cy="4.25" r="1.5"/><circle cx="11.4" cy="8" r="1.5"/><circle cx="6.1" cy="11.75" r="1.5"/>',
  x: '<path d="M4 4l8 8M12 4l-8 8"/>',
  copy: '<rect x="5.5" y="5.5" width="8" height="8" rx="1.4"/><path d="M10.5 5.5V3.9A1.4 1.4 0 0 0 9.1 2.5H3.9A1.4 1.4 0 0 0 2.5 3.9v5.2a1.4 1.4 0 0 0 1.4 1.4h1.6"/>',
  'copy-switch':
    '<rect x="2" y="2.25" width="8.5" height="4.75" rx="1.1"/><rect x="5.5" y="9" width="8.5" height="4.75" rx="1.1"/>' +
    '<path d="M12.5 4.75h.75A1.25 1.25 0 0 1 14.5 6v1.25M12.75 6.25l1.75 1.5-1.75 1.5"/><circle cx="4.5" cy="4.6" r=".65" fill="currentColor" stroke="none"/><circle cx="8" cy="11.4" r=".65" fill="currentColor" stroke="none"/>',
  eraser:
    '<path d="m7 13.25 6.4-6.4a1.5 1.5 0 0 0 0-2.1L10.75 2.1a1.5 1.5 0 0 0-2.1 0L2.25 8.5a1.5 1.5 0 0 0 0 2.1l2.65 2.65z"/>' +
    '<path d="M5.75 5 10.5 9.75M7 13.25h6.75"/>',

  // Connectivity & port controls
  plug: '<path d="M6 2.25v3M10 2.25v3M4.25 5.25h7.5v2.35a3.75 3.75 0 0 1-7.5 0V5.25zM8 11.35v2.4"/>',
  'plug-plus':
    '<path d="M4.25 2.5v2.75M7.5 2.5v2.75M2.75 5.25h6.25v2.1a3.125 3.125 0 0 1-6.25 0V5.25zM5.875 10.5v3.25"/>' +
    '<path d="M12.25 2.5v4.5M10 4.75h4.5"/>',
  unplug:
    '<path d="m14.25 1.75-2 2M1.75 14.25l2-2"/>' +
    '<path d="M4.2 13.5a1.65 1.65 0 0 0 2.3 0L8 12 4 8l-1.5 1.5a1.65 1.65 0 0 0 0 2.3z"/>' +
    '<path d="M5.4 9.4 6.9 7.9M6.6 10.6 8.1 9.1"/>' +
    '<path d="M11.8 2.5a1.65 1.65 0 0 0-2.3 0L8 4l4 4 1.5-1.5a1.65 1.65 0 0 0 0-2.3z"/>',
  'link-plus':
    '<path d="M6.5 13.25H4.5a2.25 2.25 0 0 1 0-4.5h2M9.5 8.75h2a2.25 2.25 0 0 1 0 4.5h-2M5.75 11h4.5"/>' +
    '<path d="M12.25 2v4.5M10 4.25h4.5"/>',
  power: '<path d="M8 2.25v5.25"/><path d="M11.6 4.4a5.25 5.25 0 1 1-7.2 0"/>',
  'power-off': '<path d="M8 2.25v3.25"/><path d="M11.6 4.4a5.25 5.25 0 0 1 .95 6.05M9.9 12.85A5.25 5.25 0 0 1 4.4 4.4"/><path d="M2.25 2.25l11.5 11.5"/>',
  zap: '<path d="M8.75 1.75 3.25 9h4.5l-.5 5.25L12.75 7h-4.5z"/>',

  // Certificates, auth, SNMP, transport & utilities
  key: '<circle cx="5.5" cy="10.5" r="3"/><path d="M7.65 8.35 13.25 2.75M11.25 4.75l1.75 1.75M9.5 6.5l1.4 1.4"/>',
  'file-plus':
    '<path d="M9.25 2H4.25A1.25 1.25 0 0 0 3 3.25v9.5A1.25 1.25 0 0 0 4.25 14h7.5A1.25 1.25 0 0 0 13 12.75V5.75z"/>' +
    '<path d="M9.25 2v3.75H13M8 7.75v3.75M6.125 9.625h3.75"/>',
  'file-check':
    '<path d="M9.25 2H4.25A1.25 1.25 0 0 0 3 3.25v9.5A1.25 1.25 0 0 0 4.25 14h7.5A1.25 1.25 0 0 0 13 12.75V5.75z"/>' +
    '<path d="M9.25 2v3.75H13M5.75 9.75l1.5 1.5 3-3"/>',
  'refresh-cw':
    '<path d="M13.5 3.25v3.25h-3.25"/><path d="M13.2 6.5a5.5 5.5 0 1 0 .2 3.15"/>',
  'rotate-ccw':
    '<path d="M2.5 3.25v3.25h3.25"/><path d="M2.8 6.5a5.5 5.5 0 1 1-.2 3.15"/>',
  send: '<path d="M13.75 2.25 7 9"/><path d="m13.75 2.25-4.1 11.5-2.65-4.75-4.75-2.65z"/>',
  terminal: '<rect x="1.75" y="2.75" width="12.5" height="10.5" rx="1.6"/><path d="m4.5 6.25 2.25 1.75-2.25 1.75M8.25 10h3.25"/>',
  save:
    '<path d="M3.25 2.25h7.75l2.75 2.75v7.75a1 1 0 0 1-1 1h-9.5a1 1 0 0 1-1-1v-9.5a1 1 0 0 1 1-1z"/>' +
    '<path d="M5.25 2.25v3.5h5v-3.5M5.25 13.75v-4.25h5.5v4.25"/>',
  download: '<path d="M8 2.5v7.25M5 7l3 3 3-3M2.75 11.25v1.5a1 1 0 0 0 1 1h8.5a1 1 0 0 0 1-1v-1.5"/>',
  upload: '<path d="M8 10.25V3M5 5.75 8 2.75l3 3M2.75 11.25v1.5a1 1 0 0 0 1 1h8.5a1 1 0 0 0 1-1v-1.5"/>',
  'log-out': '<path d="M6 2.5H3.75a1.25 1.25 0 0 0-1.25 1.25v8.5a1.25 1.25 0 0 0 1.25 1.25H6"/><path d="M10.5 5l3 3-3 3M6.25 8h7.25"/>',
  play: '<path d="M4.5 3.25 12.75 8 4.5 12.75z" fill="currentColor" stroke-linejoin="round"/>',
  pause: '<rect x="3.75" y="3" width="2.75" height="10" rx=".6" fill="currentColor" stroke="none"/><rect x="9.5" y="3" width="2.75" height="10" rx=".6" fill="currentColor" stroke="none"/>',
  'fast-forward': '<path d="M2.25 4.25 7.5 8l-5.25 3.75zM8.5 4.25 13.75 8l-5.25 3.75z" fill="currentColor" stroke-linejoin="round"/>',
  clock: '<circle cx="8" cy="8" r="5.75"/><path d="M8 4.75V8l2.25 1.5"/>',
  grid:
    '<rect x="2.25" y="2.25" width="4.75" height="4.75" rx="1"/><rect x="9" y="2.25" width="4.75" height="4.75" rx="1"/>' +
    '<rect x="2.25" y="9" width="4.75" height="4.75" rx="1"/><rect x="9" y="9" width="4.75" height="4.75" rx="1"/>',
  table: '<rect x="2" y="2.75" width="12" height="10.5" rx="1.4"/><path d="M2 6.25h12M2 9.75h12M6.25 6.25v7"/>',
  eye: '<path d="M1.75 8s2.4-4.25 6.25-4.25S14.25 8 14.25 8s-2.4 4.25-6.25 4.25S1.75 8 1.75 8z"/><circle cx="8" cy="8" r="1.75"/>',
  'eye-off':
    '<path d="M2.25 2.25l11.5 11.5M6.6 6.6a2 2 0 0 0 2.8 2.8"/>' +
    '<path d="M5.65 4.15A6.7 6.7 0 0 1 8 3.75c3.85 0 6.25 4.25 6.25 4.25a11.3 11.3 0 0 1-1.95 2.35"/>' +
    '<path d="M10.45 11.8A6.7 6.7 0 0 1 8 12.25C4.15 12.25 1.75 8 1.75 8a11.4 11.4 0 0 1 2.2-2.6"/>',
  shuffle:
    '<path d="M10.75 2.75h2.75v2.75M2.5 12.25l3.25-3.25M13.5 2.75l-4.25 4.25"/>' +
    '<path d="M10.75 13.25h2.75V10.5M2.5 3.75l11 9.5"/>',
  'arrow-right': '<path d="M3 8h10M9 4l4 4-4 4"/>',
  'arrow-up-right': '<path d="M4.5 11.5 11.5 4.5M6 4.5h5.5V10"/>',
  'chevron-left': '<path d="M10 3.5 5.5 8 10 12.5"/>',
  'chevron-right': '<path d="M6 3.5 10.5 8 6 12.5"/>',
  info: '<circle cx="8" cy="8" r="5.75"/><path d="M8 7.5v3.25"/><circle cx="8" cy="5.25" r=".75" fill="currentColor" stroke="none"/>',
  'alert-triangle': '<path d="M7.15 2.75 1.9 12.1a1 1 0 0 0 .87 1.48h10.46a1 1 0 0 0 .87-1.48L8.85 2.75a1 1 0 0 0-1.7 0z"/><path d="M8 6.25v3.1"/><circle cx="8" cy="11.35" r=".65" fill="currentColor" stroke="none"/>',
  shield: '<path d="M8 1.75 13.25 4v3.75c0 3.3-2.2 5.5-5.25 6.5-3.05-1-5.25-3.2-5.25-6.5V4L8 1.75z"/>',
  inbox: '<path d="M2.5 9.25V4.25A1.5 1.5 0 0 1 4 2.75h8a1.5 1.5 0 0 1 1.5 1.5v5"/><path d="M2.5 9.25h3.25l1 1.75h2.5l1-1.75h3.25v2.5a1.5 1.5 0 0 1-1.5 1.5H4a1.5 1.5 0 0 1-1.5-1.5z"/>',
};

export function uiIcon(name: UiIconName, cls = 'ui-icon'): string {
  return `<svg class="${cls}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${UI_ICON_PATHS[name]}</svg>`;
}

export type EndpointIconKind =
  | 'laptop'
  | 'workstation'
  | 'phone'
  | 'printer'
  | 'ap'
  | 'camera'
  | 'server'
  | 'switch'
  | 'endpoint';

export const ENDPOINT_ICONS: Record<EndpointIconKind, { label: string; svg: string }> = {
  laptop: { label: 'Laptop', svg: '<rect x="2.75" y="3.25" width="10.5" height="7.25" rx="1.2"/><path d="M1.25 12.75h13.5"/>' },
  workstation: { label: 'Workstation', svg: '<rect x="2" y="2.5" width="12" height="8" rx="1.2"/><path d="M8 10.5v2.75M5 13.25h6"/>' },
  phone: { label: 'VoIP phone', svg: '<rect x="2.5" y="3" width="3.25" height="10" rx="1.2"/><rect x="5.75" y="4.25" width="7.75" height="8.25" rx="1.2"/><path d="M8 6.75h3.25M8 9.25h1.25M10.75 9.25h.5"/>' },
  printer: { label: 'Printer', svg: '<path d="M4.5 5.5V2.75h7V5.5"/><rect x="2" y="5.5" width="12" height="5.25" rx="1.2"/><path d="M4.5 9.25h7v4h-7z"/>' },
  ap: { label: 'Access point', svg: '<circle cx="8" cy="11.75" r="1.15" fill="currentColor" stroke="none"/><path d="M5.25 9.25a4 4 0 0 1 5.5 0"/><path d="M2.75 6.75a7.5 7.5 0 0 1 10.5 0"/>' },
  camera: { label: 'IP camera', svg: '<rect x="1.75" y="4.5" width="9" height="7" rx="1.3"/><path d="M10.75 6.75L14.25 5v6l-3.5-1.75"/>' },
  server: { label: 'Server', svg: '<rect x="2.25" y="2.5" width="11.5" height="4.5" rx="1.1"/><rect x="2.25" y="9" width="11.5" height="4.5" rx="1.1"/><circle cx="4.75" cy="4.75" r=".7" fill="currentColor" stroke="none"/><circle cx="4.75" cy="11.25" r=".7" fill="currentColor" stroke="none"/><path d="M7.5 4.75h4M7.5 11.25h4"/>' },
  switch: { label: 'Switch / uplink', svg: '<rect x="1.75" y="2.75" width="12.5" height="10.5" rx="1.5"/><path d="M4.5 6.25h7m-2-1.75 2 1.75-2 1.75M11.5 9.75h-7m2-1.75-2 1.75 2 1.75"/>' },
  endpoint: { label: 'Endpoint', svg: '<rect x="2.25" y="4.25" width="11.5" height="7.5" rx="1.6"/><circle cx="5.25" cy="8" r="1" fill="currentColor" stroke="none"/><path d="M8.25 8h3"/>' },
};

export const ENDPOINT_ICON_OPTIONS: readonly [EndpointIconKind, string][] = [
  ['laptop', 'Laptop'],
  ['workstation', 'Workstation / Desktop'],
  ['phone', 'VoIP phone'],
  ['printer', 'Printer'],
  ['ap', 'Access point / Wi-Fi'],
  ['camera', 'IP camera'],
  ['server', 'Server'],
  ['switch', 'Switch / Uplink'],
  ['endpoint', 'Generic endpoint'],
];

export function endpointIconSvg(kind: EndpointIconKind, cls = 'ep-icon-svg'): string {
  return `<svg class="${cls}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ENDPOINT_ICONS[kind].svg}</svg>`;
}
