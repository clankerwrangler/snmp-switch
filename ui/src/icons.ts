// Unified inline 16x16 SVG icon library (currentColor, pixel-grid aligned, stroke-width 1.5, zero external assets/emojis).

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
    '<rect x="3.5" y="5" width="2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="7" y="5" width="2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="10.5" y="5" width="2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="3.5" y="9" width="2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="7" y="9" width="2" height="2" rx=".4" fill="currentColor" stroke="none"/>' +
    '<rect x="10.5" y="9" width="2" height="2" rx=".4" fill="currentColor" stroke="none"/>',

  // Navigation (clean 16x16 grid coordinates)
  'nav-overview':
    '<rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/>' +
    '<rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/>',
  'nav-topology':
    '<rect x="1.5" y="2" width="5" height="4.5" rx="1"/><rect x="9.5" y="2" width="5" height="4.5" rx="1"/>' +
    '<rect x="5.5" y="9.5" width="5" height="4.5" rx="1"/><path d="M6.5 4.25h3M4 6.5V8l2.5 1.5M12 6.5V8L9.5 9.5"/>',
  'nav-endpoints':
    '<rect x="2" y="2.5" width="12" height="8" rx="1.2"/><path d="M8 10.5v3M5 13.5h6"/>',
  'nav-vlans':
    '<path d="M8 2 14 5.5 8 9 2 5.5 8 2z"/><path d="M2 8.5 8 12l6-3.5"/><path d="M2 11.5 8 15l6-3.5"/>',
  'nav-fdb':
    '<rect x="2" y="2.5" width="12" height="11" rx="1.5"/><path d="M2 6h12M2 10h12M6 6v7.5"/>',
  'nav-arp':
    '<circle cx="4" cy="4.5" r="2"/><circle cx="12" cy="11.5" r="2"/><path d="M6 4.5h4.5M9 2.5l2 2-2 2M10 11.5H5.5M7 9.5l-2 2 2 2"/>',
  'nav-events':
    '<circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.5 1.5"/>',
  'nav-snmp':
    '<path d="M4.5 4.5h9M11 2l2.5 2.5L11 7M11.5 11.5h-9M5 9l-2.5 2.5L5 14"/>',
  'nav-radius':
    '<path d="M8 1.5 13.5 4v4c0 3.2-2.3 5.5-5.5 6.5C4.8 13.5 2.5 11.2 2.5 8V4L8 1.5z"/><path d="m5.5 8 1.7 1.7L10.5 6.3"/>',
  'nav-settings':
    '<circle cx="8" cy="8" r="2.2"/><path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.5 3.5l1.1 1.1M11.4 11.4l1.1 1.1M12.5 3.5l-1.1 1.1M4.6 11.4l-1.1 1.1"/>',

  // CRUD & actions
  plus: '<path d="M8 3v10M3 8h10"/>',
  pencil: '<path d="M11.2 2.3a1.6 1.6 0 0 1 2.3 2.3L5.7 12.4 2.5 13.5l1.1-3.2z"/><path d="m9.5 4 2.5 2.5"/>',
  sliders:
    '<path d="M2 4h4.5M9.5 4H14M2 8h8M13 8h1M2 12h2.5M7.5 12H14"/>' +
    '<circle cx="8" cy="4" r="1.5"/><circle cx="11.5" cy="8" r="1.5"/><circle cx="6" cy="12" r="1.5"/>',
  x: '<path d="M4 4l8 8M12 4l-8 8"/>',
  copy: '<rect x="5.5" y="5.5" width="8.5" height="8.5" rx="1.5"/><path d="M10.5 5.5V3.5A1.5 1.5 0 0 0 9 2H3.5A1.5 1.5 0 0 0 2 3.5V9a1.5 1.5 0 0 0 1.5 1.5h2"/>',
  'copy-switch':
    '<rect x="2" y="2" width="8.5" height="5" rx="1"/><rect x="5.5" y="9" width="8.5" height="5" rx="1"/>' +
    '<path d="M12.5 4.5h1A1.2 1.2 0 0 1 14.5 5.7V7M12.5 6l2 1.5-2 1.5"/><circle cx="4.5" cy="4.5" r=".75" fill="currentColor" stroke="none"/><circle cx="8" cy="11.5" r=".75" fill="currentColor" stroke="none"/>',
  eraser:
    '<path d="m7 13.5 6.5-6.5a1.5 1.5 0 0 0 0-2.1L10.6 2a1.5 1.5 0 0 0-2.1 0L2 8.5a1.5 1.5 0 0 0 0 2.1L4.9 13.5z"/>' +
    '<path d="M5.5 5 10.5 10M7 13.5h7"/>',

  // Connectivity & port controls
  plug: '<path d="M6 2v3M10 2v3M4 5h8v2.5a4 4 0 0 1-8 0V5zM8 11.5V14"/>',
  'plug-plus':
    '<path d="M4 2.5V5M7.5 2.5V5M2.5 5h6.5v2.2a3.25 3.25 0 0 1-6.5 0V5zM5.75 10.5V14"/>' +
    '<path d="M12.5 2.5v4.5M10.25 4.75h4.5"/>',
  unplug:
    '<path d="m14 2-2 2M2 14l2-2"/>' +
    '<path d="M4.2 13.5a1.65 1.65 0 0 0 2.3 0L8 12 4 8l-1.5 1.5a1.65 1.65 0 0 0 0 2.3z"/>' +
    '<path d="M5.5 9.5 7 8M6.5 10.5 8 9"/>' +
    '<path d="M11.8 2.5a1.65 1.65 0 0 0-2.3 0L8 4l4 4 1.5-1.5a1.65 1.65 0 0 0 0-2.3z"/>',
  'link-plus':
    '<path d="M6.5 13.5h-2a2.25 2.25 0 0 1 0-4.5h2M9.5 9h2a2.25 2.25 0 0 1 0 4.5h-2M5.5 11.25h5"/>' +
    '<path d="M12 2v4.5M9.75 4.25h4.5"/>',
  power: '<path d="M8 2v5"/><path d="M11.8 4.2a5.5 5.5 0 1 1-7.6 0"/>',
  zap: '<path d="M9 1.5 3 9h4.5L7 14.5 13 7H8.5z"/>',

  // Certificates, auth, SNMP, transport & utilities
  key: '<circle cx="5.5" cy="10.5" r="3"/><path d="M7.6 8.4 13.5 2.5M11.5 4.5l1.8 1.8M9.5 6.5l1.5 1.5"/>',
  'file-plus':
    '<path d="M9.5 2H4a1.2 1.2 0 0 0-1 1.2v9.6A1.2 1.2 0 0 0 4 14h8a1.2 1.2 0 0 0 1-1.2V5.5z"/>' +
    '<path d="M9.5 2v3.5H13M8 7.5v4M6 9.5h4"/>',
  'file-check':
    '<path d="M9.5 2H4a1.2 1.2 0 0 0-1 1.2v9.6A1.2 1.2 0 0 0 4 14h8a1.2 1.2 0 0 0 1-1.2V5.5z"/>' +
    '<path d="M9.5 2v3.5H13M5.5 9.7 7.2 11.4 10.5 8"/>',
  'refresh-cw':
    '<path d="M13.5 3v3.5H10"/><path d="M13.2 6.5a5.5 5.5 0 1 0 .2 3.2"/>',
  'rotate-ccw':
    '<path d="M2.5 3v3.5H6"/><path d="M2.8 6.5a5.5 5.5 0 1 1-.2 3.2"/>',
  send: '<path d="M14 2 7 9"/><path d="m14 2-4.2 12-2.6-5L2 6.4z"/>',
  terminal: '<rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/><path d="m4.5 6 2.5 2-2.5 2M8.5 10H12"/>',
  save:
    '<path d="M3 2h8l3 3v8a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z"/>' +
    '<path d="M5 2v3.5h5.5V2M5 14V9.5h6V14"/>',
  download: '<path d="M8 2.5V10M5 7.5 8 10.5 11 7.5M2.5 11.5V13a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1v-1.5"/>',
  upload: '<path d="M8 10.5V3M5 5.5 8 2.5 11 5.5M2.5 11.5V13a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1v-1.5"/>',
  'log-out': '<path d="M6 2.5H3.5a1 1 0 0 0-1 1v9a1 1 0 0 0 1 1H6"/><path d="M10.5 5 13.5 8l-3 3M6.5 8h7"/>',
  play: '<path d="M4.5 3 13 8 4.5 13z" fill="currentColor" stroke-linejoin="round"/>',
  pause: '<rect x="3.5" y="3" width="3" height="10" rx=".6" fill="currentColor" stroke="none"/><rect x="9.5" y="3" width="3" height="10" rx=".6" fill="currentColor" stroke="none"/>',
  'fast-forward': '<path d="M2 4 7.5 8 2 12zM8.5 4 14 8 8.5 12z" fill="currentColor" stroke-linejoin="round"/>',
  clock: '<circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.5 1.5"/>',
  grid:
    '<rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/>' +
    '<rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/>',
  table: '<rect x="2" y="2.5" width="12" height="11" rx="1.5"/><path d="M2 6h12M2 10h12M6 6v7.5"/>',
  eye: '<path d="M1.5 8s2.5-4.5 6.5-4.5S14.5 8 14.5 8s-2.5 4.5-6.5 4.5S1.5 8 1.5 8z"/><circle cx="8" cy="8" r="2"/>',
  'eye-off':
    '<path d="M2 2l12 12M6.6 6.6a2 2 0 0 0 2.8 2.8"/>' +
    '<path d="M5.5 4A6.7 6.7 0 0 1 8 3.5c4 0 6.5 4.5 6.5 4.5a11.3 11.3 0 0 1-2 2.5"/>' +
    '<path d="M10.5 12A6.7 6.7 0 0 1 8 12.5C4 12.5 1.5 8 1.5 8a11.4 11.4 0 0 1 2.3-2.7"/>',
  shuffle:
    '<path d="M11 2.5h2.5V5M2.5 12.5 5.8 9.2M13.5 2.5 9.2 6.8"/>' +
    '<path d="M11 13.5h2.5V11M2.5 3.5l11 10"/>',
  'arrow-right': '<path d="M3 8h10M9 4l4 4-4 4"/>',
  'arrow-up-right': '<path d="M4.5 11.5 11.5 4.5M6 4.5h5.5V10"/>',
  'chevron-left': '<path d="M10 3.5 5.5 8 10 12.5"/>',
  'chevron-right': '<path d="M6 3.5 10.5 8 6 12.5"/>',
  info: '<circle cx="8" cy="8" r="6"/><path d="M8 7.5V11"/><circle cx="8" cy="5" r=".8" fill="currentColor" stroke="none"/>',
  'alert-triangle': '<path d="M7.1 2.6 1.8 12.2a1 1 0 0 0 .9 1.5h10.6a1 1 0 0 0 .9-1.5L8.9 2.6a1 1 0 0 0-1.8 0z"/><path d="M8 6v3.2"/><circle cx="8" cy="11.4" r=".75" fill="currentColor" stroke="none"/>',
  shield: '<path d="M8 1.5 13.5 4v4c0 3.2-2.3 5.5-5.5 6.5C4.8 13.5 2.5 11.2 2.5 8V4L8 1.5z"/>',
  inbox: '<path d="M2.5 9.5V4A1.5 1.5 0 0 1 4 2.5h8A1.5 1.5 0 0 1 13.5 4v5.5"/><path d="M2.5 9.5H6l1 1.5h2l1-1.5h3.5V12a1.5 1.5 0 0 1-1.5 1.5H4A1.5 1.5 0 0 1 2.5 12z"/>',
};

export function uiIcon(name: UiIconName, cls = 'ui-icon'): string {
  return `<svg class="${cls}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${UI_ICON_PATHS[name]}</svg>`;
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
  laptop: { label: 'Laptop', svg: '<rect x="2.5" y="3" width="11" height="7.5" rx="1.2"/><path d="M1.5 13h13"/>' },
  workstation: { label: 'Workstation', svg: '<rect x="2" y="2.5" width="12" height="8" rx="1.2"/><path d="M8 10.5v3M5 13.5h6"/>' },
  phone: { label: 'VoIP phone', svg: '<rect x="2.5" y="3" width="3" height="10" rx="1"/><rect x="5.5" y="4" width="8" height="8.5" rx="1"/><path d="M8 6.5h3M8 9h1M10.5 9h.5"/>' },
  printer: { label: 'Printer', svg: '<path d="M4.5 5.5v-3h7v3"/><rect x="2" y="5.5" width="12" height="5.5" rx="1.2"/><path d="M4.5 9.5h7v4h-7z"/>' },
  ap: { label: 'Access point', svg: '<circle cx="8" cy="12" r="1.2" fill="currentColor" stroke="none"/><path d="M5.2 9.2a4 4 0 0 1 5.6 0"/><path d="M2.6 6.6a7.6 7.6 0 0 1 10.8 0"/>' },
  camera: { label: 'IP camera', svg: '<rect x="1.5" y="4.5" width="9" height="7" rx="1.2"/><path d="M10.5 6.5 14.5 5v6l-4-1.5"/>' },
  server: { label: 'Server', svg: '<rect x="2" y="2.5" width="12" height="4.5" rx="1"/><rect x="2" y="9" width="12" height="4.5" rx="1"/><circle cx="4.5" cy="4.75" r=".75" fill="currentColor" stroke="none"/><circle cx="4.5" cy="11.25" r=".75" fill="currentColor" stroke="none"/><path d="M7.5 4.75h4M7.5 11.25h4"/>' },
  switch: { label: 'Switch / uplink', svg: '<rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/><path d="M4.5 6h7m-2-2 2 2-2 2M11.5 10h-7m2-2-2 2 2 2"/>' },
  endpoint: { label: 'Endpoint', svg: '<rect x="2" y="4" width="12" height="8" rx="1.5"/><circle cx="5.2" cy="8" r="1" fill="currentColor" stroke="none"/><path d="M8 8h3.5"/>' },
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
  return `<svg class="${cls}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ENDPOINT_ICONS[kind].svg}</svg>`;
}
