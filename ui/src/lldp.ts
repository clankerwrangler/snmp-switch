export type LldpMode = 'txAndRx' | 'txOnly' | 'rxOnly' | 'disabled';

export type LldpPortIdSubtype =
  | 'interfaceAlias'
  | 'portComponent'
  | 'macAddress'
  | 'networkAddress'
  | 'interfaceName'
  | 'agentCircuitId'
  | 'local';

export type LldpTlvKey =
  | 'port_desc'
  | 'sys_name'
  | 'sys_desc'
  | 'sys_cap'
  | 'mgmt_addr'
  | 'port_vlan'
  | 'vlan_name'
  | 'max_frame_size';

export type LldpTxTlvs = Record<LldpTlvKey, boolean>;

export type LldpTlvPreset = 'all' | 'basic' | 'none';

export const DEFAULT_LLDP_TX_TLVS: LldpTxTlvs = {
  port_desc: true,
  sys_name: true,
  sys_desc: true,
  sys_cap: true,
  mgmt_addr: true,
  port_vlan: false,
  vlan_name: false,
  max_frame_size: false,
};

export const LLDP_PORT_ID_SUBTYPES: ReadonlyArray<{
  value: LldpPortIdSubtype;
  code: number;
  label: string;
  shortLabel: string;
  hint: string;
}> = [
  { value: 'interfaceName', code: 5, label: 'Interface name (5)', shortLabel: 'ifName', hint: 'Optional 1–255 octet UTF-8 name' },
  { value: 'interfaceAlias', code: 1, label: 'Interface alias (1)', shortLabel: 'ifAlias', hint: 'Optional 1–255 octet UTF-8 alias' },
  { value: 'macAddress', code: 3, label: 'MAC address (3)', shortLabel: 'MAC', hint: 'Optional unicast 6-octet MAC (e.g. 02:aa:bb:cc:dd:ee)' },
  { value: 'networkAddress', code: 4, label: 'Network address (4)', shortLabel: 'Net addr', hint: 'Optional unicast IPv4 or IPv6 address' },
  { value: 'portComponent', code: 2, label: 'Port component (2)', shortLabel: 'Component', hint: 'Optional 1–255 octet component label' },
  { value: 'agentCircuitId', code: 6, label: 'Agent circuit ID (6)', shortLabel: 'Circuit ID', hint: 'Optional 1–255 octet circuit identifier' },
  { value: 'local', code: 7, label: 'Local (7)', shortLabel: 'Local', hint: 'Optional 1–255 octet local identifier' },
];

export const LLDP_TLV_GROUPS: ReadonlyArray<{
  label: string;
  items: ReadonlyArray<{ key: LldpTlvKey; label: string }>;
}> = [
  {
    label: 'Basic (802.1AB)',
    items: [
      { key: 'port_desc', label: 'Port description' },
      { key: 'sys_name', label: 'System name' },
      { key: 'sys_desc', label: 'System description' },
      { key: 'sys_cap', label: 'System capabilities' },
      { key: 'mgmt_addr', label: 'Management address' },
    ],
  },
  {
    label: 'Extensions (802.1 / 802.3)',
    items: [
      { key: 'port_vlan', label: 'Port VLAN ID (PVID)' },
      { key: 'vlan_name', label: 'VLAN names' },
      { key: 'max_frame_size', label: 'Max frame size' },
    ],
  },
];

export const LLDP_TLV_KEYS: ReadonlyArray<LldpTlvKey> = [
  'port_desc',
  'sys_name',
  'sys_desc',
  'sys_cap',
  'mgmt_addr',
  'port_vlan',
  'vlan_name',
  'max_frame_size',
];

export function isLldpTxMode(mode: string): boolean {
  return mode === 'txAndRx' || mode === 'txOnly';
}

export function shouldInitiallyExpandLldp(mode: LldpMode, switchLldpEnabled: boolean): boolean {
  return switchLldpEnabled && isLldpTxMode(mode);
}

export function lldpSectionVisibility(mode: LldpMode): { showTx: boolean; showNotify: boolean } {
  return {
    showTx: isLldpTxMode(mode),
    showNotify: mode !== 'disabled',
  };
}

export function bulkLldpSectionVisibility(mode: LldpMode | ''): { showTx: boolean; showNotify: boolean } {
  return {
    showTx: mode === '' || isLldpTxMode(mode),
    showNotify: mode !== 'disabled',
  };
}

export interface LldpDisclosureState {
  open: boolean;
  showTx: boolean;
  showNotify: boolean;
}

export function initialLldpDisclosureState(mode: LldpMode, switchLldpEnabled: boolean): LldpDisclosureState {
  return {
    open: shouldInitiallyExpandLldp(mode, switchLldpEnabled),
    ...lldpSectionVisibility(mode),
  };
}

export function applyLldpModeChange(
  current: LldpDisclosureState,
  nextMode: LldpMode,
): LldpDisclosureState {
  const vis = lldpSectionVisibility(nextMode);
  return {
    open: vis.showTx ? true : current.open,
    ...vis,
  };
}

export function applyManualLldpToggle(
  current: LldpDisclosureState,
  open: boolean,
): LldpDisclosureState {
  return { ...current, open };
}

export function normalizeLldpTxTlvs(raw?: Partial<LldpTxTlvs> | null): LldpTxTlvs {
  return {
    ...DEFAULT_LLDP_TX_TLVS,
    ...(raw ?? {}),
  };
}

export function applyLldpTlvPreset(preset: LldpTlvPreset): LldpTxTlvs {
  if (preset === 'all') {
    return {
      port_desc: true,
      sys_name: true,
      sys_desc: true,
      sys_cap: true,
      mgmt_addr: true,
      port_vlan: true,
      vlan_name: true,
      max_frame_size: true,
    };
  }
  if (preset === 'basic') {
    return { ...DEFAULT_LLDP_TX_TLVS };
  }
  return {
    port_desc: false,
    sys_name: false,
    sys_desc: false,
    sys_cap: false,
    mgmt_addr: false,
    port_vlan: false,
    vlan_name: false,
    max_frame_size: false,
  };
}

export function activeLldpTlvPreset(tlvs: LldpTxTlvs): LldpTlvPreset | 'custom' {
  for (const preset of ['all', 'basic', 'none'] as const) {
    const target = applyLldpTlvPreset(preset);
    if (LLDP_TLV_KEYS.every((k) => Boolean(tlvs[k]) === target[k])) {
      return preset;
    }
  }
  return 'custom';
}

export function portIdSubtypeMeta(subtype: LldpPortIdSubtype) {
  return LLDP_PORT_ID_SUBTYPES.find((item) => item.value === subtype) ?? LLDP_PORT_ID_SUBTYPES[0];
}

export function portIdSubtypeShortLabel(subtype?: string | null): string {
  const match = LLDP_PORT_ID_SUBTYPES.find((item) => item.value === subtype);
  return match ? match.shortLabel : subtype ?? 'ifName';
}

export function derivePortMac(baseMac: string, bridgePort: number): string {
  const clean = baseMac.replace(/[^0-9a-fA-F]/g, '');
  if (clean.length !== 12) return baseMac.toLowerCase();
  const sum = (BigInt('0x' + clean) + BigInt(bridgePort)) & ((1n << 48n) - 1n);
  const bytes: number[] = [];
  for (let shift = 40n; shift >= 0n; shift -= 8n) {
    bytes.push(Number((sum >> shift) & 0xffn));
  }
  bytes[0] = (bytes[0] | 0x02) & 0xfe;
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join(':');
}

function truncateUtf8(value: string, maxOctets = 255): string {
  const enc = new TextEncoder();
  const bytes = enc.encode(value);
  if (bytes.length <= maxOctets) return value;
  let end = maxOctets;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) end -= 1;
  return new TextDecoder().decode(bytes.subarray(0, end));
}

function isSpecificIpv4(value?: string | null): boolean {
  if (!value) return false;
  const trimmed = value.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;
  return nums.some((n) => n !== 0);
}

function isSpecificIpv6(value?: string | null): boolean {
  if (!value) return false;
  const trimmed = value.trim();
  if (!trimmed.includes(':') || trimmed.includes('%')) return false;
  return !/^[0:]+$/.test(trimmed);
}

export function autoLldpNetworkAddress(params: {
  managementIp?: string | null;
  snmpHost?: string | null;
  vlans?: ReadonlyArray<{ vid: number; svi_ip?: string | null }>;
}): string {
  if (isSpecificIpv4(params.managementIp)) return params.managementIp!.trim();
  if (isSpecificIpv4(params.snmpHost)) return params.snmpHost!.trim();
  if (isSpecificIpv6(params.snmpHost)) return params.snmpHost!.trim();
  const sorted = [...(params.vlans ?? [])].sort((a, b) => a.vid - b.vid);
  for (const vlan of sorted) {
    if (isSpecificIpv4(vlan.svi_ip)) return vlan.svi_ip!.trim();
  }
  return '0.0.0.0';
}

export function resolveAutoLldpPortId(params: {
  subtype: LldpPortIdSubtype;
  portName: string;
  portAlias: string;
  bridgePort: number;
  ifIndex: number;
  switchName: string;
  baseMac: string;
  managementIp?: string | null;
  snmpHost?: string | null;
  vlans?: ReadonlyArray<{ vid: number; svi_ip?: string | null }>;
}): string {
  switch (params.subtype) {
    case 'interfaceAlias':
      return params.portAlias.trim() || params.portName;
    case 'portComponent':
      return `port-${params.bridgePort}`;
    case 'macAddress':
      return derivePortMac(params.baseMac, params.bridgePort);
    case 'networkAddress':
      return autoLldpNetworkAddress({
        managementIp: params.managementIp,
        snmpHost: params.snmpHost,
        vlans: params.vlans,
      });
    case 'agentCircuitId':
      return truncateUtf8(`${params.switchName}:${params.portName}`, 255);
    case 'local':
      return String(params.ifIndex);
    case 'interfaceName':
    default:
      return params.portName;
  }
}

export function resolveLldpPortId(params: {
  subtype: LldpPortIdSubtype;
  override?: string | null;
  portName: string;
  portAlias: string;
  bridgePort: number;
  ifIndex: number;
  switchName: string;
  baseMac: string;
  managementIp?: string | null;
  snmpHost?: string | null;
  vlans?: ReadonlyArray<{ vid: number; svi_ip?: string | null }>;
}): string {
  const cleaned = (params.override ?? '').trim();
  if (cleaned) return cleaned;
  return resolveAutoLldpPortId(params);
}

export function resolveLldpPortDesc(params: {
  override?: string | null;
  portAlias: string;
  portName: string;
}): string {
  const cleaned = (params.override ?? '').trim();
  if (cleaned) return cleaned;
  return params.portAlias || params.portName;
}
