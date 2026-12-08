import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEFAULT_LLDP_TX_TLVS,
  LLDP_PORT_ID_SUBTYPES,
  activeLldpTlvPreset,
  applyLldpTlvPreset,
  bulkLldpSectionVisibility,
  derivePortMac,
  lldpSectionVisibility,
  portIdSubtypeMeta,
  resolveLldpPortDesc,
  resolveLldpPortId,
} from '../ui/src/lldp.ts';

test('LLDP Port ID subtypes are sorted strictly by IEEE 802.1AB numeric code (1..7)', () => {
  assert.deepEqual(
    LLDP_PORT_ID_SUBTYPES.map((item) => item.code),
    [1, 2, 3, 4, 5, 6, 7],
  );
  assert.equal(portIdSubtypeMeta('unknown').value, 'interfaceName');
});

test('LLDP visibility collapses strictly by selected mode (matching Port access control)', () => {
  assert.deepEqual(lldpSectionVisibility('txAndRx'), { showTx: true, showNotify: true });
  assert.deepEqual(lldpSectionVisibility('txOnly'), { showTx: true, showNotify: true });
  assert.deepEqual(lldpSectionVisibility('rxOnly'), { showTx: false, showNotify: true });
  assert.deepEqual(lldpSectionVisibility('disabled'), { showTx: false, showNotify: false });

  // Bulk configure stays collapsed on Leave unchanged / Disabled, expands by chosen mode.
  assert.deepEqual(bulkLldpSectionVisibility(''), { showTx: false, showNotify: false });
  assert.deepEqual(bulkLldpSectionVisibility('txAndRx'), { showTx: true, showNotify: true });
  assert.deepEqual(bulkLldpSectionVisibility('txOnly'), { showTx: true, showNotify: true });
  assert.deepEqual(bulkLldpSectionVisibility('rxOnly'), { showTx: false, showNotify: true });
  assert.deepEqual(bulkLldpSectionVisibility('disabled'), { showTx: false, showNotify: false });
});

test('TLV presets apply cleanly and preserve custom combinations', () => {
  assert.equal(activeLldpTlvPreset(DEFAULT_LLDP_TX_TLVS), 'basic');
  const all = applyLldpTlvPreset('all');
  assert.equal(activeLldpTlvPreset(all), 'all');
  assert.equal(Object.values(all).every(Boolean), true);

  const none = applyLldpTlvPreset('none');
  assert.equal(activeLldpTlvPreset(none), 'none');
  assert.equal(Object.values(none).some(Boolean), false);

  const custom = { ...DEFAULT_LLDP_TX_TLVS, port_vlan: true };
  assert.equal(activeLldpTlvPreset(custom), 'custom');
});

test('Port ID live preview matches backend derivation for all 7 subtypes', () => {
  assert.equal(derivePortMac('02:00:00:00:00:01', 1), '02:00:00:00:00:02');
  assert.equal(derivePortMac('00:11:22:33:44:ff', 1), '02:11:22:33:45:00');

  const base = {
    portName: 'Ethernet1',
    portAlias: 'Uplink',
    bridgePort: 1,
    ifIndex: 101,
    switchName: 'Core-SW1',
    baseMac: '02:00:00:00:01:00',
    managementIp: '192.0.2.10',
    snmpHost: '198.51.100.5',
    vlans: [{ vid: 10, svi_ip: '203.0.113.1' }],
  };

  assert.equal(resolveLldpPortId({ ...base, subtype: 'interfaceAlias' }), 'Uplink');
  assert.equal(resolveLldpPortId({ ...base, portAlias: '   ', subtype: 'interfaceAlias' }), 'Ethernet1');
  assert.equal(resolveLldpPortId({ ...base, subtype: 'portComponent' }), 'port-1');
  assert.equal(resolveLldpPortId({ ...base, subtype: 'macAddress' }), '02:00:00:00:01:01');
  assert.equal(resolveLldpPortId({ ...base, subtype: 'networkAddress' }), '192.0.2.10');
  assert.equal(resolveLldpPortId({ ...base, managementIp: null, subtype: 'networkAddress' }), '198.51.100.5');
  assert.equal(resolveLldpPortId({ ...base, managementIp: null, snmpHost: '2001:db8::5', subtype: 'networkAddress' }), '2001:db8::5');
  assert.equal(resolveLldpPortId({ ...base, managementIp: null, snmpHost: '0::0', subtype: 'networkAddress' }), '203.0.113.1');
  assert.equal(resolveLldpPortId({ ...base, managementIp: null, snmpHost: '0.0.0.0', vlans: [], subtype: 'networkAddress' }), '0.0.0.0');
  assert.equal(resolveLldpPortId({ ...base, subtype: 'interfaceName' }), 'Ethernet1');
  assert.equal(resolveLldpPortId({ ...base, subtype: 'agentCircuitId' }), 'Core-SW1:Ethernet1');
  assert.equal(resolveLldpPortId({ ...base, subtype: 'local' }), '101');
  assert.equal(resolveLldpPortId({ ...base, subtype: 'local', override: '  custom-42  ' }), 'custom-42');

  const truncated = resolveLldpPortId({
    ...base,
    switchName: '\u00e9'.repeat(100),
    portName: '\u00e9'.repeat(50),
    subtype: 'agentCircuitId',
  });
  assert.ok(new TextEncoder().encode(truncated).length <= 255);

  assert.equal(resolveLldpPortDesc({ portAlias: '', portName: 'Ethernet1' }), 'Ethernet1');
  assert.equal(resolveLldpPortDesc({ portAlias: 'Uplink', portName: 'Ethernet1' }), 'Uplink');
  assert.equal(resolveLldpPortDesc({ override: 'Fiber 1', portAlias: 'Uplink', portName: 'Ethernet1' }), 'Fiber 1');
});
