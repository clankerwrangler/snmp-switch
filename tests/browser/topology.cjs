const assert = require('node:assert/strict');

module.exports = async ({page, screenshot}) => {
  const state = () => page.evaluate(async () => (await fetch('/api/v1/state')).json());
  const topo = () => page.evaluate(async () => (await fetch('/api/v1/topology')).json());
  const primaryName = (await state()).switch.name;

  // Ensure the primary switch has a free port (earlier smoke steps attach an endpoint to its sole port).
  const initialState = await state();
  const hasFree = Object.values(initialState.ports).some(p => !p.link && !p.attachments.length);
  let addedUplinkId = null;
  if (!hasFree) {
    await page.locator('nav button[data-id=overview]').click();
    await page.getByRole('button', {name: '+ Add port', exact: true}).click();
    const dlg = page.getByRole('dialog');
    await dlg.getByLabel('Name', {exact: true}).fill('Uplink1');
    await dlg.getByRole('button', {name: 'Add port', exact: true}).click();
    await dlg.waitFor({state: 'hidden'});
    const updated = await state();
    addedUplinkId = Object.values(updated.ports).find(p => p.name === 'Uplink1').id;
  }

  // Open Topology tab and inspect initial primary-only view.
  await page.locator('nav button[data-id=topology]').click();
  await page.getByRole('heading', {name: 'Topology', exact: true, level: 1}).waitFor();
  await page.locator('#topology-map svg').waitFor();
  assert.equal((await topo()).switches.length, 1);

  // Add a second virtual switch with a full-length RFC 5737 IPv4 address and 4-digit SNMP port.
  await page.locator('#topology-switches').getByRole('button', {name: '+ Add switch', exact: true}).click();
  const dlg = page.getByRole('dialog');
  await dlg.getByLabel('Switch name', {exact: true}).fill('Access-SW2');
  await dlg.getByLabel('Switch ID', {exact: true}).fill('sw-2');
  await dlg.getByLabel('Initial ports', {exact: true}).fill('4');
  await dlg.getByLabel('Management IP', {exact: true}).fill('203.0.113.200');
  const snmpPortInp = dlg.locator('input[name=snmp_port]');
  if (await snmpPortInp.count()) await snmpPortInp.fill('1161');
  await dlg.getByRole('button', {name: 'Create switch', exact: true}).click();
  await dlg.waitFor({state: 'hidden'});

  // Sidebar switch selector now shows both switches.
  await page.locator('#active-switch').waitFor();
  assert.equal((await topo()).switches.length, 2);

  // Verify every Topology SVG node keeps its title and IP:port/ports-up subtitle inside the node rect.
  const svgBounds = await page.evaluate(() => {
    const svg = document.querySelector('#topology-map svg');
    const svgRect = svg.getBoundingClientRect();
    return [...svg.querySelectorAll('g.topo-node')].map(node => {
      const rect = node.querySelector('rect').getBoundingClientRect();
      const name = node.querySelector('.topo-node-name').getBoundingClientRect();
      const meta = node.querySelector('.topo-node-meta').getBoundingClientRect();
      return {
        id: node.getAttribute('data-switch-id'),
        metaText: node.querySelector('.topo-node-meta').textContent,
        rectLeft: rect.x,
        rectRight: rect.x + rect.width,
        nameRight: name.x + name.width,
        metaRight: meta.x + meta.width,
        svgLeft: svgRect.x,
        svgRight: svgRect.x + svgRect.width,
      };
    });
  });
  assert.equal(svgBounds.length, 2);
  for (const node of svgBounds) {
    assert.ok(node.metaRight <= node.rectRight - 8, `SVG meta overflows node rect: ${JSON.stringify(node)}`);
    assert.ok(node.nameRight <= node.rectRight - 8, `SVG name overflows node rect: ${JSON.stringify(node)}`);
    assert.ok(node.rectLeft >= node.svgLeft && node.rectRight <= node.svgRight + 1, `SVG node outside viewBox: ${JSON.stringify(node)}`);
  }

  // Connect primary switch and Access-SW2 with an inter-switch link.
  await page.locator('#topology-links').getByRole('button', {name: '+ Connect switches', exact: true}).first().click();
  await dlg.getByRole('heading', {name: 'Connect switches', exact: true}).waitFor();
  await dlg.getByRole('button', {name: 'Connect link', exact: true}).click();
  await dlg.waitFor({state: 'hidden'});

  const linked = await topo();
  assert.equal(linked.links.length, 1);
  assert.equal(linked.links[0].operational_up, true);
  assert.equal(linked.links[0].stp_state, 'forwarding');
  assert.equal(linked.links[0].lldp_a_sees_b, true);
  assert.equal(linked.links[0].lldp_b_sees_a, true);

  // LLDP neighbors table on Topology page displays the connected peer.
  await page.locator('#topology-lldp').getByText(primaryName).first().waitFor();

  // Switch back to primary switch via sidebar selector and check LLDP neighbor.
  await page.locator('#active-switch').selectOption('default');
  await page.locator('#topology-lldp').getByText('Access-SW2').first().waitFor();
  await page.locator('#topology-lldp').getByText('203.0.113.200').first().waitFor();
  if (screenshot) await screenshot('topology-desktop.png');

  // Check Overview shows LINK badge and Inter-switch link details.
  await page.locator('nav button[data-id=overview]').click();
  await page.locator('.port-grid button').filter({hasText: 'LINK'}).first().click();
  await page.locator('.port-detail').getByRole('heading', {name: 'Inter-switch link', exact: true}).waitFor();
  await page.locator('.port-detail').getByText('Access-SW2').first().waitFor();

  // Mobile layout on Topology page must have zero horizontal overflow.
  await page.locator('nav button[data-id=topology]').click();
  await page.setViewportSize({width: 390, height: 844});
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), false);
  if (screenshot) await screenshot('topology-mobile.png');
  await page.setViewportSize({width: 1440, height: 1100});

  // Disconnect link and delete secondary switch to restore clean single-switch state.
  await page.locator('#topology-links').getByRole('button', {name: 'Disconnect', exact: true}).click();
  await dlg.getByRole('button', {name: 'Disconnect link', exact: true}).click();
  await dlg.waitFor({state: 'hidden'});
  assert.equal((await topo()).links.length, 0);

  await page.locator('#topology-switches').getByRole('button', {name: 'Delete', exact: true}).click();
  await dlg.getByRole('button', {name: 'Delete switch', exact: true}).click();
  await dlg.waitFor({state: 'hidden'});
  assert.equal((await topo()).switches.length, 1);
  assert.equal((await state()).switch_id, 'default');

  if (addedUplinkId) {
    await page.locator('nav button[data-id=overview]').click();
    await page.locator(`button[data-action=select-port][data-id="${addedUplinkId}"]`).click();
    await page.locator('.port-detail').getByRole('button', {name: 'Delete port', exact: true}).click();
    await dlg.getByRole('button', {name: 'Delete port', exact: true}).click();
    await dlg.waitFor({state: 'hidden'});
  }
  console.log('Topology UI passed: multi-switch creation, switch selector, link wiring, LLDP neighbors, mobile layout, and cleanup.');
};
