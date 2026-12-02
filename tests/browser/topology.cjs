const assert = require('node:assert/strict');

module.exports = async ({page, screenshot}) => {
  const state = () => page.evaluate(async () => (await fetch('/api/v1/state')).json());
  const topo = () => page.evaluate(async () => (await fetch('/api/v1/topology')).json());
  const firstSwitchId = (await state()).switch_id;
  const firstSwitchName = (await state()).switch.name;
  const waitHidden = async (dialogLocator, step) => {
    try {
      await dialogLocator.waitFor({state: 'hidden'});
    } catch (err) {
      const info = await dialogLocator.evaluate(el => ({
        open: el.open,
        heading: el.querySelector('h2')?.textContent?.trim() || '',
        formError: el.querySelector('.form-error')?.textContent?.trim() || '',
      })).catch(() => null);
      throw new Error(`${step}: dialog did not close (${JSON.stringify(info)}): ${err.message}`);
    }
  };

  // Ensure the first switch has a free port (earlier smoke steps attach an endpoint to its sole port).
  const initialState = await state();
  const hasFree = Object.values(initialState.ports).some(p => !p.link && !p.attachments.length);
  let addedUplinkId = null;
  if (!hasFree) {
    await page.locator('nav button[data-id=overview]').click();
    await page.getByRole('button', {name: 'Add port', exact: true}).click();
    const dlg = page.getByRole('dialog');
    await dlg.getByLabel('Name', {exact: true}).fill('Uplink1');
    await dlg.getByRole('button', {name: 'Add port', exact: true}).click();
    await waitHidden(dlg, 'Add uplink port');
    const updated = await state();
    addedUplinkId = Object.values(updated.ports).find(p => p.name === 'Uplink1').id;
  }

  // Open Topology tab and inspect initial single-switch peer view (no "primary" badge or field).
  await page.locator('nav button[data-id=topology]').click();
  await page.getByRole('heading', {name: 'Topology', exact: true, level: 1}).waitFor();
  await page.locator('#topology-map svg').waitFor();
  assert.equal(await page.locator('#topology-map button').count(), 0, 'Topology map header must not repeat Add/Connect buttons');
  const initialTopo = await topo();
  assert.equal(initialTopo.switches.length, 1);
  assert.equal('primary' in initialTopo.switches[0], false, 'Topology switches must not expose a primary flag');
  assert.equal(await page.locator('#topology-switches').getByText(/^Primary$/i).count(), 0, 'Topology must not render a Primary badge');

  // Add a second virtual switch copying RADIUS settings & SNMP access, with RFC 5737 IPv4 address.
  await page.locator('#topology-switches').getByRole('button', {name: 'Add switch', exact: true}).click();
  const dlg = page.getByRole('dialog');
  await dlg.getByLabel('Switch name', {exact: true}).fill('Access-SW2');
  await dlg.getByLabel('Switch ID', {exact: true}).fill('sw-2');
  await dlg.getByLabel('Initial ports', {exact: true}).fill('4');
  await dlg.getByLabel('Management IP', {exact: true}).fill('203.0.113.200');
  const snmpPortInp = dlg.locator('input[name=snmp_port]');
  if (await snmpPortInp.count()) await snmpPortInp.fill('1161');
  const copyRadiusCb = dlg.locator('input[name=copy_radius]');
  assert.equal(await copyRadiusCb.count(), 1, 'Add virtual switch must offer Copy RADIUS settings checkbox');
  await copyRadiusCb.check();
  await dlg.getByRole('button', {name: 'Create switch', exact: true}).click();
  await waitHidden(dlg, 'Create switch sw-2');

  // Sidebar switch selector now shows both switches, with distinct non-overlapping MAC blocks.
  await page.locator('#active-switch').waitFor();
  const afterAddTopo = await topo();
  assert.equal(afterAddTopo.switches.length, 2);
  assert.notEqual(afterAddTopo.switches[0].base_mac, afterAddTopo.switches[1].base_mac);
  const sw1State = await state();
  const sw2State = await page.evaluate(async () => (await fetch('/api/v1/state?switch_id=sw-2')).json());
  assert.deepEqual(Object.keys(sw2State.endpoints).sort(), Object.keys(sw1State.endpoints).sort(), 'Endpoints must be shared across switches');
  assert.deepEqual(Object.keys(sw2State.radius.templates).sort(), Object.keys(sw1State.radius.templates).sort(), 'Supplicant templates must be shared across switches');
  assert.deepEqual(Object.keys(sw2State.radius.materials).sort(), Object.keys(sw1State.radius.materials).sort(), 'Certificates/CSRs must be shared across switches');
  assert.equal(sw2State.radius.servers.length, sw1State.radius.servers.length, 'RADIUS servers copied on create');

  // Verify Copy from switch button works on RADIUS & SNMP pages when multiple switches exist.
  await page.locator('nav button[data-id=radius]').click();
  await page.getByRole('button', {name: 'Copy from switch', exact: true}).click();
  await dlg.getByRole('heading', {name: 'Copy settings to Access-SW2', exact: true}).waitFor();
  await dlg.getByRole('button', {name: 'Copy settings', exact: true}).click();
  await waitHidden(dlg, 'Copy settings to sw-2');
  await page.locator('nav button[data-id=snmp]').click();
  await page.getByRole('button', {name: 'Copy from switch', exact: true}).waitFor();

  // Verify Endpoint library on Access-SW2 shows shared endpoints & Switch 1 attachment, and cross-switch move works!
  await page.locator('nav button[data-id=endpoints]').click();
  const attachedOnFirst = Object.entries(afterAddTopo.endpoint_attachments || {}).find(([, att]) => att.switch_id === firstSwitchId);
  if (attachedOnFirst) {
    const [moveEpId, origAtt] = attachedOnFirst;
    const epName = sw1State.endpoints[moveEpId].name;
    const moveRow = page.locator('tbody tr').filter({hasText: epName});
    await moveRow.getByText(`${origAtt.switch_name} · ${origAtt.port_name}`).waitFor();
    await moveRow.getByRole('button', {name: `${origAtt.switch_name} · ${origAtt.port_name}`}).click();
    const moveOptText = await dlg.locator('select[name=endpoint] option:checked').textContent();
    assert.ok(moveOptText.includes(`On ${origAtt.switch_name} · ${origAtt.port_name} — will move`), `Unexpected option text: ${moveOptText}`);
    await dlg.getByRole('button', {name: 'Connect endpoint', exact: true}).click();
    await waitHidden(dlg, 'Move endpoint to sw-2');
    assert.equal((await topo()).endpoint_attachments[moveEpId].switch_id, 'sw-2', 'Endpoint must move cleanly from Switch 1 to Switch 2');
    // Move endpoint back to first switch so subsequent link wiring keeps free ports clean.
    const sw1Refresh = page.waitForResponse(r => r.request().method() === 'GET' && r.url().includes(`/api/v1/state?switch_id=${firstSwitchId}`) && r.status() === 200);
    await page.locator('#active-switch').selectOption(firstSwitchId);
    await sw1Refresh;
    await moveRow.getByRole('button', {name: /Access-SW2 ·/}).click();
    await dlg.locator('select[name=port]').selectOption(origAtt.port_id);
    await dlg.getByRole('button', {name: 'Connect endpoint', exact: true}).click();
    await waitHidden(dlg, 'Move endpoint back to first switch');
    const sw2Refresh = page.waitForResponse(r => r.request().method() === 'GET' && r.url().includes('/api/v1/state?switch_id=sw-2') && r.status() === 200);
    await page.locator('#active-switch').selectOption('sw-2');
    await sw2Refresh;
  }
  await page.locator('nav button[data-id=topology]').click();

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

  // Connect first switch and Access-SW2 with an inter-switch link.
  await page.locator('#topology-links').getByRole('button', {name: 'Connect switches', exact: true}).first().click();
  await dlg.getByRole('heading', {name: 'Connect switches', exact: true}).waitFor();
  await dlg.getByRole('button', {name: 'Connect link', exact: true}).click();
  await waitHidden(dlg, 'Connect inter-switch link');

  const linked = await topo();
  assert.equal(linked.links.length, 1);
  assert.equal(linked.links[0].operational_up, true);
  assert.equal(linked.links[0].stp_state, 'forwarding');
  assert.equal(linked.links[0].lldp_a_sees_b, true);
  assert.equal(linked.links[0].lldp_b_sees_a, true);

  // LLDP neighbors table on Topology page displays the connected peer.
  await page.locator('#topology-lldp').getByText(firstSwitchName).first().waitFor();

  // Switch back to first switch via sidebar selector and check LLDP neighbor.
  await page.locator('#active-switch').selectOption(firstSwitchId);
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

  // Disconnect link and delete Access-SW2 via calm Manage dialog to restore clean single-switch state.
  await page.locator('#topology-links').getByRole('button', {name: 'Disconnect', exact: true}).click();
  await dlg.getByRole('button', {name: 'Disconnect link', exact: true}).click();
  await waitHidden(dlg, 'Disconnect inter-switch link');
  await page.locator('#topology-links').getByText('No inter-switch links', {exact: true}).waitFor();
  assert.equal((await topo()).links.length, 0);

  // Verify the initial switch's Manage dialog also offers Delete switch (no primary restriction).
  await page.locator('#topology-switches').locator(`button[data-action=manage-switch][data-id="${firstSwitchId}"]`).click();
  await dlg.getByRole('button', {name: 'Delete switch…', exact: true}).waitFor();
  await dlg.getByRole('button', {name: 'Done', exact: true}).click();
  await waitHidden(dlg, 'Close first switch Manage dialog');

  await page.locator('#topology-switches').locator('button[data-action=manage-switch][data-id=sw-2]').click();
  await dlg.getByRole('button', {name: 'Delete switch…', exact: true}).click();
  await dlg.getByRole('button', {name: 'Delete switch', exact: true}).click();
  await waitHidden(dlg, 'Delete switch sw-2');
  await page.waitForFunction(() => document.querySelectorAll('#topology-switches tbody tr').length === 1);
  assert.equal((await topo()).switches.length, 1);
  assert.equal((await state()).switch_id, firstSwitchId);

  if (addedUplinkId) {
    await page.locator('nav button[data-id=overview]').click();
    await page.locator(`button[data-action=select-port][data-id="${addedUplinkId}"]`).click();
    await page.locator('.port-detail').getByRole('button', {name: 'Configure port', exact: true}).click();
    await dlg.getByRole('button', {name: 'Delete port', exact: true}).click();
    await dlg.getByRole('button', {name: 'Delete port', exact: true}).click();
    await dlg.waitFor({state: 'hidden'});
  }
  console.log('Topology UI passed: multi-switch creation, shared lab library, cross-switch move, copy settings, link wiring, LLDP neighbors, calm Manage dialog, mobile layout, and cleanup.');
};
