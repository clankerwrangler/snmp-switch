// Runs inside the maintained synthetic loopback browser launcher after topology checks.
const assert = require('node:assert/strict');

module.exports = async function uxPolishChecks({page, screenshot}) {
  const url = path => new URL('/api/v1' + path, page.url()).href;
  const state = async () => (await page.request.get(url('/state'))).json();
  const dialog = page.locator('dialog');

  // 1. SNMP page: readiness banner, SNMPv3 inline VACM group creation, secret toggle,
  //    copyable snmpwalk (placeholder secrets only), OID MIB chips, delete reference list,
  //    Quick Setup SNMPv3 mode, and section filter pills.
  await page.locator('nav button[data-id=snmp]').click();
  await page.getByRole('heading', {name: 'SNMP', exact: true, level: 1}).waitFor();
  await page.locator('#snmp-readiness-banner').waitFor();
  assert.ok((await page.locator('#snmp-readiness-banner').textContent()).includes('Enable the SNMP UDP listener'));
  await page.locator('#snmp-readiness-banner').getByRole('button', {name: 'Enable listener', exact: true}).waitFor();

  // Ensure default 'all' OID view exists for inline group creation.
  if (!(await state()).views.all) {
    await page.getByRole('button', {name: 'Add OID view', exact: true}).click();
    await page.getByLabel('Name', {exact: true}).fill('iso');
    await page.getByRole('button', {name: 'Apply', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
  }

  // Test OID view standard MIB subtree quick-chips.
  await page.getByRole('button', {name: 'Add OID view', exact: true}).click();
  await page.getByLabel('Name', {exact: true}).fill('LLDP + IF-MIB view');
  await dialog.getByRole('button', {name: 'IF-MIB (.2 / .31)', exact: true}).click();
  await dialog.getByRole('button', {name: 'LLDP-MIB (1.0.8802.1.1.2)', exact: true}).click();
  assert.equal(await dialog.locator('input[name=includes]').inputValue(), '1.3.6.1.2.1.2, 1.3.6.1.2.1.31, 1.0.8802.1.1.2');
  await dialog.getByRole('button', {name: 'Apply', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  const createdView = Object.values((await state()).views).find(v => v.name === 'LLDP + IF-MIB view');
  assert.deepEqual(createdView.includes, ['1.3.6.1.2.1.2', '1.3.6.1.2.1.31', '1.0.8802.1.1.2']);

  // Test one-step SNMPv3 user + inline Read-Write VACM group creation + Show/Hide toggle.
  await page.locator('.settings-grid').getByRole('button', {name: 'Add SNMPv3 user', exact: true}).click();
  assert.equal(await dialog.locator('select[name=group_choice]').inputValue(), 'create:read');
  await dialog.getByLabel('Label', {exact: true}).fill('NetOps v3');
  await dialog.getByLabel('Username', {exact: true}).fill('netops');
  const authInput = dialog.getByLabel('Authentication passphrase', {exact: true});
  const privInput = dialog.getByLabel('Privacy passphrase', {exact: true});
  await authInput.fill('netops-auth-1234');
  await privInput.fill('netops-priv-5678');
  assert.equal(await authInput.getAttribute('type'), 'password');
  const authToggle = dialog.locator('[data-security=auth] .secret-toggle');
  await authToggle.click();
  assert.equal(await authInput.getAttribute('type'), 'text');
  assert.equal(await authToggle.getAttribute('aria-pressed'), 'true');
  assert.equal(await authToggle.getAttribute('aria-label'), 'Hide secret');
  await authToggle.click();
  assert.equal(await authInput.getAttribute('type'), 'password');
  await dialog.locator('select[name=group_choice]').selectOption('create:read-write');
  await dialog.getByRole('button', {name: 'Apply', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  const afterV3 = await state();
  const v3User = Object.values(afterV3.credentials).find(c => c.label === 'NetOps v3');
  assert.ok(v3User && v3User.version === '3' && v3User.group_id);
  const v3Group = afterV3.groups[v3User.group_id];
  assert.ok(v3Group && v3Group.polling.enabled && v3Group.writing.enabled);
  assert.equal(v3Group.minimum_security_level, 'authPriv');

  // Verify Copy snmpwalk button on enabled SNMPv3 user has accurate flags and zero leaked secrets.
  const userRow = page.locator('.setting-row').filter({has: page.locator('b', {hasText: /^NetOps v3$/})});
  const copyBtn = userRow.getByRole('button', {name: 'Copy snmpwalk', exact: true});
  const cmd = await copyBtn.getAttribute('data-copy');
  assert.ok(cmd.startsWith('snmpwalk -v3 -l authPriv -u netops -a SHA-256 -A \'<AUTH_PASS>\' -x AES -X \'<PRIV_PASS>\''), cmd);
  assert.equal(cmd.includes('netops-auth-1234'), false);
  assert.equal(cmd.includes('netops-priv-5678'), false);
  await copyBtn.click();
  await page.locator('#toast.show').filter({hasText: 'Copied snmpwalk'}).waitFor();

  // Verify SNMPv3 group-minimum mismatch and ungrouped users show explicit amber warning pills.
  await userRow.getByRole('button', {name: 'Edit', exact: true}).click();
  await dialog.locator('select[name=security_level]').selectOption('noAuthNoPriv');
  await dialog.getByRole('button', {name: 'Apply', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  await userRow.locator('.pill.amber').filter({hasText: 'Blocked · group requires authPriv'}).waitFor();

  await userRow.getByRole('button', {name: 'Edit', exact: true}).click();
  await dialog.locator('select[name=group_choice]').selectOption('none');
  await dialog.getByRole('button', {name: 'Apply', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  await userRow.locator('.pill.amber').filter({hasText: 'No group · traps only'}).waitFor();

  // Restore NetOps v3 back to authPriv + its VACM group (keeping saved passphrases) and confirm warning clears.
  await userRow.getByRole('button', {name: 'Edit', exact: true}).click();
  await dialog.locator('select[name=security_level]').selectOption('authPriv');
  await dialog.locator('select[name=group_choice]').selectOption(`group:${v3Group.id}`);
  await dialog.getByRole('button', {name: 'Apply', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  assert.equal(await userRow.locator('.pill.amber').count(), 0);

  // Verify blocked delete modal lists exact referencing records (reached calmly inside Edit group).
  const groupRow = page.locator('.setting-row').filter({has: page.locator('b', {hasText: v3Group.label})});
  assert.deepEqual(await groupRow.locator('.row-buttons button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-label'))), ['Edit']);
  await groupRow.getByRole('button', {name: 'Edit', exact: true}).click();
  await dialog.getByRole('button', {name: 'Delete', exact: true}).click();
  await dialog.locator('.ref-warning').filter({hasText: 'NetOps v3'}).waitFor();
  await dialog.getByRole('button', {name: 'Cancel', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  // Verify NO SNMP section filter pills exist, and SNMPv3 users & SNMPv3 groups sit directly side-by-side.
  assert.equal(await page.locator('[data-snmp-tab], .snmp-section-bar').count(), 0);
  const snmpBoxes = await page.evaluate(() => {
    const byTitle = title => {
      const card = [...document.querySelectorAll('section.card')].find(c => c.querySelector('h2')?.textContent?.trim() === title);
      if (!card) return null;
      const r = card.getBoundingClientRect();
      return {x: r.x, y: r.y, width: r.width};
    };
    return {v3Users: byTitle('SNMPv3 users'), v3Groups: byTitle('SNMPv3 groups'), v2c: byTitle('SNMPv2c communities'), oid: byTitle('OID views')};
  });
  assert.ok(snmpBoxes.v3Users && snmpBoxes.v3Groups && snmpBoxes.v3Groups.x > snmpBoxes.v3Users.x && Math.abs(snmpBoxes.v3Groups.y - snmpBoxes.v3Users.y) < 5, `SNMPv3 users and groups must sit side-by-side: ${JSON.stringify(snmpBoxes)}`);
  assert.ok(snmpBoxes.v2c && snmpBoxes.oid && snmpBoxes.oid.x > snmpBoxes.v2c.x && Math.abs(snmpBoxes.oid.y - snmpBoxes.v2c.y) < 5, `SNMPv2c and OID views must sit side-by-side: ${JSON.stringify(snmpBoxes)}`);

  // Verify Quick Setup supports SNMPv3 authPriv (mock listener bind only, real API for group/user/save).
  const settingsRoute = async route => {
    if (route.request().method() !== 'PATCH') return route.continue();
    const cur = await state();
    return route.fulfill({json: {configuration_revision: cur.configuration_revision}});
  };
  const statusRoute = route => route.fulfill({json: {ready: true, listener_ready: true, reason: 'ready'}});
  const snmpSettingsM = u => u.pathname === '/api/v1/snmp/settings';
  const snmpStatusM = u => u.pathname === '/api/v1/snmp/status';
  await page.route(snmpSettingsM, settingsRoute);
  await page.route(snmpStatusM, statusRoute);
  try {
    await page.locator('#snmp-quick-setup').getByRole('button', {name: 'Set up SNMP', exact: true}).click();
    await dialog.locator('select[name=quick_version]').selectOption('3');
    await dialog.getByLabel('sysObjectID').fill('1.3.6.1.4.1.55555.1');
    await dialog.getByLabel('Username', {exact: true}).fill('quickv3');
    await dialog.getByLabel('Authentication passphrase (SHA-256)', {exact: true}).fill('quickv3-auth-pass');
    await dialog.getByLabel('Privacy passphrase (AES-128)', {exact: true}).fill('quickv3-priv-pass');
    await dialog.getByRole('button', {name: 'Set up SNMP', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    const quickState = await state();
    const qUser = Object.values(quickState.credentials).find(c => c.username === 'quickv3');
    assert.ok(qUser && qUser.group_id && quickState.groups[qUser.group_id].polling.enabled);
  } finally {
    await page.unroute(snmpSettingsM, settingsRoute);
    await page.unroute(snmpStatusM, statusRoute);
  }

  await page.waitForFunction(() => !document.querySelector('#toast').classList.contains('show'));
  await page.evaluate(() => window.scrollTo(0, 0));
  await screenshot('ux-snmp-desktop.png');

  // 2. Top-bar persistent Reboot switch works from Overview (calm neutral styling, Save hidden when saved).
  await page.locator('nav button[data-id=overview]').click();
  await page.locator('#reboot-switch').waitFor();
  assert.equal(await page.locator('#reboot-switch').evaluate(el => el.classList.contains('danger')), false, 'Top-bar Reboot switch must use calm neutral styling');
  const beforeReboot = await state();
  await page.locator('#reboot-switch').click();
  await dialog.getByText(/Discard unsaved switch settings/).waitFor();
  const rebootResp = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/switch/reboot' && r.request().method() === 'POST');
  await dialog.getByRole('button', {name: 'Reboot switch', exact: true}).click();
  assert.equal((await rebootResp).status(), 200);
  await dialog.waitFor({state: 'hidden'});
  const afterReboot = await state();
  assert.notEqual(afterReboot.epoch, beforeReboot.epoch, 'Reboot must rotate switch boot epoch');
  assert.ok(afterReboot.configuration_revision > beforeReboot.configuration_revision);
  assert.equal(afterReboot.configuration_status.unsaved, false);
  assert.equal(await page.locator('#save-configuration').count(), 0, 'Save configuration button must stay hidden when configuration is saved');
  await page.locator('#configuration-status').getByText('Saved', {exact: true}).waitFor();

  // 3. Port Config visual 802.1Q VLAN editor, speed presets, conditional sections,
  //    inline Admin/Fault quick toggles, Bulk configure ports, and Create & attach endpoint.
  await page.locator('nav button[data-id=vlans]').click();
  for (const [vid, name] of [['100', 'Staff'], ['200', 'Voice']]) {
    if (!(await state()).vlans[vid]) {
      await page.getByRole('button', {name: 'Add VLAN', exact: true}).click();
      await dialog.getByLabel('VLAN ID', {exact: true}).fill(vid);
      await dialog.getByLabel('Name', {exact: true}).fill(name);
      await dialog.getByRole('button', {name: 'Apply', exact: true}).click();
      await dialog.waitFor({state: 'hidden'});
    }
  }

  await page.locator('nav button[data-id=overview]').click();
  // Ensure we have at least 4 ports for side-by-side layout, Ctrl/Shift+click multi-select, and topology.
  assert.equal(await page.locator('nav button[data-id=interfaces]').count(), 0, 'Interfaces tab must be folded into Overview');
  while (Object.keys((await state()).ports).length < 4) {
    await page.getByRole('button', {name: 'Add port', exact: true}).click();
    await dialog.getByRole('button', {name: 'Add port', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
  }
  const ports = Object.values((await state()).ports).sort((a, b) => a.bridge_port - b.bridge_port);
  const targetPort = ports[0];
  await page.locator(`button[data-action=select-port][data-id="${targetPort.id}"]`).click();

  // Verify sticky top bar, amber unsaved badge + highlighted Save button, and side-by-side Overview on desktop.
  const overviewLayout = await page.evaluate(() => {
    const header = document.querySelector('header.sticky-bar');
    const card = document.querySelector('.port-card')?.getBoundingClientRect();
    const detail = document.querySelector('.port-detail')?.getBoundingClientRect();
    return {
      sticky: header ? getComputedStyle(header).position : null,
      card: card ? {x: card.x, y: card.y} : null,
      detail: detail ? {x: detail.x, y: detail.y} : null,
    };
  });
  assert.equal(overviewLayout.sticky, 'sticky');
  assert.ok(overviewLayout.card && overviewLayout.detail && overviewLayout.detail.x > overviewLayout.card.x && Math.abs(overviewLayout.detail.y - overviewLayout.card.y) < 5, `Port map and Selected port panel must sit side-by-side: ${JSON.stringify(overviewLayout)}`);

  // Double-clicking any faceplate port (even an unselected one) opens Configure <port> directly.
  await page.locator(`button.port[data-id="${ports[1].id}"]`).dblclick();
  await dialog.getByRole('heading', {name: `Configure ${ports[1].name}`, exact: true}).waitFor();
  await dialog.getByRole('button', {name: 'Cancel', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  await page.locator(`button[data-action=select-port][data-id="${targetPort.id}"]`).click();

  // Inline quick Admin down / Admin up and Force link fault / Clear link fault toggles folded into .port-heading.
  assert.equal(await page.locator('.port-detail:not(.multi-port-detail) .port-quick-bar').count(), 0, 'Single-port details must not render a separate .port-quick-bar row');
  const headingBtnBoxes = await page.locator('.port-heading .actions button').evaluateAll(btns => btns.map(b => {
    const r = b.getBoundingClientRect();
    return {action: b.dataset.action, width: Math.round(r.width), height: Math.round(r.height)};
  }));
  assert.deepEqual(headingBtnBoxes.map(b => b.action), ['port-toggle-admin', 'port-toggle-fault', 'edit-port']);
  for (const b of headingBtnBoxes) {
    assert.equal(b.width, headingBtnBoxes[0].width, 'Port heading icon buttons must share uniform width');
    assert.equal(b.height, headingBtnBoxes[0].height, 'Port heading icon buttons must share uniform height');
  }
  const patchPort = async (selector, nextLabel) => {
    const resp = page.waitForResponse(r => new URL(r.url()).pathname === `/api/v1/ports/${targetPort.id}` && r.request().method() === 'PATCH');
    await page.locator(selector).click();
    assert.equal((await resp).status(), 200);
    await page.locator(`${selector}[aria-label="${nextLabel}"]`).waitFor();
  };
  await patchPort('.port-heading button[data-action=port-toggle-admin]', 'Admin up');
  assert.equal((await state()).ports[targetPort.id].admin_up, false);
  await page.locator('.port-heading .port-title-row').getByText('Admin down', {exact: true}).waitFor();
  await page.locator('#configuration-status.config-pill.unsaved').waitFor();
  await page.locator('#save-configuration.icon-btn-primary.save-highlight').waitFor();
  await patchPort('.port-heading button[data-action=port-toggle-admin]', 'Admin down');
  assert.equal((await state()).ports[targetPort.id].admin_up, true);
  assert.equal(await page.locator('.port-heading .port-title-row').getByText('Admin down', {exact: true}).count(), 0);
  await patchPort('.port-heading button[data-action=port-toggle-fault]', 'Clear link fault');
  assert.equal((await state()).ports[targetPort.id].forced_down, true);
  await page.locator('.port-heading .port-title-row').getByText('Forced link fault', {exact: true}).waitFor();
  await patchPort('.port-heading button[data-action=port-toggle-fault]', 'Force link fault');
  assert.equal((await state()).ports[targetPort.id].forced_down, false);
  assert.equal(await page.locator('.port-heading .port-title-row').getByText('Forced link fault', {exact: true}).count(), 0);

  // Configure port: grouped sections, speed presets, visual 802.1Q matrix, conditional fields.
  await page.locator('.port-detail').getByRole('button', {name: 'Configure port', exact: true}).click();
  assert.equal(await dialog.locator('#port-shared-wrap').isVisible(), false);
  assert.equal(await dialog.locator('#port-auth-details').isVisible(), false);
  await dialog.locator('select[name=mode]').selectOption('shared');
  assert.equal(await dialog.locator('#port-shared-wrap').isVisible(), true);
  await dialog.locator('select[name=mode]').selectOption('direct');
  assert.equal(await dialog.locator('#port-shared-wrap').isVisible(), false);
  await dialog.locator('select[name=speed_preset]').selectOption('10000000000');
  assert.equal(await dialog.locator('input[name=speed]').inputValue(), '10000000000');
  await dialog.locator('[data-vlan-mode=trunk]').click();
  await dialog.locator('input[name=_matrix_pvid][value="100"]').check();
  await dialog.locator('button[data-vid="200"][data-vlan-state="forbidden"]').click();
  // LLDP fieldset sits at the bottom (matching Port access control) and collapses strictly by mode.
  const lldpSection = dialog.locator('#port-lldp-section');
  assert.equal(await lldpSection.evaluate(el => el.tagName), 'FIELDSET');
  assert.equal((await lldpSection.locator('> legend').textContent()).trim(), 'LLDP');
  assert.equal(await dialog.evaluate(d => d.querySelectorAll('.form-section').item(d.querySelectorAll('.form-section').length - 1)?.id), 'port-lldp-section');
  assert.equal(await dialog.locator('#port-lldp-tx-details').isVisible(), true);
  assert.deepEqual(
    await dialog.locator('select[name=lldp_port_id_subtype] option').allTextContents(),
    [
      'Interface alias (1)',
      'Port component (2)',
      'MAC address (3)',
      'Network address (4)',
      'Interface name (5)',
      'Agent circuit ID (6)',
      'Local (7)',
    ],
  );
  await dialog.locator('input[name=lldp_tlv_port_vlan]').check();
  await dialog.locator('select[name=lldp_port_id_subtype]').selectOption('macAddress');
  assert.match(await dialog.locator('#port-lldp-preview').textContent(), /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/);
  await dialog.locator('select[name=lldp_mode]').selectOption('rxOnly');
  assert.equal(await dialog.locator('#port-lldp-tx-details').isVisible(), false);
  assert.equal(await dialog.locator('#port-lldp-notify-wrap').isVisible(), true);
  await dialog.locator('select[name=lldp_mode]').selectOption('disabled');
  assert.equal(await dialog.locator('#port-lldp-tx-details').isVisible(), false);
  assert.equal(await dialog.locator('#port-lldp-notify-wrap').isVisible(), false);
  await dialog.locator('select[name=lldp_mode]').selectOption('txAndRx');
  assert.equal(await dialog.locator('#port-lldp-tx-details').isVisible(), true);
  assert.equal(await dialog.locator('input[name=lldp_tlv_port_vlan]').isChecked(), true);
  assert.equal(await dialog.locator('select[name=lldp_port_id_subtype]').inputValue(), 'macAddress');
  await dialog.locator('select[name=lldp_port_id_subtype]').selectOption('interfaceName');
  await dialog.locator('input[name=lldp_tlv_port_vlan]').uncheck();
  await screenshot('ux-port-config-desktop.png', false);
  await dialog.getByRole('button', {name: 'Apply', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  const editedPort = (await state()).ports[targetPort.id];
  assert.equal(editedPort.speed, 10000000000);
  assert.equal(editedPort.pvid, 100);
  assert.deepEqual(editedPort.untagged, [100]);
  assert.deepEqual(editedPort.forbidden, [200]);
  assert.ok(editedPort.admitted.includes(1) && editedPort.admitted.includes(100) && !editedPort.admitted.includes(200));

  // Faceplate Ctrl+click and Shift+click multi-select -> Multi-port selection panel -> quick Admin + Bulk configure.
  await page.locator(`button.port[data-id="${ports[1].id}"]`).click();
  await page.locator(`button.port[data-id="${ports[2].id}"]`).click({modifiers: ['Control']});
  await page.locator('.multi-port-detail').getByRole('heading', {name: '2 ports selected', exact: true}).waitFor();
  assert.equal(await page.locator('button.port.multi-selected').count(), 2);
  // Shift+click selects contiguous range ports[1]..ports[3] (3 ports).
  await page.locator(`button.port[data-id="${ports[1].id}"]`).click();
  await page.locator(`button.port[data-id="${ports[3].id}"]`).click({modifiers: ['Shift']});
  await page.locator('.multi-port-detail').getByRole('heading', {name: '3 ports selected', exact: true}).waitFor();
  assert.equal(await page.locator('button.port.multi-selected').count(), 3);
  await page.waitForFunction(() => !document.querySelector('#toast').classList.contains('show'));
  await screenshot('ux-overview-multiselect-desktop.png');
  // Quick bulk Admin down -> Admin up from multi-port panel.
  const bulkDown = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/ports/bulk' && r.request().method() === 'POST');
  await page.locator('.multi-port-detail').getByRole('button', {name: 'Admin down', exact: true}).click();
  assert.equal((await bulkDown).status(), 200);
  for (const p of ports.slice(1, 4)) assert.equal((await state()).ports[p.id].admin_up, false);
  const bulkUp = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/ports/bulk' && r.request().method() === 'POST');
  await page.locator('.multi-port-detail').getByRole('button', {name: 'Admin up', exact: true}).click();
  assert.equal((await bulkUp).status(), 200);
  for (const p of ports.slice(1, 4)) assert.equal((await state()).ports[p.id].admin_up, true);
  // Clear selection returns to single-port details.
  await page.locator('.multi-port-detail').getByRole('button', {name: 'Clear selection', exact: true}).click();
  assert.equal(await page.locator('.multi-port-detail').count(), 0);

  // Switch to Counters table view inside Overview, sync multi-select checkboxes, and Bulk configure ports.
  await page.locator('[data-port-view=counters]').click();
  const bulkTargets = ports.slice(1, 3);
  for (const p of bulkTargets) {
    await page.locator(`input.port-select-cb[data-port-id="${p.id}"]`).check();
  }
  await page.locator('.multi-port-detail').getByRole('button', {name: 'Bulk configure 2 ports', exact: true}).click();
  await dialog.locator('select[name=bulk_speed]').selectOption('2500000000');
  const bulkLldp = dialog.locator('#bulk-lldp-section');
  assert.equal(await bulkLldp.evaluate(el => el.tagName), 'FIELDSET');
  assert.equal((await bulkLldp.locator('> legend').textContent()).trim(), 'LLDP');
  assert.equal(await dialog.locator('#bulk-lldp-tx-details').isVisible(), false);
  assert.equal(await dialog.locator('#bulk-lldp-notify-wrap').isVisible(), false);
  await dialog.locator('select[name=bulk_lldp]').selectOption('txOnly');
  assert.equal(await dialog.locator('#bulk-lldp-tx-details').isVisible(), true);
  assert.equal(await dialog.locator('#bulk-lldp-notify-wrap').isVisible(), true);
  await dialog.locator('select[name=bulk_vlan_mode]').selectOption('access');
  await dialog.locator('select[name=bulk_access_vid]').selectOption('100');
  await dialog.getByRole('button', {name: 'Apply to selected ports', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  const afterBulk = await state();
  for (const p of bulkTargets) {
    assert.equal(afterBulk.ports[p.id].speed, 2500000000);
    assert.equal(afterBulk.ports[p.id].lldp_mode, 'txOnly');
    assert.equal(afterBulk.ports[p.id].pvid, 100);
    assert.deepEqual(afterBulk.ports[p.id].admitted, [100]);
    assert.deepEqual(afterBulk.ports[p.id].untagged, [100]);
  }
  await page.locator('[data-port-view=faceplate]').click();

  // Create & attach new endpoint in one flow with Generate MAC + VLAN tag dropdown.
  const freePort = Object.values((await state()).ports).find(p => !p.attachments.length && !p.link);
  assert.ok(freePort, 'Expected a free port for create-and-attach');
  await page.locator(`button[data-action=select-port][data-id="${freePort.id}"]`).click();
  await page.locator('.port-detail').getByRole('button', {name: 'Attach endpoint', exact: true}).click();
  const epOptionTexts = await dialog.locator('select[name=endpoint] option').allTextContents();
  assert.ok(epOptionTexts.some(t => t.includes('Unattached') || t.includes('will move')));
  await dialog.locator('#attach-ep-preview .ep-icon svg').waitFor();
  await dialog.locator('#create-and-attach-btn').click();
  await dialog.getByLabel('Display name', {exact: true}).fill('One-Step Workstation');
  assert.equal(await dialog.locator('#ep-icon-preview .ep-icon').getAttribute('data-icon-kind'), 'workstation');
  await dialog.locator('.gen-mac').click();
  const generatedMac = await dialog.getByLabel('MAC address', {exact: true}).inputValue();
  assert.match(generatedMac, /^02:[0-9a-f]{2}(:[0-9a-f]{2}){4}$/);
  await dialog.locator('select[name=tag_preset]').selectOption('100');
  assert.equal(await dialog.locator('details.metadata-drawer').evaluate(el => el.open), false);
  // Decluttered metadata drawer has direct textarea with aria-label and zero duplicate inner <label>.
  assert.equal(await dialog.locator('details.metadata-drawer label').count(), 0);
  assert.equal(await dialog.locator('details.metadata-drawer textarea[name=metadata]').getAttribute('aria-label'), 'JSON metadata');
  await dialog.getByRole('button', {name: 'Create & attach endpoint', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  const afterAttach = await state();
  const createdEp = Object.values(afterAttach.endpoints).find(e => e.name === 'One-Step Workstation');
  assert.ok(createdEp);
  assert.equal(createdEp.sources[0].mac, generatedMac);
  assert.equal(createdEp.sources[0].tag, 100);
  assert.equal(afterAttach.attachments[createdEp.id], freePort.id);

  // Verify endpoint icons across faceplate, Port Inspector, and Endpoint library,
  // and verify the redundant Connected endpoints card is removed.
  const secondFreePort = Object.values((await state()).ports).find(p => !p.attachments.length && !p.link);
  assert.ok(secondFreePort, 'Expected a second free port for laptop icon check');
  await page.locator(`button[data-action=select-port][data-id="${secondFreePort.id}"]`).click();
  await page.locator('.port-detail').getByRole('button', {name: 'Attach endpoint', exact: true}).click();
  await dialog.locator('#create-and-attach-btn').click();
  await dialog.getByLabel('Display name', {exact: true}).fill('Lab Laptop');
  assert.equal(await dialog.locator('#ep-icon-preview .ep-icon').getAttribute('data-icon-kind'), 'laptop');
  await dialog.locator('.gen-mac').click();
  await dialog.getByRole('button', {name: 'Create & attach endpoint', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  assert.equal(await page.locator('.switch-endpoints-card').count(), 0, 'Connected endpoints card must not be rendered on Overview');

  const iconChecks = await page.evaluate(({workstationPortId, laptopPortId}) => {
    const svgReady = el => {
      if (!el) return false;
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    };
    const wsPortIcon = document.querySelector(`button.port[data-id="${workstationPortId}"] .port-ep-icon`);
    const lapPortIcon = document.querySelector(`button.port[data-id="${laptopPortId}"] .port-ep-icon`);
    const detailIcon = document.querySelector('.port-attachments .ep-icon[data-icon-kind="laptop"] svg');
    const emptyPortWithIcon = [...document.querySelectorAll('button.port')].some(btn => !btn.title && btn.querySelector('.port-ep-icon'));
    return {
      wsPortIcon: svgReady(wsPortIcon),
      lapPortIcon: svgReady(lapPortIcon),
      detailIcon: svgReady(detailIcon),
      emptyPortWithIcon,
    };
  }, {workstationPortId: freePort.id, laptopPortId: secondFreePort.id});
  assert.deepEqual(iconChecks, {wsPortIcon: true, lapPortIcon: true, detailIcon: true, emptyPortWithIcon: false});

  // Selecting ports on faceplate updates Port Inspector cleanly.
  await page.locator(`button.port[data-id="${freePort.id}"]`).click();
  assert.equal(await page.locator('button.port.selected').getAttribute('data-id'), freePort.id);
  await page.locator(`button.port[data-id="${secondFreePort.id}"]`).click();
  assert.equal(await page.locator('button.port.selected').getAttribute('data-id'), secondFreePort.id);

  // Verify balanced Switch overview geometry & balanced 2-column Port access grid across desktop sizes.
  const laptopEp = Object.values((await state()).endpoints).find(e => e.name === 'Lab Laptop');
  const authMockRoute = async route => {
    const actual = await route.fetch();
    const body = await actual.json();
    const target = body.ports[secondFreePort.id];
    if (target && laptopEp) {
      target.authentication = {control: 'auto', method: 'dot1x-mab', host_mode: 'multi-auth', fallback_no_supplicant: true, fallback_reject: false};
      body.authentication_sessions = [{
        id: 'synthetic-auth-session-01',
        port_id: secondFreePort.id,
        mac: laptopEp.sources[0].mac,
        method: 'tls',
        vid: 100,
        source: 'radius',
        started_ms: 125000,
        last_activity_ms: 125000,
        in_packets: 12,
        in_octets: 768,
        lease_deadline_ms: null,
        idle_deadline_ms: null,
        reauthentication_deadline_ms: null,
      }];
      body.authentication_clients = [{
        port_id: secondFreePort.id,
        mac: laptopEp.sources[0].mac,
        status: 'authorized',
        method: 'tls',
        session_id: 'synthetic-auth-session-01',
        response: {nas_code: 2, attributes: [{name: 'Tunnel-Private-Group-ID', status: 'present', value: 100}], omitted: []},
      }];
    }
    return route.fulfill({response: actual, json: body});
  };
  const authStateM = u => u.pathname === '/api/v1/state';
  await page.route(authStateM, authMockRoute);
  try {
    await page.locator('nav button[data-id=endpoints]').click();
    await page.locator('table .ep-icon[data-icon-kind="laptop"] svg').waitFor();
    await page.locator('table .ep-icon[data-icon-kind="workstation"] svg').waitFor();
    await page.locator('nav button[data-id=overview]').click();
    await page.locator(`button.port[data-id="${secondFreePort.id}"]`).click();
    await page.locator('.port-detail .authentication-clients tbody tr').first().waitFor();

    for (const [width, height] of [[1920, 1080], [1440, 900], [1280, 800]]) {
      await page.setViewportSize({width, height});
      await page.evaluate(() => window.scrollTo(0, 0));
      const metrics = await page.evaluate(() => {
        const card = document.querySelector('.port-card')?.getBoundingClientRect();
        const recentCard = document.querySelector('.recent-activity-card')?.getBoundingClientRect();
        const detail = document.querySelector('.port-detail')?.getBoundingClientRect();
        const row = document.querySelector('.port-detail .authentication-clients tbody tr');
        const cell = label => row?.querySelector(`[data-label="${label}"]`)?.getBoundingClientRect();
        const footer = row?.querySelector('.auth-cell-footer')?.getBoundingClientRect();
        const mac = cell('Client MAC'), access = cell('Access'), method = cell('Method / reason'),
              vlan = cell('Effective VLAN'), session = cell('Session'), packets = cell('Admitted packets');
        return {
          overflow: document.documentElement.scrollWidth > window.innerWidth,
          card: card && {x: card.x, y: card.y, width: card.width, bottom: card.bottom},
          recentCard: recentCard && {x: recentCard.x, y: recentCard.y, width: recentCard.width, bottom: recentCard.bottom},
          detail: detail && {x: detail.x, y: detail.y, width: detail.width, height: detail.height, bottom: detail.bottom},
          pairs: {
            row1: mac && access && {sameRow: Math.abs(mac.y - access.y) < 6, sideBySide: access.x > mac.x + 40},
            row2: method && vlan && {sameRow: Math.abs(method.y - vlan.y) < 6, sideBySide: vlan.x > method.x + 40},
            row3: session && packets && {sameRow: Math.abs(session.y - packets.y) < 6, sideBySide: packets.x > session.x + 40},
            footerBelow: footer && session && packets && footer.y >= Math.max(session.bottom, packets.bottom) - 1,
          },
        };
      });
      assert.equal(metrics.overflow, false, `Horizontal overflow at ${width}x${height}`);
      assert.ok(metrics.card && metrics.recentCard && metrics.detail, `Missing overview cards at ${width}x${height}`);
      assert.ok(metrics.detail.x > metrics.card.x && Math.abs(metrics.detail.y - metrics.card.y) < 5, `Overview split misaligned at ${width}x${height}: ${JSON.stringify(metrics)}`);
      assert.ok(Math.abs(metrics.recentCard.x - metrics.card.x) < 2 && Math.abs(metrics.recentCard.width - metrics.card.width) < 2 && metrics.recentCard.y >= metrics.card.bottom, `Recent activity card must sit cleanly below Port map at ${width}x${height}: ${JSON.stringify(metrics)}`);
      assert.ok(metrics.pairs.row1.sameRow && metrics.pairs.row1.sideBySide, `Port access row 1 unbalanced at ${width}x${height}: ${JSON.stringify(metrics.pairs)}`);
      assert.ok(metrics.pairs.row2.sameRow && metrics.pairs.row2.sideBySide, `Port access row 2 unbalanced at ${width}x${height}: ${JSON.stringify(metrics.pairs)}`);
      assert.ok(metrics.pairs.row3.sameRow && metrics.pairs.row3.sideBySide, `Port access row 3 unbalanced at ${width}x${height}: ${JSON.stringify(metrics.pairs)}`);
      assert.ok(metrics.pairs.footerBelow, `Port access footer must sit below metadata grid at ${width}x${height}`);
      if (width === 1920) {
        assert.ok(metrics.detail.bottom <= height, `Port inspector should fit within 1920x1080 without bottom clipping: bottom=${metrics.detail.bottom}`);
      }
    }
    await page.setViewportSize({width: 1440, height: 1100});

    // Verify idle 1.5s polling updates the Simulation clock in place without tearing down
    // DOM nodes or closing/disrupting open disclosures (Returned RADIUS attributes, Authentication history).
    const waitForPollCycle = async () => {
      await new Promise((resolve, reject) => {
        let sawState = false, sawEvents = false, sawTopo = false;
        const timer = setTimeout(() => { cleanup(); reject(new Error('Timed out waiting for periodic poll')); }, 10000);
        const onFinished = req => {
          if (req.method() !== 'GET') return;
          const p = new URL(req.url()).pathname;
          if (p === '/api/v1/state') { sawState = true; sawEvents = false; sawTopo = false; }
          else if (sawState && p === '/api/v1/events') sawEvents = true;
          else if (sawState && p === '/api/v1/topology') sawTopo = true;
          if (sawState && sawEvents && sawTopo) { cleanup(); resolve(); }
        };
        const cleanup = () => { clearTimeout(timer); page.off('requestfinished', onFinished); };
        page.on('requestfinished', onFinished);
      });
      await page.evaluate(() => new Promise(resolve => setTimeout(() => requestAnimationFrame(resolve), 25)));
    };
    // Ensure simulation clock is running and initial 1s MAC learning/emission has settled in both backend and UI.
    if ((await state()).paused) {
      if (!(await page.locator('#simulation').evaluate(el => el.open))) await page.locator('#simulation-summary').click();
      await page.getByRole('button', {name: 'Resume', exact: true}).click();
      await page.getByRole('button', {name: 'Pause', exact: true}).waitFor();
    }
    await page.waitForFunction(async () => {
      const s = await (await fetch('/api/v1/state')).json();
      const upActive = [];
      for (const [epId, portId] of Object.entries(s.attachments)) {
        const ep = s.endpoints[epId], p = s.ports[portId];
        if (!ep || !ep.active || !p || !p.operational_up) continue;
        for (const src of ep.sources || []) {
          if (src.active !== false) upActive.push({mac: src.mac, portId, delay: src.initial_delay_ms ?? 0});
        }
      }
      const maxDelay = upActive.reduce((m, x) => Math.max(m, x.delay), 0);
      if (s.simulation_ms < maxDelay + 250) return false;
      return upActive.every(x =>
        s.fdb.some(r => r.mac === x.mac) || (s.ports[x.portId]?.counters?.in_discards ?? 0) > 0
      );
    }, null, {timeout: 15000});
    const settledRev = (await state()).revision;
    await page.waitForFunction(
      rev => Number(document.getElementById('state-revision')?.textContent ?? 0) >= rev,
      settledRev,
      {timeout: 10000}
    );
    await waitForPollCycle();

    // Verify client-side simulation clock advances smoothly every second without skipping
    // seconds (no 1.5s poll aliasing jumps like 1 -> 2 -> 4) while running.
    if (!(await page.locator('#simulation').evaluate(el => el.open))) await page.locator('#simulation-summary').click();
    const parseClockSec = text => {
      const parts = String(text || '').trim().split(':').map(Number);
      return parts.length === 3 ? parts[0] * 3600 + parts[1] * 60 + parts[2] : NaN;
    };
    const seenSecs = [];
    const clockStart = Date.now();
    while (seenSecs.length < 3 && Date.now() - clockStart < 5000) {
      const sec = parseClockSec(await page.locator('#simulation-clock').textContent());
      if (!Number.isNaN(sec) && seenSecs.at(-1) !== sec) seenSecs.push(sec);
      if (seenSecs.length < 3) await page.waitForTimeout(150);
    }
    assert.ok(seenSecs.length >= 3, `Expected smooth simulation clock progression, saw ${JSON.stringify(seenSecs)}`);
    for (let i = 1; i < seenSecs.length; i++) {
      assert.equal(seenSecs[i] - seenSecs[i - 1], 1, `Simulation clock must advance +1s sequentially without skipping: ${JSON.stringify(seenSecs)}`);
    }

    const responseDetailsId = `current-response-${secondFreePort.id}-${laptopEp.sources[0].mac}`;
    const authHistoryId = `auth-history-${secondFreePort.id}-${laptopEp.sources[0].mac}`;
    const responseDetails = page.locator(`[id="${responseDetailsId}"]`);
    const authHistoryDetails = page.locator(`[id="${authHistoryId}"]`);
    await responseDetails.locator(':scope > summary').click();
    await authHistoryDetails.locator(':scope > summary').click();
    if (!(await page.locator('#simulation').evaluate(el => el.open))) await page.locator('#simulation-summary').click();
    assert.equal(await responseDetails.evaluate(el => el.open), true);
    assert.equal(await authHistoryDetails.evaluate(el => el.open), true);
    assert.equal(await page.locator('#simulation').evaluate(el => el.open), true);
    const beforeClockText = await page.locator('#simulation-clock').textContent();
    await page.evaluate(({respId, histId, epId}) => {
      window.__pollStability = {
        sim: document.getElementById('simulation'),
        clock: document.getElementById('simulation-clock'),
        resp: document.getElementById(respId),
        hist: document.getElementById(histId),
        detach: document.querySelector(`.port-attachments button[data-action="detach"][data-id="${epId}"]`),
        html: document.getElementById('app').innerHTML,
      };
    }, {respId: responseDetailsId, histId: authHistoryId, epId: laptopEp.id});

    // Wait across a full 1.5s polling interval so simulation_ms visibly advances >=1s.
    await waitForPollCycle();
    if ((await page.locator('#simulation-clock').textContent()) === beforeClockText) {
      await waitForPollCycle();
    }
    const stability = await page.evaluate(({respId, histId, epId}) => {
      const refs = window.__pollStability;
      delete window.__pollStability;
      const afterHtml = document.getElementById('app').innerHTML;
      const norm = html => html
        .replace(/(id="simulation-clock">)[^<]*/g, '$1')
        .replace(/(id="state-revision">)[^<]*/g, '$1')
        .replace(/(id="management-uptime">)[^<]*/g, '$1');
      const beforeNorm = norm(refs.html), afterNorm = norm(afterHtml);
      let firstDiff = null;
      if (beforeNorm !== afterNorm) {
        let i = 0;
        while (i < beforeNorm.length && i < afterNorm.length && beforeNorm[i] === afterNorm[i]) i++;
        firstDiff = {
          index: i,
          before: beforeNorm.slice(Math.max(0, i - 60), i + 140),
          after: afterNorm.slice(Math.max(0, i - 60), i + 140),
        };
      }
      return {
        sameSim: refs.sim === document.getElementById('simulation'),
        sameClock: refs.clock === document.getElementById('simulation-clock'),
        sameResp: refs.resp === document.getElementById(respId),
        sameHist: refs.hist === document.getElementById(histId),
        sameDetach: refs.detach === document.querySelector(`.port-attachments button[data-action="detach"][data-id="${epId}"]`),
        simOpen: document.getElementById('simulation')?.open,
        respOpen: document.getElementById(respId)?.open,
        histOpen: document.getElementById(histId)?.open,
        clockText: document.getElementById('simulation-clock')?.textContent,
        firstDiff,
      };
    }, {respId: responseDetailsId, histId: authHistoryId, epId: laptopEp.id});
    assert.deepEqual({
      sameSim: stability.sameSim, sameClock: stability.sameClock, sameResp: stability.sameResp,
      sameHist: stability.sameHist, sameDetach: stability.sameDetach,
      simOpen: stability.simOpen, respOpen: stability.respOpen, histOpen: stability.histOpen,
    }, {
      sameSim: true, sameClock: true, sameResp: true, sameHist: true, sameDetach: true,
      simOpen: true, respOpen: true, histOpen: true,
    }, `Idle 1.5s poll must preserve DOM identity and open disclosures: ${JSON.stringify(stability)}`);
    assert.notEqual(stability.clockText, beforeClockText, `Simulation clock must tick smoothly across idle polls (${beforeClockText} -> ${stability.clockText})`);
    // Open disclosures remain immediately interactive after polls.
    await page.locator('#simulation-summary').click();
    assert.equal(await page.locator('#simulation').evaluate(el => el.open), false);
    await responseDetails.locator(':scope > summary').click();
    assert.equal(await responseDetails.evaluate(el => el.open), false);
    await authHistoryDetails.locator(':scope > summary').click();
    assert.equal(await authHistoryDetails.evaluate(el => el.open), false);
  } finally {
    await page.unroute(authStateM, authMockRoute);
  }

  // Test explicit Device icon override persists via metadata.icon.
  await page.locator(`.port-attachments button[data-action=edit-endpoint][data-id="${laptopEp.id}"]`).click();
  await dialog.locator('select[name=icon_type]').selectOption('printer');
  assert.equal(await dialog.locator('#ep-icon-preview .ep-icon').getAttribute('data-icon-kind'), 'printer');
  await dialog.getByRole('button', {name: 'Save endpoint', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  assert.equal((await state()).endpoints[laptopEp.id].metadata.icon, 'printer');
  await page.locator('.port-attachments .ep-icon[data-icon-kind="printer"]').waitFor();

  // Capture polished Overview (side-by-side + unsaved amber badge), RADIUS (split CA/Client cards), and Topology screenshots.
  await page.waitForFunction(() => !document.querySelector('#toast').classList.contains('show'));
  // Verify authentic rackmount vertical-first faceplate numbering (01 over 02, 03 right of 01).
  const checkVerticalFirstFaceplate = async (label) => {
    const boxes = await page.locator('.port-grid button.port').evaluateAll(btns => btns.map(b => {
      const r = b.getBoundingClientRect();
      return {num: b.querySelector('.port-number')?.textContent?.trim(), x: r.x, y: r.y, w: r.width, h: r.height};
    }));
    assert.ok(boxes.length >= 3, `${label}: expected >=3 ports, got ${boxes.length}`);
    assert.ok(Math.abs(boxes[1].x - boxes[0].x) < 1 && boxes[1].y > boxes[0].y + 10, `${label}: port 2 must sit directly below port 1: ${JSON.stringify(boxes.slice(0, 4))}`);
    assert.ok(boxes[2].x > boxes[0].x + 10 && Math.abs(boxes[2].y - boxes[0].y) < 1, `${label}: port 3 must sit to the right of port 1: ${JSON.stringify(boxes.slice(0, 4))}`);
    if (boxes.length >= 4) {
      assert.ok(Math.abs(boxes[3].x - boxes[2].x) < 1 && boxes[3].y > boxes[2].y + 10, `${label}: port 4 must sit directly below port 3: ${JSON.stringify(boxes.slice(0, 4))}`);
    }
    if (boxes.length % 2 === 1) {
      const firstTop = boxes[0], lastTop = boxes[boxes.length - 1];
      assert.ok(Math.abs(lastTop.h - firstTop.h) < 1.5, `${label}: solo trailing odd port height must match paired top port: first=${JSON.stringify(firstTop)}, last=${JSON.stringify(lastTop)}`);
      assert.ok(Math.abs(lastTop.y - firstTop.y) < 1.5 || lastTop.y > boxes[1].y, `${label}: odd trailing port alignment: ${JSON.stringify(lastTop)}`);
    }
  };
  await checkVerticalFirstFaceplate('default-desktop');
  await screenshot('ux-overview-desktop.png');

  // Regression: holding mouse.down() on Disconnect across a full 1.5s polling interval
  // must NEVER drop the click — both during an idle poll and during a state-changing poll.
  const holdClickDisconnect = async (portId, epId, {mutateDuringHold = false} = {}) => {
    await page.locator(`button.port[data-id="${portId}"]`).click();
    const detachBtn = page.locator(`.port-attachments button[data-action=detach][data-id="${epId}"]`);
    await detachBtn.waitFor();
    await page.evaluate(id => {
      window.__heldDetachBtn = document.querySelector(`.port-attachments button[data-action="detach"][data-id="${id}"]`);
    }, epId);
    const box = await detachBtn.boundingBox();
    assert.ok(box && box.width > 0 && box.height > 0, 'Disconnect button must have visible bounds');
    let pollsDuringHold = 0, deleteRequests = 0, probeId = null;
    const onResp = r => {
      if (r.request().method() === 'GET' && new URL(r.url()).pathname === '/api/v1/topology') pollsDuringHold++;
    };
    const onReq = r => {
      if (r.method() === 'DELETE' && new URL(r.url()).pathname === `/api/v1/endpoints/${epId}/attachment`) deleteRequests++;
    };
    page.on('response', onResp);
    page.on('request', onReq);
    try {
      await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
      await page.mouse.down();
      if (mutateDuringHold) {
        // Trigger a genuine backend state change while mouse is held so the next poll has different shell HTML.
        const authStatus = await (await page.request.get(url('/auth/status'))).json();
        const curState = await state();
        const created = await page.request.post(url('/endpoints'), {
          headers: {'X-CSRF-Token': authStatus.csrf_token},
          data: {name: 'Mid-Hold Poll Probe', sources: [], expected_configuration_revision: curState.configuration_revision},
        });
        assert.equal(created.status(), 200);
        probeId = (await created.json()).id;
        pollsDuringHold = 0;
      }
      await page.waitForTimeout(1800);
      assert.ok(pollsDuringHold >= 1, `Expected >=1 periodic poll during 1800ms hold, saw ${pollsDuringHold}`);
      const stillOriginalNode = await page.evaluate(id => {
        const cur = document.querySelector(`.port-attachments button[data-action="detach"][data-id="${id}"]`);
        const same = cur === window.__heldDetachBtn;
        delete window.__heldDetachBtn;
        return same;
      }, epId);
      assert.equal(stillOriginalNode, true, 'Disconnect button node must not be destroyed while pointer is held down');
      const deleteResp = page.waitForResponse(
        r => r.request().method() === 'DELETE' && new URL(r.url()).pathname === `/api/v1/endpoints/${epId}/attachment`
      );
      await page.mouse.up();
      assert.equal((await deleteResp).status(), 200);
      await detachBtn.waitFor({state: 'hidden'});
      assert.equal(deleteRequests, 1, 'Very first Disconnect click must fire exactly one DELETE');
      assert.equal((await state()).attachments[epId], undefined, 'Endpoint must be disconnected on first click');
    } finally {
      page.off('response', onResp);
      page.off('request', onReq);
      if (probeId) {
        const authStatus = await (await page.request.get(url('/auth/status'))).json();
        const curState = await state();
        await page.request.delete(url(`/endpoints/${probeId}`), {
          headers: {'X-CSRF-Token': authStatus.csrf_token},
          data: {expected_configuration_revision: curState.configuration_revision},
        });
        const afterCleanup = await state();
        await page.waitForFunction(
          rev => Number(document.getElementById('state-revision')?.textContent ?? 0) >= rev,
          afterCleanup.revision,
          {timeout: 10000}
        );
      }
    }
  };
  await holdClickDisconnect(freePort.id, createdEp.id, {mutateDuringHold: false});
  await holdClickDisconnect(secondFreePort.id, laptopEp.id, {mutateDuringHold: true});

  await page.locator('nav button[data-id=endpoints]').click();
  // Verify calm progressive disclosure: New endpoint houses Start from clone, Edit endpoint has no Clone, row has only Edit.
  await page.getByRole('button', {name: 'New endpoint', exact: true}).click();
  await dialog.locator('select[name=start_from]').selectOption(laptopEp.id);
  assert.equal(await dialog.getByLabel('Display name', {exact: true}).inputValue(), `${laptopEp.name} copy`);
  await dialog.getByLabel('Display name', {exact: true}).fill('UX Clone Target');
  await dialog.getByRole('button', {name: 'Clone endpoint', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  const clonedEp = Object.values((await state()).endpoints).find(e => e.name === 'UX Clone Target');
  assert.ok(clonedEp && clonedEp.id !== laptopEp.id, 'Clone via New endpoint -> Start from must create new endpoint');
  assert.notEqual(clonedEp.sources[0].mac, laptopEp.sources[0].mac, 'Unchecked Preserve MAC addresses must generate distinct MAC');
  const clonedRow = page.locator('tbody tr').filter({hasText: 'UX Clone Target'});
  assert.deepEqual(await clonedRow.locator('.row-actions button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-label'))), ['Edit']);
  await clonedRow.getByRole('button', {name: 'Edit', exact: true}).click();
  assert.equal(await dialog.getByRole('button', {name: /Clone/i}).count(), 0);
  await dialog.getByRole('button', {name: 'Delete endpoint', exact: true}).click();
  await dialog.getByRole('button', {name: 'Delete record', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  await screenshot('ux-endpoints-desktop.png');

  await page.locator('nav button[data-id=vlans]').click();
  const vlanRowCounts = await page.locator('tbody tr .row-actions').evaluateAll(cells => cells.map(c => c.querySelectorAll('button').length));
  assert.ok(vlanRowCounts.length >= 1 && vlanRowCounts.every(n => n === 1), `VLAN rows must have 1 Edit button: ${JSON.stringify(vlanRowCounts)}`);
  await screenshot('ux-vlans-desktop.png');

  await page.locator('nav button[data-id=radius]').click();
  await page.locator('#radius-access').waitFor();
  await page.locator('#radius-templates').waitFor();
  // Verify inline RADIUS attribute policy VSA toggle updates immediately via PATCH /radius/settings.
  const vsaToggle = page.locator('#radius-accept-non-rfc');
  await vsaToggle.waitFor();
  assert.equal(await vsaToggle.isChecked(), true);
  const vsaOff = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/radius/settings' && r.request().method() === 'PATCH');
  await vsaToggle.uncheck();
  assert.equal((await vsaOff).status(), 200);
  assert.equal((await state()).radius.accept_non_rfc_attributes, false);
  const vsaOn = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/radius/settings' && r.request().method() === 'PATCH');
  await vsaToggle.check();
  assert.equal((await vsaOn).status(), 200);
  assert.equal((await state()).radius.accept_non_rfc_attributes, true);
  assert.equal((await page.locator('#radius-accounting h2').textContent()).trim(), 'Accounting');
  assert.equal((await page.locator('#radius-accounting .card-title-row .pill').textContent()).trim(), 'Disabled');
  assert.equal((await page.locator('#radius-dynamic h2').textContent()).trim(), 'Dynamic authorization (CoA)');
  assert.equal((await page.locator('#radius-dynamic .card-title-row .pill').textContent()).trim(), 'Disabled');
  const radiusRowMax = await page.locator('#radius-config .setting-row .row-buttons').evaluateAll(cells => Math.max(0, ...cells.map(c => c.querySelectorAll('button').length)));
  assert.ok(radiusRowMax <= 1, `RADIUS rows must stay calm (<=1 button), got ${radiusRowMax}`);
  await screenshot('ux-radius-desktop.png');

  // Verify 1-click shortcut from RADIUS to dedicated Certificates page with all 3 PKI cards.
  await page.locator('.page-heading button[data-action=nav][data-id=certificates]').click();
  assert.equal(await page.locator('nav button[data-id=certificates]').getAttribute('aria-current'), 'page');
  await page.locator('#radius-cas').waitFor();
  await page.locator('#radius-ca-materials').waitFor();
  await page.locator('#radius-client-materials').waitFor();
  const certRowMax = await page.locator('#certificates-config .setting-row .row-buttons').evaluateAll(cells => Math.max(0, ...cells.map(c => c.querySelectorAll('button').length)));
  assert.ok(certRowMax <= 2, `Certificate rows must stay calm (<=2 buttons), got ${certRowMax}`);
  await screenshot('ux-certificates-desktop.png');

  await page.locator('nav button[data-id=topology]').click();
  assert.equal(await page.locator('#topology-map button').count(), 0, 'Topology map header must not duplicate Add/Connect buttons');
  const firstSwitchId = (await state()).switch_id;
  await page.locator('#topology-switches').getByRole('button', {name: 'Add switch', exact: true}).click();
  await dialog.getByLabel('Switch name', {exact: true}).fill('Edge-SW-2');
  await dialog.getByLabel('Switch ID', {exact: true}).fill('ux-sw-2');
  await dialog.getByLabel('Initial ports', {exact: true}).fill('5');
  await dialog.getByLabel('Management IP', {exact: true}).fill('10.10.0.12');
  await dialog.getByRole('button', {name: 'Create switch', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  // Connect first switch and Edge-SW-2 for a clean Topology screenshot with live LLDP neighbors.
  const freeOnFirst = Object.values((await state()).ports).find(p => !p.attachments.length && !p.link);
  if (freeOnFirst) {
    await page.getByRole('button', {name: 'Connect switches', exact: true}).first().click();
    await dialog.getByRole('button', {name: 'Connect link', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    await page.locator('#active-switch').selectOption(firstSwitchId);
    await page.locator('#topology-lldp').getByText('Edge-SW-2').first().waitFor();
  }
  await page.waitForFunction(() => !document.querySelector('#toast').classList.contains('show'));
  await screenshot('ux-topology-desktop.png');

  // Verify 5-port (odd) secondary switch renders vertical-first faceplate with equal odd-port height on desktop & mobile,
  // and deleting the CURRENTLY ACTIVE secondary switch triggers zero 404 errors and switches back cleanly.
  await page.locator('#active-switch').selectOption('ux-sw-2');
  await page.locator('nav button[data-id=overview]').click();
  await page.locator('.chassis-label b').filter({hasText: 'Edge-SW-2'}).waitFor();
  await checkVerticalFirstFaceplate('ux-sw-2-5port-desktop');

  // Verify mobile viewport stacks Overview cards cleanly without overlap or horizontal overflow.
  await page.setViewportSize({width: 390, height: 844});
  for (const dest of ['overview', 'snmp', 'radius', 'certificates', 'topology']) {
    await page.locator(`nav button[data-id=${dest}]`).click();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), false, `Mobile overflow on ${dest}`);
    if (dest === 'overview') {
      await checkVerticalFirstFaceplate('ux-sw-2-5port-mobile');
      const mobileStack = await page.evaluate(() => {
        const card = document.querySelector('.port-card')?.getBoundingClientRect();
        const detail = document.querySelector('.port-detail')?.getBoundingClientRect();
        const recentCard = document.querySelector('.recent-activity-card')?.getBoundingClientRect();
        return {
          card: card && {x: card.x, width: card.width, bottom: card.bottom},
          detail: detail && {x: detail.x, y: detail.y, width: detail.width, bottom: detail.bottom},
          recentCard: recentCard && {x: recentCard.x, y: recentCard.y, width: recentCard.width},
        };
      });
      assert.ok(mobileStack.card && mobileStack.detail && mobileStack.recentCard);
      assert.ok(mobileStack.card.width > 300 && mobileStack.detail.width > 300 && mobileStack.recentCard.width > 300, `Mobile cards must span full width: ${JSON.stringify(mobileStack)}`);
      assert.ok(mobileStack.detail.y >= mobileStack.card.bottom && mobileStack.recentCard.y >= mobileStack.detail.bottom, `Mobile overview cards must stack vertically without overlap: ${JSON.stringify(mobileStack)}`);
    }
  }
  await page.setViewportSize({width: 1440, height: 1100});

  // Delete temporary secondary switch WHILE it is the active switch — must emit zero 404 responses!
  const delete404s = [];
  const onDeleteResp = r => {
    if (r.status() === 404 && new URL(r.url()).pathname.startsWith('/api/v1/')) delete404s.push(r.url());
  };
  page.on('response', onDeleteResp);
  try {
    await page.locator('nav button[data-id=topology]').click();
    await page.locator('button[data-action=manage-switch][data-id=ux-sw-2]').click();
    await dialog.getByRole('button', {name: 'Delete switch…', exact: true}).click();
    await dialog.getByRole('button', {name: 'Delete switch', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    await page.waitForFunction(() => document.querySelectorAll('#topology-switches tbody tr').length === 1);
  } finally {
    page.off('response', onDeleteResp);
  }
  assert.deepEqual(delete404s, [], `Deleting active switch must not issue 404 state requests: ${JSON.stringify(delete404s)}`);

  // Verify SVG icon buttons carry accessible labels & tooltips and viewport-clamped floating tooltips never clip.
  await page.locator('nav button[data-id=overview]').click();
  const iconAudit = await page.evaluate(() => {
    const btns = [...document.querySelectorAll('button.icon-btn')];
    const missingSvg = btns.filter(b => !b.querySelector('svg')).length;
    const missingAria = btns.filter(b => !b.getAttribute('aria-label')).length;
    const missingTip = btns.filter(b => !b.dataset.tooltip).length;
    return {count: btns.length, missingSvg, missingAria, missingTip};
  });
  assert.ok(iconAudit.count >= 10, `Expected icon buttons on Overview, got ${JSON.stringify(iconAudit)}`);
  assert.deepEqual({missingSvg: iconAudit.missingSvg, missingAria: iconAudit.missingAria, missingTip: iconAudit.missingTip}, {missingSvg: 0, missingAria: 0, missingTip: 0});
  for (const selector of ['button[data-action=attach-port]', '#reboot-switch', 'button[data-action=export]']) {
    const btn = page.locator(selector).first();
    await btn.hover();
    const tip = page.locator('#ui-tooltip.visible');
    await tip.waitFor({state: 'visible'});
    const tipBox = await tip.boundingBox();
    assert.ok(tipBox && tipBox.width > 10 && tipBox.x >= 4 && tipBox.x + tipBox.width <= 1440 - 4 && tipBox.y >= 4 && tipBox.y + tipBox.height <= 1100 - 4, `Tooltip for ${selector} must stay inside viewport: ${JSON.stringify(tipBox)}`);
  }
  await page.mouse.move(0, 0);

  console.log('UX polish browser checks passed: SNMP readiness, inline v3 VACM group, Quick Setup v3, copyable snmpwalk, MIB chips, delete refs, top-bar reboot, 802.1Q matrix, quick toggles, bulk port edit, create-and-attach + Generate MAC, balanced overview & Port access grid, idle-poll DOM/disclosure stability, hold-across-poll Disconnect reliability, endpoint icons, SVG icon buttons & viewport-clamped tooltips, mobile fit.');
};
