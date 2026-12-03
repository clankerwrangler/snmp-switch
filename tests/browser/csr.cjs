// Runs inside the maintained synthetic loopback browser launcher after ux-polish checks.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');

const PYTHON = process.env.SWITCHLAB_TEST_PYTHON || 'python3';

function signCsr(csrPem, caCertPath, caKeyPath, {der = false} = {}) {
  const script = `
import datetime, sys
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

csr = x509.load_pem_x509_csr(sys.stdin.buffer.read())
assert csr.is_signature_valid
ca_cert = x509.load_pem_x509_certificate(Path(sys.argv[1]).read_bytes())
ca_key = serialization.load_pem_private_key(Path(sys.argv[2]).read_bytes(), b"synthetic-certificate-password")
now = datetime.datetime.now(datetime.timezone.utc)
builder = (
    x509.CertificateBuilder()
    .subject_name(csr.subject)
    .issuer_name(ca_cert.subject)
    .public_key(csr.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(hours=1))
    .not_valid_after(now + datetime.timedelta(days=30))
)
for ext in csr.extensions:
    builder = builder.add_extension(ext.value, critical=ext.critical)
cert = builder.sign(ca_key, hashes.SHA256())
enc = serialization.Encoding.DER if sys.argv[3] == "der" else serialization.Encoding.PEM
sys.stdout.buffer.write(cert.public_bytes(enc))
`;
  return execFileSync(PYTHON, ['-c', script, caCertPath, caKeyPath, der ? 'der' : 'pem'], {
    input: Buffer.from(csrPem, 'utf8'),
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function makeUnrelatedCertPem() {
  const script = `
import datetime, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

key = ec.generate_private_key(ec.SECP256R1())
subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unrelated-key")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(subject)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(hours=1))
    .not_valid_after(now + datetime.timedelta(days=1))
    .sign(key, hashes.SHA256())
)
sys.stdout.buffer.write(cert.public_bytes(serialization.Encoding.PEM))
`;
  return execFileSync(PYTHON, ['-c', script], {stdio: ['pipe', 'pipe', 'pipe']}).toString('utf8');
}

module.exports = async function csrChecks({page, screenshot}) {
  const url = p => new URL('/api/v1' + p, page.url()).href;
  const state = async () => (await page.request.get(url('/state'))).json();
  const dialog = page.locator('dialog');
  const caCertPath = process.env.SWITCHLAB_TEST_RADIUS_CA_FILE;
  const caKeyPath = process.env.SWITCHLAB_TEST_RADIUS_KEY_FILE;
  assert.ok(caCertPath && caKeyPath, 'RADIUS CA fixture files must be available');
  const caCertPem = fs.readFileSync(caCertPath, 'utf8');

  async function assertDialogHeadingClearsClose(contextLabel) {
    const h2Box = await dialog.locator('.dialog-head h2').boundingBox();
    const closeBox = await dialog.locator('.dialog-head .close').boundingBox();
    const headBox = await dialog.locator('.dialog-head').boundingBox();
    assert.ok(h2Box && closeBox && headBox, `${contextLabel}: missing dialog-head bounding boxes`);
    assert.ok(
      h2Box.x + h2Box.width <= closeBox.x - 2,
      `${contextLabel}: modal heading overlaps close button (h2 right=${h2Box.x + h2Box.width}, close left=${closeBox.x})`
    );
    assert.ok(
      h2Box.x + h2Box.width <= headBox.x + headBox.width,
      `${contextLabel}: modal heading overflows dialog-head`
    );
  }

  // Start with a clean remembered-domain state so cold-start and persistence are both verified.
  await page.evaluate(() => localStorage.removeItem('switchlab:csr-domain'));

  // 0. Verify file upload auto-fills Label from filename basename when Label is blank.
  await page.locator('nav button[data-id=certificates]').click();
  await page.locator('#radius-ca-materials').getByRole('button', {name: 'Add CA certificate', exact: true}).click();
  await dialog.locator('[name=certificate_file]').setInputFiles({
    name: 'corp-root-ca.pem',
    mimeType: 'application/x-pem-file',
    buffer: Buffer.from(caCertPem, 'utf8'),
  });
  assert.equal(await dialog.getByLabel('Label', {exact: true}).inputValue(), 'corp-root-ca');
  await dialog.locator('.dialog-head .close').click();
  await dialog.waitFor({state: 'hidden'});

  // 1. Create and attach "workstation-01" to exercise the full Endpoint -> Supplicant -> CSR -> Cert lifecycle.
  await page.locator('nav button[data-id=endpoints]').click();
  await page.getByRole('button', {name: 'New endpoint', exact: true}).click();
  await dialog.getByLabel('Display name', {exact: true}).fill('workstation-01');
  await dialog.locator('.gen-mac').click();
  await dialog.getByRole('button', {name: 'Create endpoint', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  const afterEp = await state();
  const ws = Object.values(afterEp.endpoints).find(e => e.name === 'workstation-01');
  assert.ok(ws, 'workstation-01 endpoint should be created');

  await page.locator('nav button[data-id=overview]').click();
  const targetPort = Object.values(afterEp.ports).find(p => !p.attachments.length && !p.link) || Object.values(afterEp.ports)[0];
  assert.ok(targetPort, 'Need a port to attach workstation-01');
  if (targetPort.attachments.length) {
    await page.locator('nav button[data-id=endpoints]').click();
    const row = page.locator('tbody tr').filter({hasText: 'workstation-01'});
    await row.getByRole('button', {name: 'Attach', exact: true}).click();
    await dialog.getByRole('button', {name: 'Connect endpoint', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    await page.locator('nav button[data-id=overview]').click();
  } else {
    await page.locator(`button.port[data-id="${targetPort.id}"]`).click();
    await page.locator('.port-attachments').getByRole('button', {name: 'Attach endpoint', exact: true}).click();
    await dialog.locator('[name=endpoint]').selectOption(ws.id);
    await dialog.getByRole('button', {name: 'Connect endpoint', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
  }

  const attachedPortId = (await state()).attachments[ws.id];
  assert.ok(attachedPortId, 'workstation-01 should be attached to a port');
  await page.locator(`button.port[data-id="${attachedPortId}"]`).click();

  // 2. Port Inspector attached row stays calm (Edit + Disconnect icon buttons only) -> open Edit -> Supplicant profiles… -> EAP-TLS!
  const attachedRow = page.locator('.port-attachments .attached').filter({hasText: 'workstation-01'});
  assert.deepEqual(
    await attachedRow.locator('button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-label'))),
    ['Edit', 'Disconnect workstation-01'],
    'Port Inspector attached row must only show Edit and Disconnect'
  );
  await attachedRow.getByRole('button', {name: 'Edit', exact: true}).click();
  assert.equal(await dialog.getByRole('button', {name: /Clone/i}).count(), 0, 'Edit endpoint must not contain Clone');
  await dialog.getByRole('button', {name: 'Supplicant profiles…', exact: true}).click();
  await dialog.locator('[name=method]').selectOption('tls');
  assert.equal(await dialog.getByLabel('EAP identity', {exact: true}).inputValue(), 'workstation-01');
  assert.equal(await dialog.getByLabel('Expected server DNS name', {exact: true}).getAttribute('required'), null);
  const caCerts = Object.values((await state()).radius.materials).filter(m => m.kind === 'ca');
  assert.ok(caCerts.length >= 1, 'Expected at least one CA trust certificate');
  await dialog.locator('[name=trust_id]').selectOption(caCerts[0].id);

  // Launch + Generate CSR inline -> verify Machine preset, Display name Label, and live Domain cross-sync!
  await dialog.locator('.csr-inline-generate').click();
  await dialog.getByRole('heading', {name: 'Generate CSR · workstation-01', exact: true}).waitFor();
  assert.equal(await dialog.locator('[name=csr_profile]').inputValue(), 'machine');
  assert.equal(await dialog.locator('[name=csr_domain]').inputValue(), '');
  assert.equal(await dialog.getByLabel('Label', {exact: true}).inputValue(), 'workstation-01');
  assert.equal(await dialog.getByLabel('Common Name (CN)', {exact: true}).inputValue(), 'workstation-01');
  assert.equal(await dialog.getByLabel('DNS SANs', {exact: true}).inputValue(), 'workstation-01');
  assert.equal(await dialog.getByLabel('UPN', {exact: true}).inputValue(), '');
  assert.equal(await dialog.getByLabel('Email SAN', {exact: true}).inputValue(), '');
  assert.equal(await dialog.locator('[name=key_type]').inputValue(), 'rsa2048');
  assert.equal(await dialog.locator('[name=endpoint_id]').inputValue(), ws.id);

  // Typing Domain updates CN and DNS SANs while keeping Label as the endpoint Display name.
  await dialog.locator('[name=csr_domain]').fill('corp.example');
  assert.equal(await dialog.getByLabel('Common Name (CN)', {exact: true}).inputValue(), 'workstation-01.corp.example');
  assert.equal(await dialog.getByLabel('DNS SANs', {exact: true}).inputValue(), 'workstation-01.corp.example');
  assert.equal(await dialog.getByLabel('Label', {exact: true}).inputValue(), 'workstation-01');

  // Editing the domain directly in DNS SANs cross-syncs Domain and CN!
  await dialog.getByLabel('DNS SANs', {exact: true}).fill('workstation-01.lab.example');
  assert.equal(await dialog.locator('[name=csr_domain]').inputValue(), 'lab.example');
  assert.equal(await dialog.getByLabel('Common Name (CN)', {exact: true}).inputValue(), 'workstation-01.lab.example');

  await dialog.locator('[name=key_type]').selectOption('ec256');
  await dialog.locator('.csr-subject-drawer summary').click();
  await dialog.getByLabel('Organization (O)', {exact: true}).fill('Lab');
  await dialog.getByLabel('Country (C)', {exact: true}).fill('DE');
  await dialog.getByRole('button', {name: 'Generate CSR', exact: true}).click();

  // Verify CSR ready view, remembered domain in localStorage, Copy CSR, and Download .csr.
  await dialog.getByRole('heading', {name: 'CSR ready · workstation-01', exact: true}).waitFor();
  await assertDialogHeadingClearsClose('desktop-csr-ready');
  assert.equal(await page.evaluate(() => localStorage.getItem('switchlab:csr-domain')), 'lab.example');
  const csrPem1 = await dialog.locator('textarea.csr-pem-output').inputValue();
  assert.ok(csrPem1.includes('-----BEGIN CERTIFICATE REQUEST-----'));
  await screenshot('csr-ready-dialog.png');

  await dialog.getByRole('button', {name: 'Copy CSR', exact: true}).click();
  await page.locator('#toast.show').filter({hasText: 'Copied CSR PEM'}).waitFor();

  const dlPromise1 = page.waitForEvent('download');
  await dialog.getByRole('button', {name: 'Download .csr', exact: true}).click();
  const dl1 = await dlPromise1;
  assert.equal(dl1.suggestedFilename(), 'workstation-01.csr');
  const dl1Stream = await dl1.createReadStream();
  const dl1Chunks = [];
  for await (const chunk of dl1Stream) dl1Chunks.push(chunk);
  assert.equal(Buffer.concat(dl1Chunks).toString('utf8'), csrPem1);

  // Verify canceling Import signed cert from CSR ready returns to Supplicant with the pending CSR still selected!
  await dialog.getByRole('button', {name: 'Import signed cert', exact: true}).click();
  await dialog.getByRole('heading', {name: 'Import signed certificate · workstation-01', exact: true}).waitFor();
  await dialog.getByRole('button', {name: 'Cancel', exact: true}).click();
  await dialog.locator('[name=client_identity_id]').waitFor();
  const stateWithPending = await state();
  const pendingMat1 = Object.values(stateWithPending.radius.materials).find(m => m.label === 'workstation-01');
  assert.ok(pendingMat1 && pendingMat1.status === 'pending_csr');
  assert.equal(await dialog.locator('[name=client_identity_id]').inputValue(), pendingMat1.id, 'Newly generated pending CSR must stay selected when canceling import');
  const optionLabels = await dialog.locator('[name=client_identity_id] option').allTextContents();
  assert.ok(optionLabels.includes('None (attach later)'));
  assert.ok(optionLabels.includes('workstation-01 (CSR pending)'));
  await screenshot('csr-supplicant-pending.png');

  // Save profile with pending CSR and BLANK Expected server DNS name!
  await dialog.getByRole('button', {name: 'Save changes', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  const savedPendingState = await state();
  const savedSup1 = savedPendingState.endpoints[ws.id].sources[0].supplicant;
  assert.equal(savedSup1.method, 'tls');
  assert.equal(savedSup1.client_identity_id, pendingMat1.id);
  assert.equal(savedSup1.server_name, null);

  // Port Inspector shows CSR pending pill (still only Edit + Disconnect), and Edit endpoint reveals Import signed cert…!
  await attachedRow.getByText('CSR pending', {exact: true}).waitFor();
  assert.deepEqual(await attachedRow.locator('button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-label'))), ['Edit', 'Disconnect workstation-01']);
  await attachedRow.getByRole('button', {name: 'Edit', exact: true}).click();
  await dialog.getByRole('button', {name: 'Import signed cert…', exact: true}).waitFor();
  await dialog.locator('.dialog-head .close').click();
  await dialog.waitFor({state: 'hidden'});
  await page.locator('nav button[data-id=endpoints]').click();
  const epRow = page.locator('tbody tr').filter({hasText: 'workstation-01'});
  await epRow.getByText('CSR pending', {exact: true}).waitFor();
  assert.deepEqual(await epRow.locator('.row-actions button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-label'))), ['Edit']);

  // 3. Certificates -> Client certificates: pending CSR row shows single calm Manage icon button opening full CSR management modal.
  await page.locator('nav button[data-id=certificates]').click();
  const clientCard = page.locator('#radius-client-materials');
  const pendingRow = clientCard.locator('.setting-row').filter({has: page.locator('b', {hasText: 'workstation-01'})});
  await pendingRow.getByText('CSR pending', {exact: true}).waitFor();
  assert.deepEqual(await pendingRow.locator('.row-buttons button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-label'))), ['Manage']);
  assert.ok((await pendingRow.textContent()).includes('CN=workstation-01.lab.example,O=Lab,C=DE'));
  assert.ok((await pendingRow.textContent()).includes('ECDSA P-256'));
  assert.ok((await pendingRow.textContent()).includes('1 copied source profiles'));
  await screenshot('csr-radius-pending.png');

  // Open Manage -> verify Copy CSR, Download .csr, Import signed cert, Delete -> test mismatched cert 422.
  await pendingRow.getByRole('button', {name: 'Manage', exact: true}).click();
  await dialog.getByRole('heading', {name: 'Pending CSR · workstation-01', exact: true}).waitFor();
  await dialog.getByRole('button', {name: 'Copy CSR', exact: true}).waitFor();
  await dialog.getByRole('button', {name: 'Download .csr', exact: true}).waitFor();
  await dialog.getByRole('button', {name: 'Delete', exact: true}).waitFor();
  await dialog.getByRole('button', {name: 'Import signed cert', exact: true}).click();
  await dialog.getByRole('heading', {name: 'Import signed certificate · workstation-01', exact: true}).waitFor();
  await dialog.locator('[name=signed_cert_input]').selectOption('paste');
  await dialog.locator('textarea[name=signed_cert]').fill(makeUnrelatedCertPem());
  await dialog.getByRole('button', {name: 'Import certificate', exact: true}).click();
  await dialog.locator('.form-error').filter({hasText: 'Certificate public key does not match the stored private key'}).waitFor();

  // Upload binary DER (.cer) signed certificate -> promotes CSR in place; linked profile is immediately ready!
  const derCertBytes = signCsr(csrPem1, caCertPath, caKeyPath, {der: true});
  assert.equal(derCertBytes.includes(Buffer.from('BEGIN CERTIFICATE')), false, 'Fixture must be binary DER');
  await dialog.locator('[name=signed_cert_input]').selectOption('file');
  await dialog.locator('[name=signed_cert_file]').setInputFiles({
    name: 'workstation-01.cer',
    mimeType: 'application/pkix-cert',
    buffer: derCertBytes,
  });
  await dialog.getByRole('button', {name: 'Import certificate', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  await page.locator('#toast.show').filter({hasText: 'Signed certificate imported'}).waitFor();

  const signedRow = clientCard.locator('.setting-row').filter({has: page.locator('b', {hasText: 'workstation-01'})});
  assert.equal(await signedRow.getByText('CSR pending', {exact: true}).count(), 0);
  assert.ok((await signedRow.textContent()).includes('Certificate + private key'));
  const postImportState = await state();
  assert.equal(postImportState.endpoints[ws.id].sources[0].supplicant.client_identity_id, pendingMat1.id);
  assert.equal(postImportState.radius.materials[pendingMat1.id].status, 'ready');

  // 4. Supplicant templates (on RADIUS): save certless EAP-TLS template -> User CSR preset + cross-field domain sync + Custom mode -> pending CSR -> PEM chain import!
  await page.locator('nav button[data-id=radius]').click();
  const tplCard = page.locator('#radius-templates');
  await tplCard.getByRole('button', {name: 'Add supplicant template', exact: true}).click();
  await dialog.getByLabel('Template label', {exact: true}).fill('User TLS template');
  await dialog.locator('[name=method]').selectOption('tls');
  await dialog.getByLabel('EAP identity', {exact: true}).fill('bob@corp.example');
  await dialog.locator('[name=trust_id]').selectOption(caCerts[0].id);
  assert.equal(await dialog.locator('[name=client_identity_id]').inputValue(), '');
  await dialog.getByRole('button', {name: 'Save changes', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  const tplRow = tplCard.locator('.setting-row').filter({has: page.locator('b', {hasText: 'User TLS template'})});
  await tplRow.getByText('No client cert', {exact: true}).waitFor();

  // Edit template -> set EAP identity to alice@ad.example -> launch + Generate CSR inline!
  await tplRow.getByRole('button', {name: 'Edit', exact: true}).click();
  await dialog.getByLabel('EAP identity', {exact: true}).fill('alice@ad.example');
  await dialog.locator('.csr-inline-generate').click();
  await dialog.getByRole('heading', {name: 'Generate CSR', exact: true}).waitFor();

  // Auto-picks User preset from alice@ad.example!
  assert.equal(await dialog.locator('[name=csr_profile]').inputValue(), 'user');
  assert.equal(await dialog.locator('[name=csr_domain]').inputValue(), 'ad.example');
  assert.equal(await dialog.getByLabel('Label', {exact: true}).inputValue(), 'alice@ad.example');
  assert.equal(await dialog.getByLabel('Common Name (CN)', {exact: true}).inputValue(), 'alice');
  assert.equal(await dialog.getByLabel('UPN', {exact: true}).inputValue(), 'alice@ad.example');
  assert.equal(await dialog.getByLabel('Email SAN', {exact: true}).inputValue(), 'alice@ad.example');
  assert.equal(await dialog.getByLabel('DNS SANs', {exact: true}).inputValue(), '');

  // Editing UPN domain cross-syncs Domain, Email SAN, and Label!
  await dialog.getByLabel('UPN', {exact: true}).fill('alice@eng.example');
  assert.equal(await dialog.locator('[name=csr_domain]').inputValue(), 'eng.example');
  assert.equal(await dialog.getByLabel('Email SAN', {exact: true}).inputValue(), 'alice@eng.example');
  assert.equal(await dialog.getByLabel('Label', {exact: true}).inputValue(), 'alice@eng.example');

  // Diverging Email SAN protects it from subsequent Domain edits while UPN still syncs!
  await dialog.getByLabel('Email SAN', {exact: true}).fill('alice.personal@other.example');
  await dialog.locator('[name=csr_domain]').fill('corp.example');
  assert.equal(await dialog.getByLabel('UPN', {exact: true}).inputValue(), 'alice@corp.example');
  assert.equal(await dialog.getByLabel('Email SAN', {exact: true}).inputValue(), 'alice.personal@other.example');

  // Switching to Custom hides Domain without overwriting any field!
  await dialog.locator('[name=csr_profile]').selectOption('custom');
  assert.equal(await dialog.locator('#csr-domain-wrap').isHidden(), true);
  assert.equal(await dialog.getByLabel('UPN', {exact: true}).inputValue(), 'alice@corp.example');
  assert.equal(await dialog.getByLabel('Email SAN', {exact: true}).inputValue(), 'alice.personal@other.example');

  await dialog.locator('[name=key_type]').selectOption('ec256');
  await dialog.getByRole('button', {name: 'Generate CSR', exact: true}).click();
  await dialog.getByRole('heading', {name: 'CSR ready · alice@corp.example', exact: true}).waitFor();
  assert.equal(await page.evaluate(() => localStorage.getItem('switchlab:csr-domain')), 'corp.example');
  const csrPem2 = await dialog.locator('textarea.csr-pem-output').inputValue();

  // Back to template -> auto-selects pending CSR -> Save -> CSR pending pill on template!
  await dialog.getByRole('button', {name: 'Back to template', exact: true}).click();
  await dialog.locator('[name=client_identity_id]').waitFor();
  const alicePending = Object.values((await state()).radius.materials).find(m => m.label === 'alice@corp.example');
  assert.ok(alicePending && alicePending.status === 'pending_csr');
  assert.equal(await dialog.locator('[name=client_identity_id]').inputValue(), alicePending.id);
  await dialog.getByRole('button', {name: 'Save changes', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  await tplRow.getByText('CSR pending', {exact: true}).waitFor();

  // Import signed PEM chain onto alice@corp.example via Certificates -> Manage -> Import signed cert -> template amber pill disappears!
  await page.locator('nav button[data-id=certificates]').click();
  const aliceRow = clientCard.locator('.setting-row').filter({has: page.locator('b', {hasText: 'alice@corp.example'})});
  await aliceRow.getByRole('button', {name: 'Manage', exact: true}).click();
  await dialog.getByRole('button', {name: 'Import signed cert', exact: true}).click();
  await dialog.locator('[name=signed_cert_input]').selectOption('paste');
  const signedPemChain = signCsr(csrPem2, caCertPath, caKeyPath, {der: false}).toString('utf8') + '\n' + caCertPem;
  await dialog.locator('textarea[name=signed_cert]').fill(signedPemChain);
  await dialog.getByRole('button', {name: 'Import certificate', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  await page.locator('nav button[data-id=radius]').click();
  assert.equal(await tplRow.getByText('CSR pending', {exact: true}).count(), 0);
  assert.equal(await tplRow.getByText('No client cert', {exact: true}).count(), 0);

  // 5. Remembered domain ("corp.example") pre-fills host/<name>.<domain> in Supplicant profiles AND Domain in Generate CSR!
  await page.locator('nav button[data-id=endpoints]').click();
  await page.getByRole('button', {name: 'New endpoint', exact: true}).click();
  await dialog.getByLabel('Display name', {exact: true}).fill('workstation-02');
  await dialog.locator('.gen-mac').click();
  await dialog.getByRole('button', {name: 'Create endpoint', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  const ws2Row = page.locator('tbody tr').filter({hasText: 'workstation-02'});
  assert.deepEqual(await ws2Row.locator('.row-actions button').evaluateAll(bs => bs.map(b => b.getAttribute('aria-label'))), ['Edit']);
  await ws2Row.getByRole('button', {name: 'Edit', exact: true}).click();
  await dialog.getByRole('button', {name: 'Supplicant profiles…', exact: true}).click();
  await dialog.locator('[name=method]').selectOption('tls');
  assert.equal(await dialog.getByLabel('EAP identity', {exact: true}).inputValue(), 'host/workstation-02.corp.example');
  await dialog.locator('.csr-inline-generate').click();
  await dialog.getByRole('heading', {name: 'Generate CSR · workstation-02', exact: true}).waitFor();
  assert.equal(await dialog.locator('[name=csr_profile]').inputValue(), 'machine');
  assert.equal(await dialog.locator('[name=csr_domain]').inputValue(), 'corp.example');
  assert.equal(await dialog.getByLabel('Label', {exact: true}).inputValue(), 'workstation-02');
  assert.equal(await dialog.getByLabel('Common Name (CN)', {exact: true}).inputValue(), 'workstation-02.corp.example');
  assert.equal(await dialog.getByLabel('DNS SANs', {exact: true}).inputValue(), 'workstation-02.corp.example');
  await dialog.locator('.dialog-head .close').click();
  await dialog.getByRole('heading', {name: /Supplicant profiles/}).waitFor();
  await dialog.locator('.dialog-head .close').click();
  await dialog.waitFor({state: 'hidden'});

  // Verify zero private key leakage in /state and /scenarios/export.
  const finalState = await state();
  const stateText = JSON.stringify(finalState);
  const exportText = JSON.stringify(await (await page.request.get(url('/scenarios/export'))).json());
  assert.equal(stateText.includes('PRIVATE KEY'), false);
  assert.equal(exportText.includes('PRIVATE KEY'), false);
  assert.equal(exportText.includes('BEGIN CERTIFICATE REQUEST'), false);

  // Verify mobile 390px layout has zero horizontal overflow across overview, endpoints, radius, certificates
  // and that long modal titles never collide with the top-right close button.
  await page.setViewportSize({width: 390, height: 844});
  for (const dest of ['overview', 'endpoints', 'radius', 'certificates']) {
    await page.locator(`nav button[data-id=${dest}]`).click();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), false, `Mobile overflow on ${dest}`);
  }
  await clientCard.getByRole('button', {name: 'Generate CSR', exact: true}).click();
  await dialog.getByRole('heading', {name: 'Generate CSR', exact: true}).waitFor();
  await assertDialogHeadingClearsClose('mobile-generate-csr');
  await dialog.locator('[name=csr_profile]').selectOption('custom');
  await dialog.getByLabel('Label', {exact: true}).fill('workstation-mobile-long-label');
  await dialog.getByLabel('Common Name (CN)', {exact: true}).fill('workstation-mobile-long-label');
  await dialog.locator('[name=key_type]').selectOption('ec256');
  await dialog.getByRole('button', {name: 'Generate CSR', exact: true}).click();
  await dialog.getByRole('heading', {name: 'CSR ready · workstation-mobile-long-label', exact: true}).waitFor();
  await assertDialogHeadingClearsClose('mobile-csr-ready-long-label');
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), false, 'Mobile overflow with CSR ready modal open');
  await screenshot('csr-mobile-ready-dialog.png', false);
  await dialog.locator('.dialog-head .close').click();
  await dialog.waitFor({state: 'hidden'});
  await page.setViewportSize({width: 1440, height: 1100});

  // Verify RADIUS CA certs, Client CSRs, and Supplicant templates remain visible and editable at 0 switches.
  let atZeroSwitches = false;
  const zeroSwitchPolls = [];
  const onResp = r => {
    if (!atZeroSwitches) return;
    const p = new URL(r.url()).pathname;
    if (p === '/api/v1/state' || p === '/api/v1/events') zeroSwitchPolls.push(`${r.request().method()} ${p}`);
  };
  page.on('response', onResp);
  try {
    await page.locator('nav button[data-id=topology]').click();
    await page.getByRole('heading', {name: 'Topology', exact: true, level: 1}).waitFor();
    while (true) {
      const manageBtns = page.locator('#topology-switches button[data-action=manage-switch]');
      if (await manageBtns.count() === 0) break;
      await manageBtns.first().click();
      await dialog.locator('#sw-manage-delete').click();
      await dialog.getByRole('button', {name: 'Delete switch', exact: true}).click();
      await dialog.waitFor({state: 'hidden'});
    }
    atZeroSwitches = true;
    await page.locator('#topology-switches').getByText('No virtual switches yet').waitFor();

    // Navigate to Certificates at 0 switches and create a Client CSR and a Trusted CA cert (no switch required).
    await page.locator('nav button[data-id=certificates]').click();
    await page.locator('#radius-cas').waitFor();
    const caCard = page.locator('#radius-ca-materials');
    const tplCard = page.locator('#radius-templates');

    // Generate a Client CSR at 0 switches -> immediately visible in #radius-client-materials.
    await clientCard.getByRole('button', {name: 'Generate CSR', exact: true}).click();
    await dialog.getByRole('heading', {name: 'Generate CSR', exact: true}).waitFor();
    await dialog.locator('[name=csr_profile]').selectOption('custom');
    await dialog.getByLabel('Label', {exact: true}).fill('zero-sw-client');
    await dialog.getByLabel('Common Name (CN)', {exact: true}).fill('zero-sw-client.lab.example');
    await dialog.locator('[name=key_type]').selectOption('ec256');
    await dialog.getByRole('button', {name: 'Generate CSR', exact: true}).click();
    await dialog.getByRole('heading', {name: 'CSR ready · zero-sw-client', exact: true}).waitFor();
    await dialog.getByRole('button', {name: 'Done', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    await clientCard.locator('.setting-row').filter({hasText: 'zero-sw-client'}).getByText('CSR pending').waitFor();

    // Add a Trusted CA cert at 0 switches -> immediately visible in #radius-ca-materials.
    await caCard.getByRole('button', {name: 'Add CA certificate', exact: true}).click();
    await dialog.getByLabel('Label', {exact: true}).fill('Zero-Switch-CA');
    await dialog.locator('[name=certificate_input]').selectOption('paste');
    await dialog.locator('textarea[name=certificate]').fill(caCertPem);
    await dialog.getByRole('button', {name: 'Save changes', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    await caCard.locator('.setting-row').filter({hasText: 'Zero-Switch-CA'}).waitFor();

    // Navigate to RADIUS at 0 switches -> notice + Supplicant templates remain visible and editable.
    await page.locator('nav button[data-id=radius]').click();
    await page.locator('.radius-empty-notice').getByText('No virtual switches yet').waitFor();
    assert.equal(await page.locator('#radius-access').count(), 0);

    // Create a Supplicant template at 0 switches referencing both -> immediately visible in #radius-templates.
    await tplCard.getByRole('button', {name: 'Add supplicant template', exact: true}).click();
    await dialog.getByLabel('Template label', {exact: true}).fill('Zero-Switch-Template');
    await dialog.getByLabel('EAP identity', {exact: true}).fill('host/zero-sw-client.lab.example');
    await dialog.locator('[name=trust_id]').selectOption({label: 'Zero-Switch-CA'});
    await dialog.locator('[name=client_identity_id]').selectOption({label: 'zero-sw-client (CSR pending)'});
    await dialog.getByRole('button', {name: 'Save changes', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    await tplCard.locator('.setting-row').filter({hasText: 'Zero-Switch-Template'}).getByText('CSR pending').waitFor();
    await screenshot('radius-zero-switches.png');

    assert.deepEqual(zeroSwitchPolls, [], `Unexpected switch-scoped polls at 0 switches: ${JSON.stringify(zeroSwitchPolls)}`);

    // Restore a switch directly from the 0-switch RADIUS banner.
    atZeroSwitches = false;
    await page.locator('.radius-empty-notice').getByRole('button', {name: 'Add switch', exact: true}).click();
    await dialog.getByLabel('Switch name', {exact: true}).fill('Restored-SW1');
    await dialog.getByRole('button', {name: 'Create switch', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    await page.getByRole('heading', {name: 'Switch overview', exact: true}).waitFor();
  } finally {
    page.off('response', onResp);
  }

  console.log('CSR browser checks passed: file-label autofill, Endpoint->Supplicant->CSR->Cert lifecycle, Machine/User/Custom presets, cross-field Domain sync & localStorage persistence, optional server_name, certless & pending-CSR templates/profiles, DER & PEM chain import, mismatch 422, zero private-key leakage, 0-switch RADIUS CSR/CA/template visibility, mobile fit & modal header clearance.');
};
