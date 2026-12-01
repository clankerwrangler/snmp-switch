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

  // 1. Ensure a clean endpoint named "testlaptop" is created and attached to a port.
  await page.locator('nav button[data-id=endpoints]').click();
  await page.getByRole('button', {name: '+ New endpoint', exact: true}).click();
  await dialog.getByLabel('Display name', {exact: true}).fill('testlaptop');
  await dialog.locator('.gen-mac').click();
  await dialog.getByRole('button', {name: 'Create endpoint', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  const afterEp = await state();
  const laptop = Object.values(afterEp.endpoints).find(e => e.name === 'testlaptop');
  assert.ok(laptop, 'testlaptop endpoint should be created');

  // Attach testlaptop to a port so we exercise Port Inspector's direct Generate CSR button.
  await page.locator('nav button[data-id=overview]').click();
  const targetPort = Object.values(afterEp.ports).find(p => !p.attachments.length && !p.link) || Object.values(afterEp.ports)[0];
  assert.ok(targetPort, 'Need a port to attach testlaptop');
  if (targetPort.attachments.length) {
    // Use shared mode or attach on first available port; if occupied, attach via Endpoints table.
    await page.locator('nav button[data-id=endpoints]').click();
    const row = page.locator('tbody tr').filter({hasText: 'testlaptop'});
    await row.getByRole('button', {name: 'Attach →', exact: true}).click();
    await dialog.getByRole('button', {name: 'Connect endpoint', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
    await page.locator('nav button[data-id=overview]').click();
  } else {
    await page.locator(`button.port[data-id="${targetPort.id}"]`).click();
    await page.locator('.port-attachments').getByRole('button', {name: '+ Attach endpoint', exact: true}).click();
    await dialog.locator('[name=endpoint]').selectOption(laptop.id);
    await dialog.getByRole('button', {name: 'Connect endpoint', exact: true}).click();
    await dialog.waitFor({state: 'hidden'});
  }

  const attachedPortId = (await state()).attachments[laptop.id];
  assert.ok(attachedPortId, 'testlaptop should be attached to a port');
  await page.locator(`button.port[data-id="${attachedPortId}"]`).click();

  // 2. Launch Generate CSR directly from Port Inspector -> Attached endpoints.
  const attachedRow = page.locator('.port-attachments .attached').filter({hasText: 'testlaptop'});
  await attachedRow.getByRole('button', {name: 'Generate CSR', exact: true}).click();
  await dialog.getByRole('heading', {name: 'Generate CSR · testlaptop', exact: true}).waitFor();
  assert.equal(await dialog.getByLabel('Label', {exact: true}).inputValue(), 'testlaptop');
  assert.equal(await dialog.getByLabel('Common Name (CN)', {exact: true}).inputValue(), 'testlaptop');
  assert.equal(await dialog.locator('[name=endpoint_id]').inputValue(), laptop.id);

  await dialog.locator('[name=key_type]').selectOption('ec256');
  await dialog.getByLabel('DNS SANs', {exact: true}).fill('testlaptop.lab.example');
  await dialog.getByLabel('UPN', {exact: true}).fill('testlaptop$@lab.example');
  await dialog.locator('.csr-subject-drawer summary').click();
  await dialog.getByLabel('Organization (O)', {exact: true}).fill('Lab');
  await dialog.getByLabel('Country (C)', {exact: true}).fill('DE');
  await dialog.getByRole('button', {name: 'Generate CSR', exact: true}).click();

  // Verify immediate CSR ready result view inside the dialog.
  await dialog.getByRole('heading', {name: 'CSR ready · testlaptop', exact: true}).waitFor();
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
  await assertDialogHeadingClearsClose('desktop-csr-ready');
  const csrPem1 = await dialog.locator('textarea.csr-pem-output').inputValue();
  assert.ok(csrPem1.includes('-----BEGIN CERTIFICATE REQUEST-----'));
  assert.ok(csrPem1.includes('-----END CERTIFICATE REQUEST-----'));
  await screenshot('csr-ready-dialog.png');

  // Verify Copy CSR and Download .csr (<slug>.csr).
  await dialog.getByRole('button', {name: 'Copy CSR', exact: true}).click();
  await page.locator('#toast.show').filter({hasText: 'Copied CSR PEM'}).waitFor();

  const dlPromise1 = page.waitForEvent('download');
  await dialog.getByRole('button', {name: 'Download .csr', exact: true}).click();
  const dl1 = await dlPromise1;
  assert.equal(dl1.suggestedFilename(), 'testlaptop.csr');
  const dl1Stream = await dl1.createReadStream();
  const dl1Chunks = [];
  for await (const chunk of dl1Stream) dl1Chunks.push(chunk);
  assert.equal(Buffer.concat(dl1Chunks).toString('utf8'), csrPem1);

  await dialog.getByRole('button', {name: 'Done', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  // Verify Port Inspector and Endpoint Library both recognize pending CSR.
  await attachedRow.getByText('CSR pending', {exact: true}).waitFor();
  await attachedRow.getByRole('button', {name: 'Import cert', exact: true}).waitFor();
  await page.locator('nav button[data-id=endpoints]').click();
  const epRow = page.locator('tbody tr').filter({hasText: 'testlaptop'});
  await epRow.getByText('CSR pending', {exact: true}).waitFor();

  // 3. RADIUS -> Client certificates card: verify pending CSR row, mismatch rejection, and DER .cer import.
  await page.locator('nav button[data-id=radius]').click();
  const clientCard = page.locator('#radius-client-materials');
  await clientCard.getByRole('button', {name: '+ Generate CSR', exact: true}).waitFor();
  await clientCard.getByRole('button', {name: '+ Add client certificate', exact: true}).waitFor();
  const pendingRow = clientCard.locator('.setting-row').filter({has: page.locator('b', {hasText: 'testlaptop'})});
  await pendingRow.getByText('CSR pending', {exact: true}).waitFor();
  assert.ok((await pendingRow.textContent()).includes('CN=testlaptop,O=Lab,C=DE'));
  assert.ok((await pendingRow.textContent()).includes('ECDSA P-256'));
  await screenshot('csr-radius-pending.png');

  // Verify Copy CSR & Download .csr directly from RADIUS card.
  await pendingRow.getByRole('button', {name: 'Copy CSR', exact: true}).click();
  await page.locator('#toast.show').filter({hasText: 'Copied CSR PEM'}).waitFor();
  const dlPromise2 = page.waitForEvent('download');
  await pendingRow.getByRole('button', {name: 'Download .csr', exact: true}).click();
  const dl2 = await dlPromise2;
  assert.equal(dl2.suggestedFilename(), 'testlaptop.csr');

  // Verify mismatched signed cert is rejected cleanly with HTTP 422 message.
  await pendingRow.getByRole('button', {name: 'Import signed cert', exact: true}).click();
  await dialog.getByRole('heading', {name: 'Import signed certificate · testlaptop', exact: true}).waitFor();
  await dialog.locator('[name=signed_cert_input]').selectOption('paste');
  await dialog.locator('textarea[name=signed_cert]').fill(makeUnrelatedCertPem());
  await dialog.getByRole('button', {name: 'Import certificate', exact: true}).click();
  await dialog.locator('.form-error').filter({hasText: 'Certificate public key does not match the stored private key'}).waitFor();

  // Now upload a binary DER (.cer) signed certificate (Windows AD CS download style!).
  const derCertBytes = signCsr(csrPem1, caCertPath, caKeyPath, {der: true});
  assert.equal(derCertBytes.includes(Buffer.from('BEGIN CERTIFICATE')), false, 'Fixture must be binary DER');
  await dialog.locator('[name=signed_cert_input]').selectOption('file');
  await dialog.locator('[name=signed_cert_file]').setInputFiles({
    name: 'testlaptop.cer',
    mimeType: 'application/pkix-cert',
    buffer: derCertBytes,
  });
  await dialog.getByRole('button', {name: 'Import certificate', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});
  await page.locator('#toast.show').filter({hasText: 'Signed certificate imported'}).waitFor();

  const signedRow = clientCard.locator('.setting-row').filter({has: page.locator('b', {hasText: 'testlaptop'})});
  assert.equal(await signedRow.getByText('CSR pending', {exact: true}).count(), 0);
  assert.ok((await signedRow.textContent()).includes('Certificate + private key'));

  // 4. Full Supplicant profiles EAP-TLS workflow:
  //    Generate CSR inside Supplicant profiles -> verify pending CSR is NOT in Client certificate dropdown ->
  //    Import signed PEM chain inside Supplicant profiles -> verify auto-selection -> save EAP-TLS profile!
  await page.locator('nav button[data-id=endpoints]').click();
  await epRow.getByRole('button', {name: 'Supplicant profiles', exact: true}).click();
  await dialog.locator('[name=method]').selectOption('tls');
  await dialog.getByLabel('EAP identity', {exact: true}).fill('testlaptop@lab.example');
  const caCerts = Object.values((await state()).radius.materials).filter(m => m.kind === 'ca');
  assert.ok(caCerts.length >= 1, 'Expected at least one CA trust certificate');
  await dialog.locator('[name=trust_id]').selectOption(caCerts[0].id);
  await dialog.getByLabel('Expected server DNS name', {exact: true}).fill('radius.lab.example');

  await dialog.locator('.csr-inline-generate').click();
  await dialog.getByRole('heading', {name: 'Generate CSR · testlaptop', exact: true}).waitFor();
  await dialog.getByLabel('Label', {exact: true}).fill('testlaptop-tls-2');
  await dialog.getByLabel('Common Name (CN)', {exact: true}).fill('testlaptop-tls-2');
  await dialog.getByRole('button', {name: 'Generate CSR', exact: true}).click();
  await dialog.getByRole('heading', {name: 'CSR ready · testlaptop-tls-2', exact: true}).waitFor();
  const csrPem2 = await dialog.locator('textarea.csr-pem-output').inputValue();
  assert.ok(csrPem2.includes('-----BEGIN CERTIFICATE REQUEST-----'));

  // Go back to Supplicant profiles first to verify pending CSR is excluded from Client certificate dropdown!
  await dialog.getByRole('button', {name: 'Back to supplicant', exact: true}).click();
  await dialog.locator('[name=client_identity_id]').waitFor();
  const optionLabels = await dialog.locator('[name=client_identity_id] option').allTextContents();
  assert.ok(optionLabels.includes('testlaptop'), `Expected signed testlaptop cert in options: ${optionLabels}`);
  assert.equal(optionLabels.includes('testlaptop-tls-2'), false, 'Pending CSR must NEVER be selectable in EAP-TLS dropdown');
  assert.equal(await dialog.getByLabel('EAP identity', {exact: true}).inputValue(), 'testlaptop@lab.example');
  await screenshot('csr-supplicant-pending.png');

  // Import signed PEM chain right from inside Supplicant profiles and verify auto-selection!
  const signedPemChain = signCsr(csrPem2, caCertPath, caKeyPath, {der: false}).toString('utf8') + '\n' + caCertPem;
  const inlinePending = dialog.locator('.supplicant-pending-row').filter({hasText: 'testlaptop-tls-2'});
  await inlinePending.getByRole('button', {name: 'Import signed cert', exact: true}).click();
  await dialog.getByRole('heading', {name: 'Import signed certificate · testlaptop-tls-2', exact: true}).waitFor();
  await dialog.locator('[name=signed_cert_input]').selectOption('paste');
  await dialog.locator('textarea[name=signed_cert]').fill(signedPemChain);
  await dialog.getByRole('button', {name: 'Import certificate', exact: true}).click();

  // Should return to Supplicant profiles with testlaptop-tls-2 auto-selected!
  await dialog.locator('[name=client_identity_id]').waitFor();
  const stateAfterImport = await state();
  const cert2 = Object.values(stateAfterImport.radius.materials).find(m => m.label === 'testlaptop-tls-2');
  assert.ok(cert2 && cert2.status === 'ready' && cert2.has_certificate && !cert2.has_csr);
  assert.equal(await dialog.locator('[name=client_identity_id]').inputValue(), cert2.id, 'Newly imported signed cert must be auto-selected');
  assert.equal(await dialog.getByLabel('EAP identity', {exact: true}).inputValue(), 'testlaptop@lab.example');

  await dialog.getByRole('button', {name: 'Save changes', exact: true}).click();
  await dialog.waitFor({state: 'hidden'});

  const finalState = await state();
  const savedSupplicant = finalState.endpoints[laptop.id].sources[0].supplicant;
  assert.equal(savedSupplicant.method, 'tls');
  assert.equal(savedSupplicant.client_identity_id, cert2.id);
  assert.equal(savedSupplicant.identity, 'testlaptop@lab.example');

  // Verify zero private key leakage in /state and /scenarios/export.
  const stateText = JSON.stringify(finalState);
  const exportText = JSON.stringify(await (await page.request.get(url('/scenarios/export'))).json());
  assert.equal(stateText.includes('PRIVATE KEY'), false);
  assert.equal(exportText.includes('PRIVATE KEY'), false);
  assert.equal(exportText.includes('BEGIN CERTIFICATE REQUEST'), false);

  // Verify mobile 390px layout has zero horizontal overflow across overview, endpoints, radius
  // and that long modal titles never collide with the top-right close button.
  await page.setViewportSize({width: 390, height: 844});
  for (const dest of ['overview', 'endpoints', 'radius']) {
    await page.locator(`nav button[data-id=${dest}]`).click();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), false, `Mobile overflow on ${dest}`);
  }
  await clientCard.getByRole('button', {name: '+ Generate CSR', exact: true}).click();
  await dialog.getByRole('heading', {name: 'Generate CSR', exact: true}).waitFor();
  await assertDialogHeadingClearsClose('mobile-generate-csr');
  await dialog.getByLabel('Label', {exact: true}).fill('testlaptop-mobile-long-label');
  await dialog.getByLabel('Common Name (CN)', {exact: true}).fill('testlaptop-mobile-long-label');
  await dialog.locator('[name=key_type]').selectOption('ec256');
  await dialog.getByRole('button', {name: 'Generate CSR', exact: true}).click();
  await dialog.getByRole('heading', {name: 'CSR ready · testlaptop-mobile-long-label', exact: true}).waitFor();
  await assertDialogHeadingClearsClose('mobile-csr-ready-long-label');
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth), false, 'Mobile overflow with CSR ready modal open');
  await screenshot('csr-mobile-ready-dialog.png', false);
  await dialog.locator('.dialog-head .close').click();
  await dialog.waitFor({state: 'hidden'});
  await page.setViewportSize({width: 1440, height: 1100});
  console.log('CSR browser checks passed: endpoint prefill, ECDSA/RSA CSR generation, Copy/Download .csr, DER & PEM chain import, mismatch 422, pending CSR excluded from EAP-TLS dropdown, Supplicant auto-select, zero private-key leakage, mobile fit & modal header clearance.');
};
