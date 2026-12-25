import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  canonicalizeJson,
  generateSigningKeyPair,
  sha256Buffer,
  signAttestation,
  verifyAttestation,
  writeSigningKeyPair,
  type QaAttestationPayload,
} from '../src/attestation.ts';
import { writeZip } from '../src/zip.ts';

function buildCleanDocx(): Buffer {
  const ct =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
    '<Default Extension="xml" ContentType="application/xml"/>' +
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
    '</Types>';
  const rels =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
    '</Relationships>';
  const docRels =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>';
  const documentXml =
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' +
    '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Redis Exposure</w:t></w:r></w:p>' +
    '<w:p><w:r><w:t>Redis on 10.10.1.25:6379 accepts unauthenticated INFO commands. Bind Redis to loopback and enable ACL auth.</w:t></w:r></w:p>' +
    '</w:body></w:document>';

  return writeZip([
    { name: '[Content_Types].xml', data: Buffer.from(ct, 'utf8') },
    { name: '_rels/.rels', data: Buffer.from(rels, 'utf8') },
    { name: 'word/document.xml', data: Buffer.from(documentXml, 'utf8') },
    { name: 'word/_rels/document.xml.rels', data: Buffer.from(docRels, 'utf8') },
  ]);
}

test('writeSigningKeyPair sets 0600 permissions, deterministic keyId, and refuses overwrite without --force', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-wave-d3-keys-'));
  try {
    const first = writeSigningKeyPair(dir);
    assert.match(first.keyId, /^[0-9a-f]{16}$/);
    const privMode = statSync(first.privateKeyPath).mode & 0o777;
    const pubMode = statSync(first.publicKeyPath).mode & 0o777;
    assert.equal(privMode, 0o600);
    assert.equal(pubMode, 0o644);

    assert.throws(() => writeSigningKeyPair(dir), /already exists/);
    const second = writeSigningKeyPair(dir, { force: true });
    assert.notEqual(second.keyId, first.keyId);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('signAttestation and verifyAttestation detect tampering, key-swap attacks, and failed gates', () => {
  const firmKeys = generateSigningKeyPair();
  const attackerKeys = generateSigningKeyPair();
  const artifact = Buffer.from('Clean deliverable bytes', 'utf8');

  const payload: QaAttestationPayload = {
    schema: 'answerable.attestation.v1',
    artifactName: 'report.docx',
    artifactKind: 'docx',
    artifactSha256: sha256Buffer(artifact),
    profile: 'finding',
    ruleVersion: '0.3.0',
    passed: true,
    summary: { tells: 0, bloat: 0, mismatches: 0, scopeFindings: 0, claimsTriaged: 1 },
    signer: 'QA Lead',
    issuedAt: '2026-12-25T12:00:00.000Z',
  };

  assert.equal(
    canonicalizeJson({ b: 2, a: 1, c: undefined }),
    canonicalizeJson({ a: 1, b: 2 }),
  );

  const signed = signAttestation(payload, firmKeys.privateKeyPem);
  assert.equal(JSON.stringify(signed).includes('Clean deliverable bytes'), false);

  // Valid against firm key
  const ok = verifyAttestation(signed, artifact, { expectedPublicKeyPem: firmKeys.publicKeyPem });
  assert.equal(ok.valid, true);
  assert.equal(ok.keyId, firmKeys.keyId);

  // 1-byte artifact tamper fails SHA-256 check
  const tamperedArtifact = Buffer.from('Clean deliverable byte!', 'utf8');
  const badHash = verifyAttestation(signed, tamperedArtifact, { expectedPublicKeyPem: firmKeys.publicKeyPem });
  assert.equal(badHash.valid, false);
  assert.ok(badHash.reasons.some((r) => r.includes('SHA-256 mismatch')));

  // 1-field payload tamper fails Ed25519 signature check
  const tamperedPayload = {
    ...signed,
    payload: { ...signed.payload, signer: 'Forged Signer' },
  };
  const badSig = verifyAttestation(tamperedPayload, artifact, { expectedPublicKeyPem: firmKeys.publicKeyPem });
  assert.equal(badSig.valid, false);
  assert.ok(badSig.reasons.some((r) => r.includes('Invalid Ed25519 signature')));

  // Attacker signs with their own key while verifier pins firm public key
  const attackerSigned = signAttestation(payload, attackerKeys.privateKeyPem);
  const keySwap = verifyAttestation(attackerSigned, artifact, { expectedPublicKeyPem: firmKeys.publicKeyPem });
  assert.equal(keySwap.valid, false);
  assert.ok(keySwap.reasons.some((r) => r.includes('Untrusted signing key')));

  // Signed failed gate fails default requirePassed=true check
  const failedSigned = signAttestation({ ...payload, passed: false }, firmKeys.privateKeyPem);
  const failedRes = verifyAttestation(failedSigned, artifact, { expectedPublicKeyPem: firmKeys.publicKeyPem });
  assert.equal(failedRes.valid, false);
  assert.ok(failedRes.reasons.some((r) => r.includes('failed QA gate')));
});

test('CLI keygen, sign on docx/audit, and verify round-trip cleanly and reject tampered files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'answerable-wave-d3-cli-'));
  try {
    const keygenOut = JSON.parse(
      execFileSync('node', ['bin/answerable.js', 'keygen', '--out-dir', dir, '--json'], { encoding: 'utf8' }),
    ) as { privateKeyPath: string; publicKeyPath: string; keyId: string };

    // DOCX sign + verify
    const docxPath = join(dir, 'clean.docx');
    const docxAtt = join(dir, 'clean.docx.answerable.json');
    writeFileSync(docxPath, buildCleanDocx());

    const docxOut = JSON.parse(
      execFileSync(
        'node',
        [
          'bin/answerable.js', 'docx', docxPath,
          '--sign-key', keygenOut.privateKeyPath,
          '--attestation-out', docxAtt,
          '--signer', 'QA Lead',
          '--json',
        ],
        { encoding: 'utf8' },
      ),
    ) as { passed: boolean; attestationPath: string; keyId: string };
    assert.equal(docxOut.passed, true);
    assert.equal(docxOut.attestationPath, docxAtt);
    assert.equal(docxOut.keyId, keygenOut.keyId);

    const verifyDocx = JSON.parse(
      execFileSync(
        'node',
        [
          'bin/answerable.js', 'verify', docxPath,
          '--attestation', docxAtt,
          '--pub-key', keygenOut.publicKeyPath,
          '--json',
        ],
        { encoding: 'utf8' },
      ),
    ) as { valid: boolean; payload: { signer?: string; artifactName: string } };
    assert.equal(verifyDocx.valid, true);
    assert.equal(verifyDocx.payload.signer, 'QA Lead');
    assert.equal(verifyDocx.payload.artifactName, 'clean.docx');

    // Tamper 1 byte in docx -> verify exits 1
    const raw = readFileSync(docxPath);
    raw[raw.length - 1] ^= 0x01;
    writeFileSync(docxPath, raw);
    let verifyCode = 0;
    try {
      execFileSync(
        'node',
        ['bin/answerable.js', 'verify', docxPath, '--attestation', docxAtt, '--pub-key', keygenOut.publicKeyPath],
        { encoding: 'utf8' },
      );
    } catch (err) {
      verifyCode = (err as { status?: number }).status ?? 1;
    }
    assert.equal(verifyCode, 1);

    // Audit sign + verify
    const auditPath = join(dir, 'export.json');
    const auditAtt = join(dir, 'export.answerable.json');
    writeFileSync(
      auditPath,
      JSON.stringify({
        flaws: [
          {
            flaw_id: 'f1',
            title: 'Unauthenticated Redis',
            description: 'Redis on 10.10.1.25:6379 accepts unauthenticated INFO commands.',
            recommendations: 'Bind Redis to loopback and enable ACL auth.',
          },
        ],
      }),
      'utf8',
    );
    execFileSync(
      'node',
      ['bin/answerable.js', 'audit', auditPath, '--sign-key', keygenOut.privateKeyPath, '--attestation-out', auditAtt],
      { encoding: 'utf8' },
    );
    const verifyAudit = JSON.parse(
      execFileSync(
        'node',
        ['bin/answerable.js', 'verify', auditPath, '--attestation', auditAtt, '--pub-key', keygenOut.publicKeyPath, '--json'],
        { encoding: 'utf8' },
      ),
    ) as { valid: boolean };
    assert.equal(verifyAudit.valid, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
