import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseClusterConfig, secretFingerprint } from './config.js';
import * as cluster from './index.js';

const SECRET = 'x'.repeat(32);

interface TestCertFixtures {
  dir: string;
  caPath: string;
  otherCaPath: string;
  mixedCaPath: string;
  expiredCaPath: string;
  expiredCaLeafPath: string;
  nonCaCertPath: string;
  nonCaLeafPath: string;
  certPath: string;
  keyPath: string;
  otherKeyPath: string;
  chainBundlePath: string;
  chainLeafKeyPath: string;
  noClientAuthCertPath: string;
  expiredCertPath: string;
}

function generateCertFixtures(): TestCertFixtures {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'folio-mtls-cfg-'));
  const openssl = (args: string[]) => execFileSync('openssl', args, { stdio: 'pipe' });

  const makeCaDb = (name: string, caCert: string, caKey: string, extBody: string): string => {
    const dbDir = path.join(dir, `cadb-${name}`);
    mkdirSync(dbDir, { recursive: true });
    writeFileSync(path.join(dbDir, 'index.txt'), '');
    writeFileSync(path.join(dbDir, 'serial'), '1000\n');
    const conf = path.join(dir, `ca-${name}.cnf`);
    writeFileSync(
      conf,
      [
        '[ca]',
        'default_ca = test_ca',
        '[test_ca]',
        `dir = ${dbDir}`,
        'database = $dir/index.txt',
        'serial = $dir/serial',
        `new_certs_dir = ${dbDir}`,
        `certificate = ${caCert}`,
        `private_key = ${caKey}`,
        'default_md = sha256',
        'policy = policy_any',
        'x509_extensions = ext_section',
        '[policy_any]',
        'commonName = supplied',
        '[ext_section]',
        extBody,
      ].join('\n'),
    );
    return conf;
  };

  // Root CA (valid now, CA:TRUE)
  const caKey = path.join(dir, 'ca.key');
  const caPath = path.join(dir, 'ca.crt');
  openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', caKey, '-out', caPath, '-days', '10', '-subj', '/CN=Folio Test Root CA']);

  // Second unrelated Root CA (valid now, CA:TRUE)
  const otherCaKey = path.join(dir, 'other-ca.key');
  const otherCaPath = path.join(dir, 'other-ca.crt');
  openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', otherCaKey, '-out', otherCaPath, '-days', '10', '-subj', '/CN=Other Test CA']);

  // Direct leaf signed by Root CA (serverAuth + clientAuth)
  const keyPath = path.join(dir, 'leaf.key');
  const csrPath = path.join(dir, 'leaf.csr');
  const certPath = path.join(dir, 'leaf.crt');
  const extLeafBoth = path.join(dir, 'ext-both.cnf');
  writeFileSync(extLeafBoth, 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n');
  openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', keyPath, '-out', csrPath, '-subj', '/CN=pod-1.example.com']);
  openssl(['x509', '-req', '-in', csrPath, '-CA', caPath, '-CAkey', caKey, '-CAcreateserial', '-out', certPath, '-days', '10', '-extfile', extLeafBoth]);

  // Mismatched private key
  const otherKeyPath = path.join(dir, 'other.key');
  openssl(['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', otherKeyPath]);

  // Leaf missing clientAuth EKU
  const noClientAuthCertPath = path.join(dir, 'no-client-auth.crt');
  const extServerOnly = path.join(dir, 'ext-server.cnf');
  writeFileSync(extServerOnly, 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n');
  openssl(['x509', '-req', '-in', csrPath, '-CA', caPath, '-CAkey', caKey, '-CAcreateserial', '-out', noClientAuthCertPath, '-days', '10', '-extfile', extServerOnly]);

  // Expired leaf signed by valid Root CA
  const validCaConf = makeCaDb('valid', caPath, caKey, 'basicConstraints = CA:FALSE\nextendedKeyUsage = serverAuth, clientAuth');
  const expiredCertPath = path.join(dir, 'expired.crt');
  openssl(['ca', '-batch', '-config', validCaConf, '-startdate', '20200101000000Z', '-enddate', '20200102000000Z', '-in', csrPath, '-out', expiredCertPath]);

  // Valid intermediate CA signed by Root CA + leaf signed by intermediate CA (bundle: [leaf, intermediate])
  const interKey = path.join(dir, 'inter.key');
  const interCsr = path.join(dir, 'inter.csr');
  const interCert = path.join(dir, 'inter.crt');
  const extInter = path.join(dir, 'ext-inter.cnf');
  writeFileSync(extInter, 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n');
  openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', interKey, '-out', interCsr, '-subj', '/CN=Folio Test Intermediate CA']);
  openssl(['x509', '-req', '-in', interCsr, '-CA', caPath, '-CAkey', caKey, '-CAcreateserial', '-out', interCert, '-days', '10', '-extfile', extInter]);

  const chainLeafKeyPath = path.join(dir, 'chain-leaf.key');
  const chainLeafCsr = path.join(dir, 'chain-leaf.csr');
  const chainLeafCert = path.join(dir, 'chain-leaf.crt');
  openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', chainLeafKeyPath, '-out', chainLeafCsr, '-subj', '/CN=pod-2.example.com']);
  openssl(['x509', '-req', '-in', chainLeafCsr, '-CA', interCert, '-CAkey', interKey, '-CAcreateserial', '-out', chainLeafCert, '-days', '10', '-extfile', extLeafBoth]);
  const chainBundlePath = path.join(dir, 'chain-bundle.crt');
  writeFileSync(chainBundlePath, `${readFileSync(chainLeafCert, 'utf8')}\n${readFileSync(interCert, 'utf8')}`);

  // Expired CA (CA:TRUE, expired in 2020) signing a currently valid leaf
  const expCaKey = path.join(dir, 'exp-ca.key');
  const expCaCsr = path.join(dir, 'exp-ca.csr');
  const expCaSeed = path.join(dir, 'exp-ca-seed.crt');
  openssl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', expCaKey, '-out', expCaCsr, '-subj', '/CN=Expired Test CA']);
  openssl(['req', '-x509', '-key', expCaKey, '-in', expCaCsr, '-out', expCaSeed, '-days', '1']);
  const expCaSelfConf = makeCaDb('exp-self', expCaSeed, expCaKey, 'basicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign');
  const expiredCaPath = path.join(dir, 'expired-ca.crt');
  openssl(['ca', '-batch', '-config', expCaSelfConf, '-startdate', '20200101000000Z', '-enddate', '20200102000000Z', '-in', expCaCsr, '-out', expiredCaPath]);
  const expiredCaLeafPath = path.join(dir, 'expired-ca-leaf.crt');
  openssl(['x509', '-req', '-in', csrPath, '-CA', expiredCaPath, '-CAkey', expCaKey, '-CAcreateserial', '-out', expiredCaLeafPath, '-days', '10', '-extfile', extLeafBoth]);

  // Mixed CA bundle: expired CA alongside valid Root CA
  const mixedCaPath = path.join(dir, 'mixed-ca.crt');
  writeFileSync(mixedCaPath, `${readFileSync(expiredCaPath, 'utf8')}\n${readFileSync(caPath, 'utf8')}`);

  // Non-CA certificate (CA:FALSE) used as a fake trust anchor signing a leaf
  const nonCaKey = path.join(dir, 'non-ca.key');
  const nonCaCertPath = path.join(dir, 'non-ca.crt');
  const extNonCa = path.join(dir, 'ext-non-ca.cnf');
  writeFileSync(extNonCa, '[v3]\nbasicConstraints=critical,CA:FALSE\n');
  openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', nonCaKey, '-out', nonCaCertPath, '-days', '10', '-subj', '/CN=Not A CA', '-config', extNonCa, '-extensions', 'v3']);
  const nonCaLeafPath = path.join(dir, 'non-ca-leaf.crt');
  openssl(['x509', '-req', '-in', csrPath, '-CA', nonCaCertPath, '-CAkey', nonCaKey, '-CAcreateserial', '-out', nonCaLeafPath, '-days', '10', '-extfile', extLeafBoth]);

  return {
    dir,
    caPath,
    otherCaPath,
    mixedCaPath,
    expiredCaPath,
    expiredCaLeafPath,
    nonCaCertPath,
    nonCaLeafPath,
    certPath,
    keyPath,
    otherKeyPath,
    chainBundlePath,
    chainLeafKeyPath,
    noClientAuthCertPath,
    expiredCertPath,
  };
}

let certs: TestCertFixtures;

beforeAll(() => {
  certs = generateCertFixtures();
});

afterAll(() => {
  if (certs?.dir) rmSync(certs.dir, { recursive: true, force: true });
});

function validActiveActiveEnv(overrides: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    FOLIO_CLUSTER_MODE: 'active-active',
    FOLIO_SECRET: SECRET,
    PUBLIC_URL: 'https://folio.example.com',
    TRUST_PROXY: '10.0.0.1, 172.16.0.0/12',
    FOLIO_CLUSTER_ADVERTISE_ADDR: '10.20.30.40:4872',
    FOLIO_CLUSTER_MTLS_CA: certs.caPath,
    FOLIO_CLUSTER_MTLS_CERT: certs.certPath,
    FOLIO_CLUSTER_MTLS_KEY: certs.keyPath,
    ...overrides,
  };
}

describe('parseClusterConfig', () => {
  it('AC1: defaults to off and requires no secret', () => {
    const c = parseClusterConfig({});
    expect(c.mode).toBe('off');
    expect(c.secretFingerprint).toBeNull();
    expect(c).toMatchObject({
      leaseTtlMs: 10_000,
      renewIntervalMs: 3_000,
      leaseMarginMs: 1_500,
      handoverTimeoutMs: 25_000,
      mountCheck: 'enforce',
      internalPort: 4872,
      internalBind: '0.0.0.0',
      advertiseAddr: null,
      mtls: null,
      publicUrl: null,
      trustProxyCidrs: [],
      internalAllowlist: [],
      allowGitSsh: false,
      trustOperatorProxyDns: false,
      pdfMaxConcurrent: 2,
    });
    expect(c.codeVersion).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('010-AC11: ignores unused cluster settings in single-instance mode', () => {
    expect(
      parseClusterConfig({
        FOLIO_CLUSTER_MODE: 'off',
        FOLIO_CLUSTER_LEASE_TTL_MS: 'oops',
        FOLIO_CLUSTER_MOUNT_CHECK: 'invalid',
        EXPORT_ALLOW_REMOTE_ASSETS: '1',
      }),
    ).toEqual(parseClusterConfig({}));
  });

  it('AC2 / 010-AC11: mode is case-insensitive and invalid modes fail fast', () => {
    expect(parseClusterConfig({ FOLIO_CLUSTER_MODE: 'Hot-Standby', FOLIO_SECRET: SECRET }).mode).toBe('hot-standby');
    expect(parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MODE: 'Active-Active' })).mode).toBe('active-active');
    expect(() => parseClusterConfig({ FOLIO_CLUSTER_MODE: 'invalid-mode' })).toThrow(/FOLIO_CLUSTER_MODE/);
  });

  it('AC2 / 010-AC3: a secret shorter than 32 bytes is refused in hot-standby and active-active only', () => {
    expect(() => parseClusterConfig({ FOLIO_CLUSTER_MODE: 'hot-standby', FOLIO_SECRET: 'short' })).toThrow(/FOLIO_SECRET/);
    expect(() => parseClusterConfig({ FOLIO_CLUSTER_MODE: 'hot-standby' })).toThrow(/FOLIO_SECRET/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_SECRET: 'short' }))).toThrow(/FOLIO_SECRET/);
    expect(parseClusterConfig({ FOLIO_SECRET: 'short' }).mode).toBe('off');
    // 11 three-byte characters are 33 bytes: the limit counts bytes, not characters.
    expect(parseClusterConfig({ FOLIO_CLUSTER_MODE: 'hot-standby', FOLIO_SECRET: '€'.repeat(11) }).secretFingerprint).toHaveLength(64);
  });

  it('AC2: lease bounds are enforced', () => {
    const base = { FOLIO_CLUSTER_MODE: 'hot-standby', FOLIO_SECRET: SECRET };
    expect(() => parseClusterConfig({ ...base, FOLIO_CLUSTER_LEASE_TTL_MS: '2999' })).toThrow(/LEASE_TTL/);
    expect(() => parseClusterConfig({ ...base, FOLIO_CLUSTER_LEASE_TTL_MS: '10000', FOLIO_CLUSTER_RENEW_INTERVAL_MS: '5001' })).toThrow(/RENEW_INTERVAL/);
    expect(() => parseClusterConfig({ ...base, FOLIO_CLUSTER_LEASE_TTL_MS: '10000', FOLIO_CLUSTER_RENEW_INTERVAL_MS: '3000', FOLIO_CLUSTER_LEASE_MARGIN_MS: '6751' })).toThrow(/LEASE_MARGIN/);
    expect(() => parseClusterConfig({ ...base, FOLIO_CLUSTER_LEASE_MARGIN_MS: '249' })).toThrow(/LEASE_MARGIN/);
    expect(() => parseClusterConfig({ ...base, FOLIO_CLUSTER_HANDOVER_TIMEOUT_MS: '1.5' })).toThrow(/HANDOVER/);
    expect(() => parseClusterConfig({ ...base, FOLIO_CLUSTER_MOUNT_CHECK: 'maybe' })).toThrow(/MOUNT_CHECK/);
    expect(parseClusterConfig({ ...base, FOLIO_CLUSTER_LEASE_TTL_MS: '3000', FOLIO_CLUSTER_RENEW_INTERVAL_MS: '1000', FOLIO_CLUSTER_LEASE_MARGIN_MS: '1750' }).leaseMarginMs).toBe(1750);
  });

  it('AC2: the fingerprint is an HKDF key id, stable and distinct from a plain hash', async () => {
    const { createHash } = await import('node:crypto');
    expect(secretFingerprint(SECRET)).toBe(secretFingerprint(SECRET));
    expect(secretFingerprint(SECRET)).not.toBe(secretFingerprint(`${SECRET}y`));
    expect(secretFingerprint(SECRET)).not.toBe(createHash('sha256').update(SECRET).digest('hex'));
    expect(parseClusterConfig({ FOLIO_CLUSTER_MODE: 'hot-standby', FOLIO_SECRET: SECRET, FOLIO_CLUSTER_VERSION: '9.9.9' }).codeVersion).toBe('9.9.9');
  });

  it('010-AC3: EXPORT_ALLOW_REMOTE_ASSETS is refused for truthy values in both hot-standby and active-active', () => {
    for (const v of ['1', 'true', 'yes', 'on', 'TRUE']) {
      expect(() => parseClusterConfig({ FOLIO_CLUSTER_MODE: 'hot-standby', FOLIO_SECRET: SECRET, EXPORT_ALLOW_REMOTE_ASSETS: v })).toThrow(/EXPORT_ALLOW_REMOTE_ASSETS/);
      expect(() => parseClusterConfig(validActiveActiveEnv({ EXPORT_ALLOW_REMOTE_ASSETS: v }))).toThrow(/EXPORT_ALLOW_REMOTE_ASSETS/);
    }
    expect(parseClusterConfig({ FOLIO_CLUSTER_MODE: 'hot-standby', FOLIO_SECRET: SECRET, EXPORT_ALLOW_REMOTE_ASSETS: '0' }).mode).toBe('hot-standby');
  });

  it('010-AC3: active-active parses all Stage 3 settings and rejects internalPort === public PORT', () => {
    const c = parseClusterConfig(
      validActiveActiveEnv({
        FOLIO_CLUSTER_INTERNAL_PORT: '4880',
        FOLIO_CLUSTER_INTERNAL_BIND: '10.20.30.40',
        FOLIO_CLUSTER_INTERNAL_ALLOWLIST: ' 10.0.0.0/8 , git.acme.example ',
        FOLIO_CLUSTER_ALLOW_GIT_SSH: '1',
        FOLIO_CLUSTER_TRUST_OPERATOR_PROXY_DNS: '1',
        FOLIO_CLUSTER_PDF_MAX_CONCURRENT: '4',
      }),
    );
    expect(c).toMatchObject({
      mode: 'active-active',
      internalPort: 4880,
      internalBind: '10.20.30.40',
      advertiseAddr: '10.20.30.40:4872',
      publicUrl: 'https://folio.example.com',
      trustProxyCidrs: ['10.0.0.1', '172.16.0.0/12'],
      internalAllowlist: ['10.0.0.0/8', 'git.acme.example'],
      allowGitSsh: true,
      trustOperatorProxyDns: true,
      pdfMaxConcurrent: 4,
    });
    expect(c.mtls).toEqual({ caPath: certs.caPath, certPath: certs.certPath, keyPath: certs.keyPath });

    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_INTERNAL_PORT: '4870' }))).toThrow(/PORT/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ PORT: '4872' }))).toThrow(/PORT/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_PDF_MAX_CONCURRENT: '33' }))).toThrow(/PDF_MAX_CONCURRENT/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_PDF_MAX_CONCURRENT: '0' }))).toThrow(/PDF_MAX_CONCURRENT/);
  });

  it('010-AC3: active-active validates advertiseAddr format, RFC 1123 hostnames, unspecified, and loopback policy', () => {
    for (const bad of ['', '10.0.0.1', '2001:db8::1:4872', 'foo..bar:4872', '-bad.example.com:4872', '127.1:4872', '2130706433:4872', '0177.0.0.1:4872', '0x7f000001:4872']) {
      expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_ADVERTISE_ADDR: bad })), `ADVERTISE_ADDR=${bad}`).toThrow(/ADVERTISE_ADDR/);
    }
    // Unspecified addresses are never valid peer targets, even with FOLIO_CLUSTER_ALLOW_LOOPBACK_ADDR=1.
    for (const unspec of ['0.0.0.0:4872', '[::]:4872', '[::ffff:0.0.0.0]:4872']) {
      expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_ADVERTISE_ADDR: unspec, FOLIO_CLUSTER_ALLOW_LOOPBACK_ADDR: '1' })), `ADVERTISE_ADDR=${unspec}`).toThrow(/unspecified/);
    }
    for (const lo of ['127.0.0.1:4872', 'localhost:4872', '[::1]:4872', '[::ffff:127.0.0.1]:4872']) {
      expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_ADVERTISE_ADDR: lo })), `ADVERTISE_ADDR=${lo}`).toThrow(/loopback/);
    }

    expect(parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_ADVERTISE_ADDR: 'pod-1.example.com:4872' })).advertiseAddr).toBe('pod-1.example.com:4872');
    expect(parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_ADVERTISE_ADDR: '[fd00::10]:4872' })).advertiseAddr).toBe('[fd00::10]:4872');
    expect(
      parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_ADVERTISE_ADDR: '127.0.0.1:4872', FOLIO_CLUSTER_ALLOW_LOOPBACK_ADDR: '1' })).advertiseAddr,
    ).toBe('127.0.0.1:4872');
  });

  it('010-AC3: active-active enforces strict PUBLIC_URL and explicit IP/CIDR TRUST_PROXY rejecting /0 (Req #8)', () => {
    expect(() => parseClusterConfig(validActiveActiveEnv({ PUBLIC_URL: '' }))).toThrow(/PUBLIC_URL/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ PUBLIC_URL: 'ftp://folio.example.com' }))).toThrow(/PUBLIC_URL/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ PUBLIC_URL: 'not-a-url' }))).toThrow(/PUBLIC_URL/);

    for (const bad of [
      '',
      'false',
      '0',
      'no',
      'off',
      'true',
      'yes',
      'on',
      '1',
      '2',
      'loopback',
      'linklocal',
      'uniquelocal',
      '10.0.0.1, loopback',
      '0.0.0.0/0',
      '::/0',
      '10.0.0.1/33',
      'fd00::/129',
      'proxy.example.com',
    ]) {
      expect(() => parseClusterConfig(validActiveActiveEnv({ TRUST_PROXY: bad })), `TRUST_PROXY=${bad}`).toThrow(/TRUST_PROXY/);
    }
    expect(parseClusterConfig(validActiveActiveEnv({ TRUST_PROXY: '10.0.0.1, 10.0.0.0/1, fd00::/8, 2001:db8::1/128' })).trustProxyCidrs).toEqual([
      '10.0.0.1',
      '10.0.0.0/1',
      'fd00::/8',
      '2001:db8::1/128',
    ]);
  });

  it('010-AC3: active-active validates mTLS PEM readability, validity, EKU, key match, CA flag, expired CA, and intermediate chains (Req #1, #5)', () => {
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CA: '' }))).toThrow(/MTLS_CA/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CERT: '' }))).toThrow(/MTLS_CERT/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_KEY: '' }))).toThrow(/MTLS_KEY/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CERT: path.join(certs.dir, 'missing.crt') }))).toThrow(/MTLS_CERT/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CERT: certs.expiredCertPath }))).toThrow(/not valid at the current time/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CERT: certs.noClientAuthCertPath }))).toThrow(/serverAuth and clientAuth/);
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_KEY: certs.otherKeyPath }))).toThrow(/does not match/);
    // Untrusted CA rejected
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CA: certs.otherCaPath }))).toThrow(/could not be verified/);
    // Expired CA rejected even when leaf itself is valid now
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CA: certs.expiredCaPath, FOLIO_CLUSTER_MTLS_CERT: certs.expiredCaLeafPath }))).toThrow(/could not be verified/);
    // Non-CA certificate in ca.crt rejected even if signature verifies
    expect(() => parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CA: certs.nonCaCertPath, FOLIO_CLUSTER_MTLS_CERT: certs.nonCaLeafPath }))).toThrow(/could not be verified/);

    // Valid root -> intermediate -> leaf PEM bundle accepted
    expect(
      parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CERT: certs.chainBundlePath, FOLIO_CLUSTER_MTLS_KEY: certs.chainLeafKeyPath })).mtls?.certPath,
    ).toBe(certs.chainBundlePath);
    // Mixed ca.crt containing an expired old CA alongside a currently valid CA succeeds
    expect(parseClusterConfig(validActiveActiveEnv({ FOLIO_CLUSTER_MTLS_CA: certs.mixedCaPath })).mtls?.caPath).toBe(certs.mixedCaPath);
  });

  it('010-AC1 / 010-AC11: cluster facade separates pod lease and per-space lease cleanly', () => {
    try {
      cluster.configureCluster(parseClusterConfig(validActiveActiveEnv()));
      expect(cluster.isClusterMode()).toBe(true);
      const podLease = { podId: 'pod-a', term: 1n, generation: 10 };
      const spaceLease = { podId: 'pod-a', term: 5n, generation: 99 };
      cluster.setClusterRuntime({
        state: 'ready',
        podId: 'pod-a',
        isServing: () => true,
        getHeldLease: () => podLease,
        getHeldPodLease: () => podLease,
        getHeldSpaceLease: (space) => (space === 'docs' ? spaceLease : null),
        fencePod: () => {},
      });

      expect(cluster.currentPodId()).toBe('pod-a');
      expect(cluster.getHeldPodLease()).toEqual(podLease);
      expect(cluster.getHeldLease()).toEqual(podLease);
      expect(cluster.getHeldLease('docs')).toEqual(spaceLease);
      expect(cluster.getHeldLease('other')).toBeNull();

      // Pod-level boundGeneration checks pod lease without breaking per-space lease generation.
      cluster.withLeaseGeneration(10, () => {
        expect(cluster.getHeldPodLease()).toEqual(podLease);
        expect(cluster.getHeldLease('docs')).toEqual(spaceLease);
      });
      cluster.withLeaseGeneration(11, () => {
        expect(cluster.getHeldPodLease()).toBeNull();
        expect(cluster.getHeldLease()).toBeNull();
        expect(cluster.getHeldLease('docs')).toEqual(spaceLease);
      });
    } finally {
      cluster.setClusterRuntime(null);
      cluster.configureCluster(null);
    }
  });
});
