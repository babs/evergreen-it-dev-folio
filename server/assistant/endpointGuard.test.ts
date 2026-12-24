import { afterEach, describe, expect, it } from 'vitest';
import { configureCluster } from '../cluster/index.js';
import type { ClusterConfig } from '../cluster/config.js';
import { assertAllowedEndpoint, EndpointGuardError, isMetadataAddress, validateBaseUrl } from './endpointGuard.js';

const resolveTo = (...addresses: string[]) => async () => addresses;

describe('validateBaseUrl', () => {
  it('normalises: no query, no hash, no trailing slash', () => {
    expect(validateBaseUrl(' https://api.example.com/v1/?x=1#top ', 'user')).toBe('https://api.example.com/v1');
  });

  it('refuses userinfo and non-http schemes', () => {
    expect(() => validateBaseUrl('https://user:pw@api.example.com/v1', 'instance')).toThrow(EndpointGuardError);
    expect(() => validateBaseUrl('ftp://api.example.com', 'instance')).toThrow(EndpointGuardError);
    expect(() => validateBaseUrl('not a url', 'instance')).toThrow(EndpointGuardError);
  });

  it('lets an instance admin and the environment use http, localhost and the LAN', () => {
    for (const scope of ['instance', 'environment'] as const) {
      expect(validateBaseUrl('http://localhost:11434/v1', scope)).toBe('http://localhost:11434/v1');
      expect(validateBaseUrl('http://192.168.1.20:8000/v1', scope)).toBe('http://192.168.1.20:8000/v1');
      expect(validateBaseUrl('http://[::1]:1234/v1', scope)).toBe('http://[::1]:1234/v1');
    }
  });

  it('lets a space admin and a member use only public https URLs', () => {
    for (const scope of ['space', 'user'] as const) {
      expect(() => validateBaseUrl('http://api.example.com/v1', scope)).toThrow(/public https/);
      expect(() => validateBaseUrl('https://localhost:11434/v1', scope)).toThrow(/public https/);
      expect(() => validateBaseUrl('https://app.localhost/v1', scope)).toThrow(/public https/);
      expect(() => validateBaseUrl('https://10.0.0.5/v1', scope)).toThrow(/public https/);
      expect(() => validateBaseUrl('https://[fd12::1]/v1', scope)).toThrow(/public https/);
      expect(validateBaseUrl('https://8.8.8.8/v1', scope)).toBe('https://8.8.8.8/v1');
    }
  });

  it('refuses cloud metadata for everyone', () => {
    for (const scope of ['user', 'space', 'instance', 'environment'] as const) {
      for (const url of [
        'http://169.254.169.254/latest/meta-data',
        'https://169.254.0.1/v1',
        'http://100.100.100.200/',
        'http://metadata.google.internal/computeMetadata/v1',
        'http://[fd00:ec2::254]/',
        'http://[fe80::1]/',
        'http://[::ffff:169.254.169.254]/',
        'http://[::ffff:a9fe:a9fe]/',
      ]) {
        expect(() => validateBaseUrl(url, scope), `${scope} ${url}`).toThrow(/metadata/);
      }
    }
  });
});

describe('isMetadataAddress', () => {
  it('knows the link-local and metadata ranges and nothing else', () => {
    expect(isMetadataAddress('169.254.169.254')).toBe(true);
    expect(isMetadataAddress('::ffff:169.254.1.1')).toBe(true);
    expect(isMetadataAddress('10.0.0.1')).toBe(false);
    expect(isMetadataAddress('127.0.0.1')).toBe(false);
    expect(isMetadataAddress('8.8.8.8')).toBe(false);
  });
});

describe('assertAllowedEndpoint', () => {
  it('checks every resolved address: a name that leads to metadata is refused for everyone', async () => {
    for (const scope of ['user', 'space', 'instance', 'environment'] as const) {
      await expect(assertAllowedEndpoint('https://rebind.example.com/v1', scope, resolveTo('93.184.216.34', '169.254.169.254'))).rejects.toThrow(/metadata/);
    }
  });

  it('refuses a name that resolves to a private address for a member or space admin, allows it for an instance admin', async () => {
    await expect(assertAllowedEndpoint('https://intranet.example.com/v1', 'user', resolveTo('10.0.0.8'))).rejects.toThrow(/public https/);
    await expect(assertAllowedEndpoint('https://intranet.example.com/v1', 'space', resolveTo('127.0.0.1'))).rejects.toThrow(/public https/);
    await expect(assertAllowedEndpoint('https://intranet.example.com/v1', 'instance', resolveTo('10.0.0.8'))).resolves.toBe('https://intranet.example.com/v1');
  });

  it('allows a public name and fails closed on a name that does not resolve, except for the trusted scopes', async () => {
    await expect(assertAllowedEndpoint('https://api.example.com/v1/', 'user', resolveTo('93.184.216.34'))).resolves.toBe('https://api.example.com/v1');
    const failing = async (): Promise<string[]> => { throw new Error('ENOTFOUND'); };
    await expect(assertAllowedEndpoint('https://nope.example.com/v1', 'user', failing)).rejects.toThrow(/resolved/);
    await expect(assertAllowedEndpoint('https://nope.example.com/v1', 'instance', failing)).resolves.toBe('https://nope.example.com/v1');
  });
});

describe('cluster mode SSRF enforcement (010-AC3)', () => {
  const clusterCfg = (internalAllowlist: string[] = []): ClusterConfig => ({
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 25_000,
    mountCheck: 'off',
    codeVersion: '0.0.0-test',
    secretFingerprint: 'c'.repeat(64),
    internalPort: 4872,
    internalBind: '0.0.0.0',
    advertiseAddr: '10.0.0.1:4872',
    mtls: null,
    publicUrl: 'https://folio.example.com',
    trustProxyCidrs: ['10.0.0.0/8'],
    internalAllowlist,
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
  });

  afterEach(() => {
    configureCluster(null);
  });

  it('blocks the cluster internal port and non-allowlisted private targets even on instance and environment scopes', async () => {
    configureCluster(clusterCfg(['10.0.0.0/8', 'llm.internal.acme.example']));

    for (const scope of ['instance', 'environment'] as const) {
      // Unconditional internal port block even when allowlisted.
      expect(() => validateBaseUrl('http://127.0.0.1:4872/v1', scope)).toThrow(/internal port/);
      expect(() => validateBaseUrl('http://10.0.0.5:4872/v1', scope)).toThrow(/internal port/);
      await expect(assertAllowedEndpoint('http://llm.internal.acme.example:4872/v1', scope, resolveTo('10.0.0.5'))).rejects.toThrow(/internal port/);

      // Non-allowlisted private IP blocked in cluster mode.
      expect(() => validateBaseUrl('http://192.168.1.20:8000/v1', scope)).toThrow(EndpointGuardError);

      // Allowlisted private target on non-internal port allowed.
      expect(validateBaseUrl('http://10.0.0.5:8000/v1', scope)).toBe('http://10.0.0.5:8000/v1');
      await expect(assertAllowedEndpoint('http://llm.internal.acme.example:8000/v1', scope, resolveTo('192.168.5.10'))).resolves.toBe(
        'http://llm.internal.acme.example:8000/v1',
      );
    }

    // Space/user scopes remain strictly public HTTPS only, ignoring FOLIO_CLUSTER_INTERNAL_ALLOWLIST.
    await expect(assertAllowedEndpoint('https://llm.internal.acme.example/v1', 'space', resolveTo('10.0.0.5'))).rejects.toThrow(/public https/);
  });
});
