import { execFile, execFileSync } from 'node:child_process';
import { getEventListeners } from 'node:events';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import type { TLSSocket } from 'node:tls';
import type { AddressInfo } from 'node:net';
import { promisify } from 'node:util';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { configureCluster } from '../cluster/index.js';
import type { ClusterConfig } from '../cluster/config.js';
import { openOperatorConnectTunnel } from './gitLoopbackProxy.js';
import {
  assertAllowedIp,
  assertAllowedUrl,
  createSsrfGuardedFetch,
  isAllowlistedHostOrIp,
  isIpInCidr,
  isMetadataAddress,
  isMetadataHostname,
  isPublicAddress,
  SsrfGuardError,
} from './ssrfGuard.js';

type SsrfLookup = () => Promise<Array<{ address: string; family: number }>>;

function fakeClusterConfig(overrides: Partial<ClusterConfig> = {}): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 25_000,
    mountCheck: 'off',
    codeVersion: '0.0.0-test',
    secretFingerprint: 'a'.repeat(64),
    internalPort: 4872,
    internalBind: '0.0.0.0',
    advertiseAddr: '10.0.0.1:4872',
    mtls: null,
    publicUrl: 'https://folio.example.com',
    trustProxyCidrs: ['10.0.0.0/8'],
    internalAllowlist: [],
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
    ...overrides,
  };
}

describe('server/net/ssrfGuard (010-AC3)', () => {
  const savedAllowlist = process.env.FOLIO_CLUSTER_INTERNAL_ALLOWLIST;
  const savedInternalPort = process.env.FOLIO_CLUSTER_INTERNAL_PORT;

  afterEach(() => {
    configureCluster(null);
    if (savedAllowlist === undefined) delete process.env.FOLIO_CLUSTER_INTERNAL_ALLOWLIST;
    else process.env.FOLIO_CLUSTER_INTERNAL_ALLOWLIST = savedAllowlist;
    if (savedInternalPort === undefined) delete process.env.FOLIO_CLUSTER_INTERNAL_PORT;
    else process.env.FOLIO_CLUSTER_INTERNAL_PORT = savedInternalPort;
  });

  it('unconditionally detects cloud metadata and link-local addresses and hostnames', () => {
    for (const addr of [
      '169.254.169.254',
      '169.254.0.1',
      '100.100.100.200',
      'fe80::1',
      'fe80::1%eth0',
      'febf::abcd',
      'fd00:ec2::254',
      'fd00:0ec2:0:0:0:0:0:0254',
      '::ffff:169.254.169.254',
      '::ffff:a9fe:a9fe',
      '0:0:0:0:0:ffff:169.254.169.254',
      '::ffff:100.100.100.200',
      '64:ff9b::169.254.169.254',
    ]) {
      expect(isMetadataAddress(addr), addr).toBe(true);
      expect(() => assertAllowedIp(addr, { allowPrivate: true, allowlistEntries: ['0.0.0.0/0', '::/0'] }), addr).toThrow(SsrfGuardError);
    }

    for (const host of ['metadata.google.internal', 'metadata.google.internal.', 'METADATA', 'instance-data', 'instance-data.ec2.internal']) {
      expect(isMetadataHostname(host), host).toBe(true);
    }

    expect(isMetadataAddress('10.0.0.1')).toBe(false);
    expect(isMetadataAddress('127.0.0.1')).toBe(false);
    expect(isMetadataAddress('93.184.216.34')).toBe(false);
    expect(isPublicAddress('93.184.216.34')).toBe(true);
    expect(isPublicAddress('2606:4700:4700::1111')).toBe(true);
    expect(isPublicAddress('2001:4860:4860::8888')).toBe(true);
    expect(isPublicAddress('::ffff:10.0.0.1')).toBe(false);
    expect(isPublicAddress('::1')).toBe(false);
    expect(isPublicAddress('fd12::1')).toBe(false);
  });

  it('blocks special and IPv4-translation IPv6 prefixes in isPublicAddress and detects embedded metadata in isMetadataAddress (010-AC3)', () => {
    for (const special of [
      '64:ff9b:1::1',
      '64:ff9b:1::10.0.0.1',
      '::10.0.0.1',
      '::8.8.8.8',
      '::ffff:0:10.0.0.1',
      '::ffff:0:8.8.8.8',
      'fec0::1',
      'feff::1',
      '2002:0808:0808::1',
      '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
    ]) {
      expect(isPublicAddress(special), special).toBe(false);
      expect(() => assertAllowedIp(special, { allowlist: false }), special).toThrow(SsrfGuardError);
    }

    for (const metaV6 of [
      '64:ff9b:1::169.254.169.254',
      '64:ff9b:1::100.100.100.200',
      '::ffff:0:169.254.169.254',
      '::ffff:0:a9fe:a9fe',
      '::169.254.169.254',
      '::100.100.100.200',
    ]) {
      expect(isMetadataAddress(metaV6), metaV6).toBe(true);
      expect(() => assertAllowedIp(metaV6, { allowPrivate: true, allowlistEntries: ['::/0'] }), metaV6).toThrow(/metadata/);
    }
  });

  it('matches IPv4, IPv6, exact IP, and IPv4-mapped CIDRs accurately', () => {
    expect(isIpInCidr('10.42.1.5', '10.0.0.0/8')).toBe(true);
    expect(isIpInCidr('11.0.0.1', '10.0.0.0/8')).toBe(false);
    expect(isIpInCidr('::ffff:10.42.1.5', '10.0.0.0/8')).toBe(true);
    expect(isIpInCidr('192.168.10.4', '192.168.10.4')).toBe(true);
    expect(isIpInCidr('fd12:3456::99', 'fd12:3456::/32')).toBe(true);
    expect(isIpInCidr('fd99::1', 'fd12:3456::/32')).toBe(false);
    expect(isIpInCidr('not-an-ip', '10.0.0.0/8')).toBe(false);
    expect(isIpInCidr('10.0.0.1', '10.0.0.0/99')).toBe(false);

    const allowlist = ['10.20.0.0/16', 'fd12::/16', 'git.internal.acme.example'];
    expect(isAllowlistedHostOrIp('10.20.3.4', allowlist)).toBe(true);
    expect(isAllowlistedHostOrIp('10.21.0.1', allowlist)).toBe(false);
    expect(isAllowlistedHostOrIp('fd12::5', allowlist)).toBe(true);
    expect(isAllowlistedHostOrIp('GIT.INTERNAL.ACME.EXAMPLE.', allowlist)).toBe(true);
    expect(isAllowlistedHostOrIp('sub.git.internal.acme.example', allowlist)).toBe(false);
  });

  it('enforces FOLIO_CLUSTER_INTERNAL_ALLOWLIST for private targets while strict public-only mode ignores it', async () => {
    configureCluster(fakeClusterConfig({ internalAllowlist: ['10.10.0.0/16', 'git.internal.acme.example'] }));

    // Allowlist-eligible: CIDR match & exact hostname match allowed; other private IPs refused.
    expect(() => assertAllowedIp('10.10.5.6', { allowlist: true, port: 443 })).not.toThrow();
    expect(() => assertAllowedIp('192.168.1.5', { allowlist: true, hostname: 'git.internal.acme.example', port: 443 })).not.toThrow();
    expect(() => assertAllowedIp('192.168.1.5', { allowlist: true, hostname: 'other.acme.example', port: 443 })).toThrow(SsrfGuardError);

    // Strict public-only (`allowlist: false`, the `user` and `space` assistant endpoints): refuses even allowlisted CIDRs/hosts.
    expect(() => assertAllowedIp('10.10.5.6', { allowlist: false, port: 443 })).toThrow(SsrfGuardError);
    expect(() => assertAllowedIp('192.168.1.5', { allowlist: false, hostname: 'git.internal.acme.example', port: 443 })).toThrow(SsrfGuardError);

    await expect(
      assertAllowedUrl('https://git.internal.acme.example/api', {
        allowlist: true,
        resolve: async () => [{ address: '172.16.0.10', family: 4 }],
      }),
    ).resolves.toMatchObject({ addresses: [{ address: '172.16.0.10', family: 4 }] });

    await expect(
      assertAllowedUrl('https://git.internal.acme.example/api', {
        allowlist: false,
        resolve: async () => [{ address: '172.16.0.10', family: 4 }],
      }),
    ).rejects.toThrow(SsrfGuardError);
  });

  it('unconditionally blocks the cluster internal port on loopback/private targets even with allowlist or allowPrivate', async () => {
    configureCluster(fakeClusterConfig({ internalPort: 4872, internalAllowlist: ['127.0.0.1', '10.0.0.0/8', 'peer.internal.acme.example'] }));

    // Loopback / RFC1918 / ULA on internal port 4872 must fail even with allowlist AND allowPrivate.
    expect(() => assertAllowedIp('127.0.0.1', { allowlist: true, allowPrivate: true, port: 4872 })).toThrow(/internal port/);
    expect(() => assertAllowedIp('10.0.0.9', { allowlist: true, allowPrivate: true, port: 4872 })).toThrow(/internal port/);
    expect(() => assertAllowedIp('::1', { allowlist: true, allowPrivate: true, port: 4872 })).toThrow(/internal port/);
    await expect(
      assertAllowedUrl('https://peer.internal.acme.example:4872/internal/rpc/mcp', {
        allowlist: true,
        allowPrivate: true,
        resolve: async () => [{ address: '10.0.0.9', family: 4 }],
      }),
    ).rejects.toThrow(/internal port/);

    // Same allowlisted target on a different port (e.g. 443 or 8443) is permitted.
    await expect(
      assertAllowedUrl('https://peer.internal.acme.example:8443/api', {
        allowlist: true,
        resolve: async () => [{ address: '10.0.0.9', family: 4 }],
      }),
    ).resolves.toMatchObject({ addresses: [{ address: '10.0.0.9', family: 4 }] });
  });

  describe('createSsrfGuardedFetch (real loopback server)', () => {
    let server: http.Server;
    let port: number;
    const seen: Array<{ url: string; host?: string; auth?: string; privateToken?: string; body: string }> = [];

    beforeAll(async () => {
      server = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          seen.push({
            url: req.url ?? '',
            host: req.headers.host,
            auth: req.headers.authorization,
            privateToken: req.headers['private-token'] as string | undefined,
            body,
          });
          if (req.url === '/redir-meta') {
            res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data' });
            return res.end();
          }
          if (req.url === '/redir-bad-loc') {
            res.writeHead(302, { location: 'http://[::1' });
            return res.end();
          }
          if (req.url === '/redir-same') {
            res.writeHead(302, { location: '/final' });
            return res.end();
          }
          if (req.url === '/redir-cross') {
            res.writeHead(302, { location: `http://other.acme.example:${port}/final` });
            return res.end();
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true, path: req.url, body }));
        });
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      port = (server.address() as AddressInfo).port;
    });

    afterAll(async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    });

    it('never reuses keep-alive sockets across SSRF policies or DNS rebinding (010-AC3)', async () => {
      seen.length = 0;
      const toLoopback = async () => [{ address: '127.0.0.1', family: 4 }];
      const permissive = createSsrfGuardedFetch({ allowPrivate: true, resolve: toLoopback });
      const strict = createSsrfGuardedFetch({ allowPrivate: false, allowlist: false, resolve: toLoopback });

      // First request succeeds and would populate globalAgent keep-alive pool if agent: false were absent.
      const res1 = await permissive(`http://reusable.acme.example:${port}/first`);
      expect(res1.status).toBe(200);
      await res1.text();

      // Immediate strict fetch to the exact same host:port must re-run lookup and refuse before connecting.
      await expect(strict(`http://reusable.acme.example:${port}/second`)).rejects.toThrow(SsrfGuardError);
      expect(seen.map((s) => s.url)).toEqual(['/first']);

      // DNS rebinding shape: first call resolves to allowlisted 127.0.0.1, second rebinds to metadata 169.254.169.254.
      let callCount = 0;
      const rebinding = createSsrfGuardedFetch({
        allowlist: true,
        allowlistEntries: ['127.0.0.1'],
        resolve: async () => {
          callCount += 1;
          return callCount === 1 ? [{ address: '127.0.0.1', family: 4 }] : [{ address: '169.254.169.254', family: 4 }];
        },
      });
      const r1 = await rebinding(`http://rebind-ka.acme.example:${port}/ok`);
      expect(r1.status).toBe(200);
      await r1.text();
      await expect(rebinding(`http://rebind-ka.acme.example:${port}/after-rebind`)).rejects.toThrow(/metadata/);
      expect(seen.map((s) => s.url)).toEqual(['/first', '/ok']);
    });

    it('blocks DNS rebinding/mixed answers before connecting, and supports Buffer/URLSearchParams bodies', async () => {
      seen.length = 0;
      const blockedFetch = createSsrfGuardedFetch({
        allowlist: false,
        resolve: async () => [
          { address: '93.184.216.34', family: 4 },
          { address: '127.0.0.1', family: 4 },
        ],
      });
      await expect(blockedFetch(`http://rebind.acme.example:${port}/secret`)).rejects.toThrow(SsrfGuardError);
      expect(seen).toEqual([]);

      const allowedFetch = createSsrfGuardedFetch({
        allowlist: true,
        allowlistEntries: ['127.0.0.1'],
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      });
      const res = await allowedFetch(`http://api.acme.example:${port}/token`, {
        method: 'POST',
        body: new URLSearchParams({ grant_type: 'authorization_code', code: 'abc' }),
      });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ ok: true, path: '/token', body: 'grant_type=authorization_code&code=abc' });
    });

    it('re-validates redirect hops and strips credentials on cross-origin redirect', async () => {
      seen.length = 0;
      const followFetch = createSsrfGuardedFetch({
        allowlist: true,
        allowlistEntries: ['127.0.0.1'],
        redirect: 'follow',
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      });

      // Redirect to metadata MUST be refused before connecting to metadata.
      await expect(followFetch(`http://start.acme.example:${port}/redir-meta`)).rejects.toThrow(/metadata/);

      // Same-origin redirect keeps auth headers.
      seen.length = 0;
      const sameRes = await followFetch(`http://start.acme.example:${port}/redir-same`, {
        headers: { authorization: 'Bearer keep-me' },
      });
      expect(sameRes.status).toBe(200);
      expect(seen[1]?.auth).toBe('Bearer keep-me');

      // Cross-origin redirect strips Authorization, PRIVATE-TOKEN, and explicit Host header.
      seen.length = 0;
      const crossRes = await followFetch(`http://start.acme.example:${port}/redir-cross`, {
        headers: { host: `start.acme.example:${port}`, authorization: 'Bearer secret', 'private-token': 'glpat-secret' },
      });
      expect(crossRes.status).toBe(200);
      expect(seen[1]?.auth).toBeUndefined();
      expect(seen[1]?.privateToken).toBeUndefined();
      expect(seen[1]?.host).toBe(`other.acme.example:${port}`);

      // Malformed redirect Location throws SsrfGuardError('invalid_url').
      let badLocErr: unknown;
      try {
        await followFetch(`http://start.acme.example:${port}/redir-bad-loc`);
      } catch (err) {
        badLocErr = err;
      }
      expect(badLocErr).toBeInstanceOf(SsrfGuardError);
      expect((badLocErr as SsrfGuardError).code).toBe('invalid_url');
    });
  });

  describe('operator proxy (NODE_USE_ENV_PROXY=1)', () => {
    const KEYS = ['NODE_USE_ENV_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy', 'NODE_TLS_REJECT_UNAUTHORIZED'];
    const saved = new Map(KEYS.map((k) => [k, process.env[k]]));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'folio-ssrf-proxy-'));
    const viaProxy: Array<{ kind: 'http' | 'connect'; target: string; host?: string; auth?: string }> = [];
    const served: Array<{ url: string; host?: string; servername?: string | false | null; body: string; auth?: string }> = [];
    let target: http.Server;
    let secureTarget: https.Server;
    let proxy: http.Server;
    let port: number;
    let securePort: number;
    let proxyPort: number;
    const toLoopback = async () => [{ address: '127.0.0.1', family: 4 }];
    const noDns = async () => {
      throw new Error('ENOTFOUND');
    };

    beforeAll(async () => {
      const [key, cert] = [path.join(dir, 'k.pem'), path.join(dir, 'c.pem')];
      execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=api.acme.example'], { stdio: 'pipe' });
      const answer = (req: http.IncomingMessage, res: http.ServerResponse) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          served.push({ url: req.url!, host: req.headers.host, servername: (req.socket as TLSSocket).servername, body, auth: req.headers.authorization });
          if (req.url === '/to-metadata') res.writeHead(302, { location: 'http://169.254.169.254/latest' }).end();
          else res.end('served');
        });
      };
      target = http.createServer(answer);
      secureTarget = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, answer);
      // The proxy reaches the loopback targets whatever name it is given, like a proxy with its own DNS.
      proxy = http.createServer((req, res) => {
        const url = new URL(req.url!);
        viaProxy.push({ kind: 'http', target: url.host, host: req.headers.host, auth: req.headers['proxy-authorization'] });
        const headers = { ...req.headers };
        delete headers['proxy-authorization'];
        req.pipe(http.request({ host: '127.0.0.1', port: url.port, method: req.method, path: url.pathname + url.search, headers }, (up) => {
          res.writeHead(up.statusCode!, up.headers);
          up.pipe(res);
        }));
      });
      proxy.on('connect', (req, client) => {
        viaProxy.push({ kind: 'connect', target: req.url!, auth: req.headers['proxy-authorization'] });
        const up = net.connect(Number(req.url!.split(':').pop()), '127.0.0.1', () => {
          client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          up.pipe(client).pipe(up);
        });
        up.on('error', () => client.destroy());
        up.on('close', () => client.destroy());
        client.on('error', () => up.destroy());
      });
      const listen = (s: http.Server | https.Server) => new Promise<number>((r) => s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)));
      [port, securePort, proxyPort] = await Promise.all([listen(target), listen(secureTarget), listen(proxy)]);
    });

    beforeEach(() => {
      viaProxy.length = 0;
      served.length = 0;
      for (const k of KEYS) delete process.env[k];
      process.env.NODE_USE_ENV_PROXY = '1';
      process.env.HTTP_PROXY = `http://user:p%40ss@127.0.0.1:${proxyPort}`;
      // The target's certificate is self-signed; read by Node at each connection.
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    });

    afterAll(async () => {
      for (const [k, v] of saved) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      await Promise.all([target, secureTarget, proxy].map((s) => new Promise((r) => s.close(r))));
      fs.rmSync(dir, { recursive: true, force: true });
    });

    const auth = `Basic ${Buffer.from('user:p@ss').toString('base64')}`;

    it('sends http:// as an absolute URI and https:// through CONNECT with the name as SNI, resolved by the proxy in single-instance mode', async () => {
      const guarded = createSsrfGuardedFetch({ allowPrivate: true, resolve: noDns });
      const plain = await guarded(`http://api.acme.example:${port}/a?b=1`, { method: 'POST', body: 'hello', headers: { authorization: 'Bearer t' } });
      expect(await plain.text()).toBe('served');
      const secure = await guarded(`https://api.acme.example:${securePort}/s`);
      expect(await secure.text()).toBe('served');
      expect(viaProxy).toEqual([
        { kind: 'http', target: `api.acme.example:${port}`, host: `api.acme.example:${port}`, auth },
        { kind: 'connect', target: `api.acme.example:${securePort}`, auth },
      ]);
      expect(served).toMatchObject([
        { url: '/a?b=1', host: `api.acme.example:${port}`, body: 'hello', auth: 'Bearer t' },
        { url: '/s', host: `api.acme.example:${securePort}`, servername: 'api.acme.example' },
      ]);
    });

    it('goes out directly without NODE_USE_ENV_PROXY=1 or when NO_PROXY matches', async () => {
      const guarded = createSsrfGuardedFetch({ allowPrivate: true, resolve: toLoopback });
      process.env.NO_PROXY = '.acme.example';
      await (await guarded(`http://api.acme.example:${port}/direct`)).text();
      delete process.env.NO_PROXY;
      delete process.env.NODE_USE_ENV_PROXY;
      await (await guarded(`http://api.acme.example:${port}/direct`)).text();
      expect(viaProxy).toEqual([]);
      expect(served).toHaveLength(2);
    });

    it('pins the tunnel to the checked address in cluster mode, unless the operator trusts the proxy with DNS', async () => {
      configureCluster(fakeClusterConfig({ internalAllowlist: ['127.0.0.1'] }));
      const url = `https://api.acme.example:${securePort}/c`;
      await (await createSsrfGuardedFetch({ resolve: toLoopback })(url)).text();
      await (await createSsrfGuardedFetch({ resolve: toLoopback })(`http://api.acme.example:${port}/c`)).text();
      await expect(createSsrfGuardedFetch({ resolve: noDns })(url)).rejects.toMatchObject({ code: 'dns_error' });
      configureCluster(fakeClusterConfig({ trustOperatorProxyDns: true }));
      await (await createSsrfGuardedFetch({ resolve: noDns })(url)).text();
      expect(viaProxy.map((v) => `${v.kind} ${v.target}`)).toEqual([
        `connect 127.0.0.1:${securePort}`,
        `connect 127.0.0.1:${port}`,
        `connect api.acme.example:${securePort}`,
      ]);
      expect(served.map((v) => v.host)).toEqual([`api.acme.example:${securePort}`, `api.acme.example:${port}`, `api.acme.example:${securePort}`]);
    });

    it('refuses metadata, the cluster internal port and private targets before contacting the proxy', async () => {
      const toMetadata = async () => [{ address: '169.254.169.254', family: 4 }];
      const loose = { allowPrivate: true } as const;
      const refused: Array<[Promise<Response>, string]> = [
        [createSsrfGuardedFetch({ ...loose, resolve: noDns })('http://169.254.169.254/latest'), 'metadata'],
        [createSsrfGuardedFetch({ ...loose, resolve: noDns })('http://metadata.google.internal/'), 'metadata'],
        [createSsrfGuardedFetch({ ...loose, resolve: toMetadata })('https://rebind.acme.example/'), 'metadata'],
        [createSsrfGuardedFetch({ allowPrivate: false, allowlist: false, resolve: toLoopback })('https://intranet.acme.example/'), 'private_address'],
      ];
      for (const [attempt, code] of refused) await expect(attempt).rejects.toMatchObject({ code });

      configureCluster(fakeClusterConfig({ trustOperatorProxyDns: true, internalAllowlist: ['127.0.0.1'] }));
      await expect(createSsrfGuardedFetch({ resolve: toLoopback })('https://peer.acme.example:4872/')).rejects.toMatchObject({ code: 'internal_port' });
      expect(viaProxy).toEqual([]);

      // Each redirect hop is checked again.
      configureCluster(null);
      await expect(createSsrfGuardedFetch({ ...loose, redirect: 'follow', resolve: noDns })(`http://api.acme.example:${port}/to-metadata`)).rejects.toMatchObject({ code: 'metadata' });
      expect(viaProxy).toHaveLength(1);
    });

    it('checks a strictly public scope here even when the operator trusts the proxy with DNS', async () => {
      configureCluster(fakeClusterConfig({ trustOperatorProxyDns: true, internalAllowlist: ['127.0.0.1', '10.0.0.0/8', 'intranet.acme.example'] }));
      const strict = { allowPrivate: false, allowlist: false } as const;
      const toPrivate = async () => [{ address: '10.1.2.3', family: 4 }];
      const refused: Array<[SsrfLookup, string, string]> = [
        [toLoopback, `https://intranet.acme.example:${securePort}/`, 'private_address'],
        [toLoopback, `http://intranet.acme.example:${port}/`, 'private_address'],
        [toPrivate, `https://intranet.acme.example:${securePort}/`, 'private_address'],
        [noDns, `http://127.0.0.1:${port}/`, 'private_address'],
        // Only the proxy could resolve it: nothing vouches for the address.
        [noDns, `https://intranet.acme.example:${securePort}/`, 'dns_error'],
      ];
      for (const [resolve, url, code] of refused) {
        await expect(createSsrfGuardedFetch({ ...strict, resolve })(url)).rejects.toMatchObject({ code });
      }
      expect(viaProxy).toEqual([]);
      expect(served).toEqual([]);

      // A public target still goes through the proxy, pinned to the address checked here.
      const toPublic = async () => [{ address: '93.184.216.34', family: 4 }];
      await (await createSsrfGuardedFetch({ ...strict, resolve: toPublic })(`https://api.acme.example:${securePort}/p`)).text();
      expect(viaProxy.map((v) => v.target)).toEqual([`93.184.216.34:${securePort}`]);
    });

    it('client metadata and artifact downloads look the host up here and never hand its name to the proxy', async () => {
      // A process of its own: Node reads NODE_USE_ENV_PROXY for its global agents at startup only.
      const script = `
        import dns from 'node:dns';
        import { syncBuiltinESMExports } from 'node:module';
        const looked = [];
        dns.lookup = (host, options, callback) => { looked.push(host); callback(null, [{ address: '10.1.2.3', family: 4 }]); };
        syncBuiltinESMExports();
        const { fetchClientMetadata } = await import(${JSON.stringify(new URL('../oauth/cimd.ts', import.meta.url).href)});
        const { downloadArtifactUrl } = await import(${JSON.stringify(new URL('../artifact/fetchUrl.ts', import.meta.url).href)});
        const errors = [];
        for (const attempt of [
          () => fetchClientMetadata('https://intranet.acme.example/client.json'),
          () => downloadArtifactUrl('https://intranet.acme.example/page.html'),
          () => downloadArtifactUrl('http://intranet.acme.example:${port}/page.html'),
        ]) errors.push(await attempt().then(() => 'fetched', (err) => err.message));
        console.log(JSON.stringify({ looked, errors }));`;
      const proxyUrl = `http://127.0.0.1:${proxyPort}`;
      const { stdout } = await promisify(execFile)(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', script], {
        env: { ...process.env, NODE_USE_ENV_PROXY: '1', HTTP_PROXY: proxyUrl, HTTPS_PROXY: proxyUrl },
        timeout: 20_000,
      });
      expect(viaProxy).toEqual([]);
      const { looked, errors } = JSON.parse(stdout) as { looked: string[]; errors: string[] };
      expect(looked).toEqual(Array(3).fill('intranet.acme.example'));
      expect(errors).toEqual([
        expect.stringContaining('non-public address'),
        expect.stringContaining('private or local address'),
        expect.stringContaining('private or local address'),
      ]);
    }, 30_000);

    it('an abort while the proxy has not answered CONNECT rejects at once with its reason and closes the socket', async () => {
      const opened: net.Socket[] = [];
      let asked!: () => void;
      const silent = net.createServer((sock) => {
        opened.push(sock);
        sock.on('error', () => undefined);
        sock.once('data', () => asked());
      });
      await new Promise<void>((r) => silent.listen(0, '127.0.0.1', r));
      try {
        process.env.HTTP_PROXY = `http://127.0.0.1:${(silent.address() as AddressInfo).port}`;
        const guarded = createSsrfGuardedFetch({ allowPrivate: true, resolve: toLoopback });
        for (const reason of [new Error('stopped by the user'), 'plain reason']) {
          const connectSent = new Promise<void>((r) => (asked = r));
          const controller = new AbortController();
          const attempt = guarded(`https://api.acme.example:${securePort}/slow`, { signal: controller.signal }).then(
            () => 'answered',
            (err: unknown) => err,
          );
          await connectSent;
          const closed = new Promise((r) => opened.at(-1)!.once('close', r));
          const t0 = performance.now();
          controller.abort(reason);
          expect(await attempt).toBe(reason);
          await closed;
          expect(performance.now() - t0).toBeLessThan(1_000);
          expect(getEventListeners(controller.signal, 'abort')).toHaveLength(0);
        }

        // Aborted before it starts: no connection at all.
        const before = opened.length;
        const silentProxy = { host: '127.0.0.1', port: (silent.address() as AddressInfo).port } as Parameters<typeof openOperatorConnectTunnel>[0];
        await expect(openOperatorConnectTunnel(silentProxy, 'api.acme.example', 443, 1_000, AbortSignal.abort('gone'))).rejects.toBe('gone');
        await new Promise((r) => setTimeout(r, 50));
        expect(opened).toHaveLength(before);

        // An open tunnel no longer listens.
        const live = new AbortController();
        const answering = { ...silentProxy, port: proxyPort };
        const { socket } = await openOperatorConnectTunnel(answering, '127.0.0.1', port, 1_000, live.signal);
        expect(getEventListeners(live.signal, 'abort')).toHaveLength(0);
        socket.destroy();
      } finally {
        for (const s of opened) s.destroy();
        await new Promise((r) => silent.close(r));
      }
    });

    it('refuses a proxy that is itself a metadata address or the cluster internal port', async () => {
      const guarded = createSsrfGuardedFetch({ allowPrivate: true, resolve: async (host) => [{ address: host === 'proxy.acme.example' ? '169.254.169.254' : '127.0.0.1', family: 4 }] });
      for (const proxyUrl of ['http://169.254.169.254:3128', 'http://proxy.acme.example:3128']) {
        process.env.HTTP_PROXY = proxyUrl;
        await expect(guarded(`http://api.acme.example:${port}/x`)).rejects.toMatchObject({ code: 'metadata' });
      }
      configureCluster(fakeClusterConfig({ internalPort: proxyPort, internalAllowlist: ['127.0.0.1'] }));
      process.env.HTTP_PROXY = `http://127.0.0.1:${proxyPort}`;
      await expect(createSsrfGuardedFetch({ resolve: toLoopback })(`http://api.acme.example:${port}/x`)).rejects.toMatchObject({ code: 'internal_port' });
      expect(viaProxy).toEqual([]);
      expect(served).toEqual([]);
    });
  });
});
