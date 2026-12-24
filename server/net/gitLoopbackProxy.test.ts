import * as http from 'node:http';
import * as net from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { configureCluster } from '../cluster/index.js';
import type { ClusterConfig } from '../cluster/config.js';
import {
  matchesNoProxy,
  parseGitSshTarget,
  startGitLoopbackProxy,
  validateAndBuildGitSshCommand,
  type GitLoopbackProxy,
} from './gitLoopbackProxy.js';
import { SsrfGuardError } from './ssrfGuard.js';

function fakeClusterConfig(overrides: Partial<ClusterConfig> = {}): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 25_000,
    mountCheck: 'off',
    codeVersion: '0.0.0-test',
    secretFingerprint: 'b'.repeat(64),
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

/** Sends a raw HTTP/1.1 CONNECT request to `proxyPort` and returns the status code + any echoed payload. */
async function sendConnect(
  proxyPort: number,
  authority: string,
  authHeader?: string,
  payload?: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port: proxyPort });
    let raw = Buffer.alloc(0);
    let headerParsed = false;
    let status = 0;
    let bodyBuf = Buffer.alloc(0);

    socket.on('error', reject);
    socket.once('connect', () => {
      const lines = [`CONNECT ${authority} HTTP/1.1`, `Host: ${authority}`];
      if (authHeader) lines.push(`Proxy-Authorization: ${authHeader}`);
      lines.push('', '');
      socket.write(lines.join('\r\n'));
    });

    socket.on('data', (chunk: Buffer) => {
      if (!headerParsed) {
        raw = Buffer.concat([raw, chunk]);
        const idx = raw.indexOf('\r\n\r\n');
        if (idx === -1) return;
        headerParsed = true;
        const statusLine = raw.subarray(0, idx).toString('latin1').split('\r\n', 1)[0] ?? '';
        status = Number(/HTTP\/1\.[01]\s+(\d+)/.exec(statusLine)?.[1] ?? 0);
        const rest = raw.subarray(idx + 4);
        if (rest.length > 0) bodyBuf = Buffer.concat([bodyBuf, rest]);
        if (status === 200 && payload !== undefined) {
          socket.write(payload);
          socket.end();
        } else {
          socket.end();
        }
      } else {
        bodyBuf = Buffer.concat([bodyBuf, chunk]);
      }
    });

    socket.on('end', () => resolve({ status, body: bodyBuf.toString('utf8') }));
  });
}

/** Sends an absolute-URI HTTP request through `proxyPort`. */
async function sendHttpViaProxy(
  proxyPort: number,
  targetUrl: string,
  opts: { method?: string; authHeader?: string; body?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (opts.authHeader) headers['Proxy-Authorization'] = opts.authHeader;
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method: opts.method ?? 'GET',
        path: targetUrl,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.on('error', reject);
    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}

describe('server/net/gitLoopbackProxy (010-AC3)', () => {
  let echoServer: net.Server;
  let echoPort: number;
  let httpTarget: http.Server;
  let httpTargetPort: number;
  const httpTargetSeen: Array<{ method?: string; url?: string; host?: string; proxyAuth?: string; body: string }> = [];
  const openProxies: GitLoopbackProxy[] = [];

  beforeAll(async () => {
    echoServer = net.createServer((sock) => {
      sock.on('data', (d) => sock.write(`ECHO:${d.toString('utf8')}`));
    });
    await new Promise<void>((resolve) => echoServer.listen(0, '127.0.0.1', resolve));
    echoPort = (echoServer.address() as net.AddressInfo).port;

    httpTarget = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        httpTargetSeen.push({
          method: req.method,
          url: req.url,
          host: req.headers.host,
          proxyAuth: req.headers['proxy-authorization'] as string | undefined,
          body,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, host: req.headers.host, path: req.url, body }));
      });
    });
    await new Promise<void>((resolve) => httpTarget.listen(0, '127.0.0.1', resolve));
    httpTargetPort = (httpTarget.address() as net.AddressInfo).port;
  });

  afterEach(async () => {
    configureCluster(null);
    while (openProxies.length > 0) {
      await openProxies.pop()!.close();
    }
    httpTargetSeen.length = 0;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => echoServer.close(() => resolve()));
    await new Promise<void>((resolve) => httpTarget.close(() => resolve()));
  });

  it('CONNECT direct mode: enforces proxy auth, blocks metadata/private/internal-port/divergent DNS, and tunnels allowlisted pinned IP', async () => {
    const proxy = await startGitLoopbackProxy({
      httpProxy: '',
      httpsProxy: '',
      allowlistEntries: ['127.0.0.1'],
      clusterInternalPort: 4872,
      resolve: async (host) => {
        if (host === 'allowed.acme.example') return [{ address: '127.0.0.1', family: 4 }];
        if (host === 'rebind.acme.example') {
          return [
            { address: '93.184.216.34', family: 4 },
            { address: '169.254.169.254', family: 4 },
          ];
        }
        if (host === 'private.acme.example') return [{ address: '10.0.0.5', family: 4 }];
        throw new Error('ENOTFOUND');
      },
    });
    openProxies.push(proxy);
    const validAuth = `Basic ${Buffer.from(`folio:${proxy.token}`).toString('base64')}`;
    const wrongAuth = `Basic ${Buffer.from('folio:wrong-token').toString('base64')}`;

    // Missing or wrong proxy auth rejected before any network attempt.
    expect((await sendConnect(proxy.port, `allowed.acme.example:${echoPort}`)).status).toBe(407);
    expect((await sendConnect(proxy.port, `allowed.acme.example:${echoPort}`, wrongAuth)).status).toBe(403);

    // Metadata, non-allowlisted RFC1918, divergent DNS, and cluster internal port (even on allowlisted 127.0.0.1!) blocked.
    expect((await sendConnect(proxy.port, '169.254.169.254:80', validAuth)).status).toBe(403);
    expect((await sendConnect(proxy.port, 'metadata.google.internal:80', validAuth)).status).toBe(403);
    expect((await sendConnect(proxy.port, 'rebind.acme.example:443', validAuth)).status).toBe(403);
    expect((await sendConnect(proxy.port, 'private.acme.example:443', validAuth)).status).toBe(403);
    expect((await sendConnect(proxy.port, '127.0.0.1:4872', validAuth)).status).toBe(403);
    expect((await sendConnect(proxy.port, 'allowed.acme.example:4872', validAuth)).status).toBe(403);

    // Allowlisted pinned IP succeeds end-to-end.
    const ok = await sendConnect(proxy.port, `allowed.acme.example:${echoPort}`, validAuth, 'hello-git');
    expect(ok.status).toBe(200);
    expect(ok.body).toBe('ECHO:hello-git');
  });

  it('HTTP absolute-URI direct mode: blocks private/metadata/internal-port and forwards pinned IP preserving Host and body', async () => {
    const proxy = await startGitLoopbackProxy({
      httpProxy: '',
      httpsProxy: '',
      allowlistEntries: ['git.internal.acme.example'],
      clusterInternalPort: 4872,
      resolve: async (host) => {
        if (host === 'git.internal.acme.example') return [{ address: '127.0.0.1', family: 4 }];
        if (host === 'unlisted.acme.example') return [{ address: '10.0.0.2', family: 4 }];
        throw new Error('ENOTFOUND');
      },
    });
    openProxies.push(proxy);
    const validAuth = `Basic ${Buffer.from(`folio:${proxy.token}`).toString('base64')}`;

    expect((await sendHttpViaProxy(proxy.port, `http://git.internal.acme.example:${httpTargetPort}/info/refs`)).status).toBe(407);
    expect((await sendHttpViaProxy(proxy.port, 'http://169.254.169.254/latest/meta-data', { authHeader: validAuth })).status).toBe(403);
    expect((await sendHttpViaProxy(proxy.port, 'http://unlisted.acme.example/repo.git', { authHeader: validAuth })).status).toBe(403);
    expect((await sendHttpViaProxy(proxy.port, 'http://git.internal.acme.example:4872/internal', { authHeader: validAuth })).status).toBe(403);

    const res = await sendHttpViaProxy(proxy.port, `http://git.internal.acme.example:${httpTargetPort}/org/repo.git/git-upload-pack`, {
      method: 'POST',
      authHeader: validAuth,
      body: '0000want-pack',
    });
    expect(res.status).toBe(200);
    expect(JSON.parse(res.body)).toEqual({
      ok: true,
      host: `git.internal.acme.example:${httpTargetPort}`,
      path: '/org/repo.git/git-upload-pack',
      body: '0000want-pack',
    });
    expect(httpTargetSeen[0]?.proxyAuth).toBeUndefined();
  });

  it('operator proxy chaining (default trustOperatorProxyDns=false): pins CONNECT <validated_ip>:<port> and fails closed on DNS/proxy rejection', async () => {
    const receivedConnects: string[] = [];
    let rejectConnect = false;

    const mockOperatorProxy = http.createServer((_req, res) => {
      res.writeHead(405);
      res.end('plain HTTP disabled');
    });
    mockOperatorProxy.on('connect', (req, clientSock, head) => {
      const authority = req.url ?? '';
      receivedConnects.push(authority);
      if (rejectConnect) {
        clientSock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
        return;
      }
      const [h, p] = authority.split(':');
      const upstream = net.connect({ host: h!, port: Number(p) }, () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length > 0) upstream.write(head);
        upstream.pipe(clientSock);
        clientSock.pipe(upstream);
      });
      upstream.on('error', () => clientSock.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'));
    });

    await new Promise<void>((resolve) => mockOperatorProxy.listen(0, '127.0.0.1', resolve));
    const opPort = (mockOperatorProxy.address() as net.AddressInfo).port;

    try {
      const proxy = await startGitLoopbackProxy({
        httpProxy: `http://127.0.0.1:${opPort}`,
        httpsProxy: `http://127.0.0.1:${opPort}`,
        noProxy: 'direct.acme.example',
        trustOperatorProxyDns: false,
        allowlistEntries: ['127.0.0.1'],
        resolve: async (host) => {
          if (host === 'remote.acme.example' || host === 'direct.acme.example') return [{ address: '127.0.0.1', family: 4 }];
          throw new Error('ENOTFOUND');
        },
      });
      openProxies.push(proxy);
      const validAuth = `Basic ${Buffer.from(`folio:${proxy.token}`).toString('base64')}`;

      // 1. HTTPS CONNECT: operator proxy MUST receive the pinned validated IP, NEVER the hostname.
      const tunnel = await sendConnect(proxy.port, `remote.acme.example:${echoPort}`, validAuth, 'via-op');
      expect(tunnel.status).toBe(200);
      expect(tunnel.body).toBe('ECHO:via-op');
      expect(receivedConnects).toEqual([`127.0.0.1:${echoPort}`]);

      // 2. HTTP absolute-URI: operator proxy receives CONNECT <validated_ip>:<port>, target still receives original Host header.
      receivedConnects.length = 0;
      const httpRes = await sendHttpViaProxy(proxy.port, `http://remote.acme.example:${httpTargetPort}/repo/info/refs`, {
        authHeader: validAuth,
      });
      expect(httpRes.status).toBe(200);
      expect(receivedConnects).toEqual([`127.0.0.1:${httpTargetPort}`]);
      expect(JSON.parse(httpRes.body).host).toBe(`remote.acme.example:${httpTargetPort}`);

      // 3. Local DNS failure (air-gapped pod) MUST fail closed with 502 without contacting operator proxy.
      receivedConnects.length = 0;
      expect((await sendConnect(proxy.port, 'unresolvable.acme.example:443', validAuth)).status).toBe(502);
      expect(receivedConnects).toEqual([]);

      // 4. Operator proxy rejecting IP / non-443 CONNECT MUST fail closed with 502.
      rejectConnect = true;
      expect((await sendConnect(proxy.port, `remote.acme.example:${echoPort}`, validAuth)).status).toBe(502);
      expect((await sendHttpViaProxy(proxy.port, `http://remote.acme.example:${httpTargetPort}/x`, { authHeader: validAuth })).status).toBe(502);

      // 5. Host in NO_PROXY bypasses operator proxy and connects directly to pinned validated IP.
      receivedConnects.length = 0;
      const direct = await sendConnect(proxy.port, `direct.acme.example:${echoPort}`, validAuth, 'bypass');
      expect(direct.status).toBe(200);
      expect(direct.body).toBe('ECHO:bypass');
      expect(receivedConnects).toEqual([]);
    } finally {
      mockOperatorProxy.closeAllConnections();
      await new Promise<void>((resolve) => mockOperatorProxy.close(() => resolve()));
    }
  });

  it('operator proxy opt-in (trustOperatorProxyDns=true): blocks metadata locally and forwards hostnames to operator proxy', async () => {
    const receivedConnects: string[] = [];
    const mockOperatorProxy = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`proxied:${req.url}`);
    });
    mockOperatorProxy.on('connect', (req, clientSock) => {
      receivedConnects.push(req.url ?? '');
      clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      clientSock.end('FROM_OP_PROXY');
    });
    await new Promise<void>((resolve) => mockOperatorProxy.listen(0, '127.0.0.1', resolve));
    const opPort = (mockOperatorProxy.address() as net.AddressInfo).port;

    try {
      const proxy = await startGitLoopbackProxy({
        httpProxy: `http://127.0.0.1:${opPort}`,
        httpsProxy: `http://127.0.0.1:${opPort}`,
        trustOperatorProxyDns: true,
        resolve: async () => {
          throw new Error('local DNS should not be called');
        },
      });
      openProxies.push(proxy);
      const validAuth = `Basic ${Buffer.from(`folio:${proxy.token}`).toString('base64')}`;

      expect((await sendConnect(proxy.port, 'metadata.google.internal:80', validAuth)).status).toBe(403);
      expect((await sendConnect(proxy.port, '169.254.169.254:80', validAuth)).status).toBe(403);
      // Non-canonical IPv4 encodings (decimal/hex/short) for metadata & loopback internal port must be canonicalized and rejected.
      expect((await sendConnect(proxy.port, '2852039166:80', validAuth)).status).toBe(403);
      expect((await sendConnect(proxy.port, '0xa9fea9fe:80', validAuth)).status).toBe(403);
      expect((await sendConnect(proxy.port, '169.254.43518:80', validAuth)).status).toBe(403);
      expect((await sendConnect(proxy.port, '2130706433:4872', validAuth)).status).toBe(403);
      expect(receivedConnects).toEqual([]);

      const okConnect = await sendConnect(proxy.port, 'git.acme.example:443', validAuth);
      expect(okConnect.status).toBe(200);
      expect(receivedConnects).toEqual(['git.acme.example:443']);

      const okHttp = await sendHttpViaProxy(proxy.port, 'http://git.acme.example/org/repo.git', { authHeader: validAuth });
      expect(okHttp.status).toBe(200);
      expect(okHttp.body).toBe('proxied:http://git.acme.example/org/repo.git');
    } finally {
      mockOperatorProxy.closeAllConnections();
      await new Promise<void>((resolve) => mockOperatorProxy.close(() => resolve()));
    }
  });

  it.each([false, true])('refuses an operator proxy that is itself the cluster internal port or a metadata address (trustOperatorProxyDns=%s)', async (trustOperatorProxyDns) => {
    let contacts = 0;
    const internalListener = net.createServer((sock) => {
      contacts += 1;
      sock.destroy();
    });
    await new Promise<void>((resolve) => internalListener.listen(0, '127.0.0.1', resolve));
    const internalPort = (internalListener.address() as net.AddressInfo).port;
    try {
      for (const operatorProxy of [`http://127.0.0.1:${internalPort}`, `http://proxy.acme.example:${internalPort}`, 'http://metadata.acme.example:3128']) {
        const proxy = await startGitLoopbackProxy({
          httpProxy: operatorProxy,
          httpsProxy: operatorProxy,
          noProxy: '',
          trustOperatorProxyDns,
          allowlistEntries: ['127.0.0.1'],
          clusterInternalPort: internalPort,
          resolve: async (host) => [{ address: host === 'metadata.acme.example' ? '169.254.169.254' : '127.0.0.1', family: 4 }],
        });
        openProxies.push(proxy);
        const authHeader = `Basic ${Buffer.from(`folio:${proxy.token}`).toString('base64')}`;
        expect((await sendConnect(proxy.port, `git.acme.example:${echoPort}`, authHeader)).status).toBe(403);
        expect((await sendHttpViaProxy(proxy.port, `http://git.acme.example:${httpTargetPort}/repo`, { authHeader })).status).toBe(403);
      }
      expect(contacts).toBe(0);
    } finally {
      await new Promise<void>((resolve) => internalListener.close(() => resolve()));
    }
  });

  it('matchesNoProxy evaluates wildcard, domain suffixes, ports, and CIDRs', () => {
    expect(matchesNoProxy('git.acme.example', 443, '.acme.example')).toBe(true);
    expect(matchesNoProxy('acme.example', 443, '.acme.example')).toBe(true);
    expect(matchesNoProxy('other.example', 443, '.acme.example')).toBe(false);
    expect(matchesNoProxy('git.acme.example', 8443, 'git.acme.example:8443')).toBe(true);
    expect(matchesNoProxy('git.acme.example', 443, 'git.acme.example:8443')).toBe(false);
    expect(matchesNoProxy('10.1.2.3', 443, '10.0.0.0/8')).toBe(true);
    expect(matchesNoProxy('any.example', 443, '*')).toBe(true);
  });

  describe('SSH guard (validateAndBuildGitSshCommand)', () => {
    it('detects ssh:// and SCP-style remotes while ignoring http/https/local paths', () => {
      expect(parseGitSshTarget('https://git.acme.example/org/repo.git')).toBeNull();
      expect(parseGitSshTarget('http://git.acme.example/org/repo.git')).toBeNull();
      expect(parseGitSshTarget('/var/repos/demo.git')).toBeNull();
      expect(parseGitSshTarget('./relative.git')).toBeNull();

      expect(parseGitSshTarget('ssh://git@git.acme.example:2222/org/repo.git')).toEqual({
        host: 'git.acme.example',
        port: 2222,
        user: 'git',
        syntax: 'ssh-url',
      });
      expect(parseGitSshTarget('git@git.acme.example:org/repo.git')).toEqual({
        host: 'git.acme.example',
        port: 22,
        user: 'git',
        syntax: 'scp',
      });
      // SCP-style remotes carrying `://` in the path segment must still be classified as SSH (never bypassed as another scheme).
      expect(parseGitSshTarget('git@169.254.169.254:foo://bar')).toEqual({
        host: '169.254.169.254',
        port: 22,
        user: 'git',
        syntax: 'scp',
      });
      expect(parseGitSshTarget('git@internal.acme.example:a://b')).toEqual({
        host: 'internal.acme.example',
        port: 22,
        user: 'git',
        syntax: 'scp',
      });
    });

    it('blocks SCP-style URLs with "://" in the path under both default cluster refusal and allowGitSsh=true (010-AC3)', async () => {
      configureCluster(fakeClusterConfig({ allowGitSsh: false }));
      await expect(validateAndBuildGitSshCommand('git@169.254.169.254:foo://bar')).rejects.toThrow(/disabled in cluster mode/);
      await expect(validateAndBuildGitSshCommand('git@internal.acme.example:a://b')).rejects.toThrow(/disabled in cluster mode/);

      await expect(
        validateAndBuildGitSshCommand('git@169.254.169.254:foo://bar', { clusterMode: true, allowGitSsh: true }),
      ).rejects.toThrow(/metadata/);
      await expect(
        validateAndBuildGitSshCommand('git@internal.acme.example:a://b', {
          clusterMode: true,
          allowGitSsh: true,
          resolve: async () => [{ address: '10.0.0.5', family: 4 }],
        }),
      ).rejects.toThrow(SsrfGuardError);
    });

    it('refuses ssh:// and git@host:path by default in cluster mode, and pins HostName + HostKeyAlias when opted in', async () => {
      configureCluster(fakeClusterConfig({ allowGitSsh: false, internalAllowlist: ['10.20.0.0/16'] }));

      await expect(validateAndBuildGitSshCommand('ssh://git@git.acme.example/org/repo.git')).rejects.toThrow(/disabled in cluster mode/);
      await expect(validateAndBuildGitSshCommand('git@git.acme.example:org/repo.git')).rejects.toThrow(/disabled in cluster mode/);
      await expect(validateAndBuildGitSshCommand('https://git.acme.example/org/repo.git')).resolves.toBeNull();

      // Opt-in: allows public IP and allowlisted private IP with pinned HostName + HostKeyAlias.
      const pubCmd = await validateAndBuildGitSshCommand('git@git.acme.example:org/repo.git', {
        clusterMode: true,
        allowGitSsh: true,
        resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      });
      expect(pubCmd).toBe('ssh -o BatchMode=yes -o HostName=93.184.216.34 -o HostKeyAlias=git.acme.example');

      const privCmd = await validateAndBuildGitSshCommand('ssh://git@internal.acme.example:2222/org/repo.git', {
        clusterMode: true,
        allowGitSsh: true,
        resolve: async () => [{ address: '10.20.1.9', family: 4 }],
      });
      expect(privCmd).toBe('ssh -o BatchMode=yes -o HostName=10.20.1.9 -o HostKeyAlias=internal.acme.example');

      // Blocks non-allowlisted private IP, metadata IP, and cluster internal port even when opted in.
      await expect(
        validateAndBuildGitSshCommand('git@internal.acme.example:org/repo.git', {
          clusterMode: true,
          allowGitSsh: true,
          resolve: async () => [{ address: '192.168.1.5', family: 4 }],
        }),
      ).rejects.toThrow(SsrfGuardError);

      await expect(
        validateAndBuildGitSshCommand('ssh://git@169.254.169.254/org/repo.git', {
          clusterMode: true,
          allowGitSsh: true,
        }),
      ).rejects.toThrow(/metadata/);

      await expect(
        validateAndBuildGitSshCommand('ssh://git@10.20.1.9:4872/org/repo.git', {
          clusterMode: true,
          allowGitSsh: true,
        }),
      ).rejects.toThrow(/internal port/);
    });

    it('rejects SSH option injection and shell metacharacters in host or user', async () => {
      for (const bad of [
        'ssh://-oProxyCommand=id@git.acme.example/org/repo.git',
        '-oProxyCommand=id:org/repo.git',
        'git@-evil.acme.example:org/repo.git',
        'git@host;id:org/repo.git',
        'git@host$(id):org/repo.git',
        'git@host`id`:org/repo.git',
        'bad;user@git.acme.example:org/repo.git',
      ]) {
        await expect(
          validateAndBuildGitSshCommand(bad, {
            clusterMode: true,
            allowGitSsh: true,
            resolve: async () => [{ address: '93.184.216.34', family: 4 }],
          }),
          bad,
        ).rejects.toThrow(SsrfGuardError);
      }
    });
  });
});
