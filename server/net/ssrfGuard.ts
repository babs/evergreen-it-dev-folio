/**
 * Unified server-side SSRF guard (issue #39, docs/HANDOFF.md).
 *
 * Enforces:
 *  - Unconditional refusal of cloud metadata and link-local addresses (169.254.0.0/16,
 *    100.100.100.200, fe80::/10, fd00:ec2::254, IPv4-mapped / NAT64 forms, and metadata
 *    hostnames) across every mode and scope.
 *  - In cluster mode, unconditional refusal of the cluster internal port on any non-public
 *    address, even for instance/environment scopes and even when FOLIO_CLUSTER_INTERNAL_ALLOWLIST
 *    matches the host or CIDR.
 *  - Private/loopback blocking with optional FOLIO_CLUSTER_INTERNAL_ALLOWLIST (CIDRs + exact
 *    lowercase hostnames) for allowlist-eligible fetchers, and strict public-only mode
 *    (`allowlist: false`) for untrusted URL fetchers.
 *  - DNS-pinning custom `lookup` so the socket connects only to addresses that passed validation.
 *  - `NODE_USE_ENV_PROXY=1`: requests go through the operator's `HTTP_PROXY`/`HTTPS_PROXY` (minus `NO_PROXY`), like Node's
 *    own fetch. The target keeps its checks, and the proxy itself may be neither a metadata address nor the cluster
 *    internal port.
 */
import * as dns from 'node:dns';
import * as http from 'node:http';
import * as https from 'node:https';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';
import * as tls from 'node:tls';
import { urlToHttpOptions } from 'node:url';
import { clusterConfig, isClusterMode } from '../cluster/index.js';
// Circular (gitLoopbackProxy.ts uses the checks below); every use is inside a function body, after both modules have loaded.
import { matchesNoProxy, openOperatorConnectTunnel, parseOperatorProxyUrl, type ParsedOperatorProxy } from './gitLoopbackProxy.js';

export type SsrfErrorCode =
  | 'metadata'
  | 'internal_port'
  | 'private_address'
  | 'invalid_url'
  | 'dns_error'
  | 'redirect'
  | 'scheme';

export class SsrfGuardError extends Error {
  readonly code: SsrfErrorCode;

  constructor(code: SsrfErrorCode, message: string) {
    super(message);
    this.name = 'SsrfGuardError';
    this.code = code;
  }
}

export interface SsrfLookupEntry {
  address: string;
  family: number;
}

export type SsrfHostResolver = (host: string) => Promise<SsrfLookupEntry[]>;

export interface SsrfPolicyOptions {
  /**
   * When true (default), private/loopback addresses may match `FOLIO_CLUSTER_INTERNAL_ALLOWLIST`
   * (or `allowlistEntries`). Set to `false` for strict public-only scopes (the `user` and `space`
   * assistant endpoints). oauth/cimd.ts and artifact/fetchUrl.ts do not come through here: they have a guarded lookup of their own.
   */
  allowlist?: boolean;
  /** Explicit allowlist entries; defaults to clusterConfig().internalAllowlist / env var. */
  allowlistEntries?: readonly string[];
  /**
   * Permit non-metadata private/loopback addresses without an allowlist entry (e.g. single-instance
   * mode). Never bypasses metadata or cluster internal-port refusal.
   */
  allowPrivate?: boolean;
  /** Require https:// scheme only (default: false — allows http:// and https://). */
  httpsOnly?: boolean;
  /** Refuse URLs containing username or password credentials (default: false). */
  disallowUserinfo?: boolean;
  /** Target TCP port (used for the unconditional cluster internal-port block). */
  port?: number;
  /** Target hostname (normalized; matched against exact-hostname entries in the allowlist). */
  hostname?: string;
  /** Override cluster-mode internal-port blocking (defaults to `isClusterMode()`). */
  blockClusterInternalPort?: boolean;
  /** Override cluster internal port (defaults to `getClusterInternalPort()`). */
  clusterInternalPort?: number;
  /** Custom DNS resolver; defaults to `dns.promises.lookup(host, { all: true })`. */
  resolve?: SsrfHostResolver;
}

export interface SsrfGuardedFetchOptions extends SsrfPolicyOptions {
  /** Idle socket timeout in ms (default: 120_000). */
  socketTimeoutMs?: number;
  /**
   * Redirect handling:
   *  - `'error'` (default): refuse any 3xx response (cannot be overridden by `init.redirect`).
   *  - `'follow'`: follow up to `maxRedirects`, re-validating every hop against the SSRF policy
   *    and stripping credentials on cross-origin hops.
   *  - `'manual'`: return 3xx responses directly without following.
   */
  redirect?: 'error' | 'follow' | 'manual';
  /** Maximum redirect hops when `redirect === 'follow'` (default: 5). */
  maxRedirects?: number;
  /** Restrict request bodies to strings only (preserves guardedFetch.ts contract). */
  stringBodyOnly?: boolean;
}

export const METADATA_HOSTNAMES: ReadonlySet<string> = new Set([
  'metadata.google.internal',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
]);

const DEFAULT_INTERNAL_PORT = 4872;
const CROSS_ORIGIN_STRIP_HEADERS = new Set(['authorization', 'cookie', 'host', 'private-token', 'proxy-authorization']);

const defaultResolve: SsrfHostResolver = (host) => dns.promises.lookup(host, { all: true });

function normalizeHostOrIp(raw: string): string {
  const trimmed = raw.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const zoneIdx = trimmed.indexOf('%');
  return zoneIdx === -1 ? trimmed : trimmed.slice(0, zoneIdx);
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  if (isIP(ip) !== 4) return null;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return [parts[0]!, parts[1]!, parts[2]!, parts[3]!];
}

function ipv4ToBigInt(octets: [number, number, number, number]): bigint {
  return (BigInt(octets[0]) << 24n) | (BigInt(octets[1]) << 16n) | (BigInt(octets[2]) << 8n) | BigInt(octets[3]);
}

function expandIpv6(raw: string): number[] | null {
  const ip = normalizeHostOrIp(raw);
  if (isIP(ip) !== 6) return null;
  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const octets = parseIpv4Octets(tok);
        if (!octets) return null;
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parsePart(halves[0]!);
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parsePart(halves[1]!);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function ipv6ToBigInt(groups: number[]): bigint {
  let acc = 0n;
  for (const g of groups) acc = (acc << 16n) | BigInt(g);
  return acc;
}

function low32Ipv4(groups: number[]): string {
  return `${groups[6]! >> 8}.${groups[6]! & 0xff}.${groups[7]! >> 8}.${groups[7]! & 0xff}`;
}

function extractMappedIpv4(groups: number[]): string | null {
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff) {
    return low32Ipv4(groups);
  }
  return null;
}

function extractNat64Ipv4(groups: number[]): string | null {
  // Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052) and local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215).
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    return low32Ipv4(groups);
  }
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001) {
    return low32Ipv4(groups);
  }
  return null;
}

function extractIpv4TranslatedOrCompatible(groups: number[]): string | null {
  // IPv4-translated ::ffff:0:0:0/96 (RFC 2765) and IPv4-compatible ::/96.
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0xffff && groups[5] === 0) {
    return low32Ipv4(groups);
  }
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    return low32Ipv4(groups);
  }
  return null;
}

function metadataV4(ip: string): boolean {
  const octets = parseIpv4Octets(ip);
  if (!octets) return false;
  return (octets[0] === 169 && octets[1] === 254) || (octets[0] === 100 && octets[1] === 100 && octets[2] === 100 && octets[3] === 200);
}

/** True for cloud metadata hostnames (e.g. metadata.google.internal, instance-data). */
export function isMetadataHostname(raw: string): boolean {
  const host = normalizeHostOrIp(raw);
  return METADATA_HOSTNAMES.has(host) || isMetadataAddress(host);
}

/** Cloud metadata and link-local addresses: unconditionally refused in every mode and scope. */
export function isMetadataAddress(raw: string): boolean {
  const ip = normalizeHostOrIp(raw);
  const kind = isIP(ip);
  if (kind === 4) return metadataV4(ip);
  if (kind !== 6) return false;
  const groups = expandIpv6(ip);
  if (!groups) return false;
  // AWS IMDSv2 IPv6 endpoint fd00:ec2::254
  if (
    groups[0] === 0xfd00 &&
    groups[1] === 0x0ec2 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 0x0254
  ) {
    return true;
  }
  // Link-local fe80::/10
  if ((groups[0]! & 0xffc0) === 0xfe80) return true;
  const mapped = extractMappedIpv4(groups);
  if (mapped) return metadataV4(mapped);
  const nat64 = extractNat64Ipv4(groups);
  if (nat64 && metadataV4(nat64)) return true;
  const translated = extractIpv4TranslatedOrCompatible(groups);
  if (translated && metadataV4(translated)) return true;
  return false;
}

/** Loopback, private, link-local, CGNAT, multicast, reserved, unspecified, documentation and translation forms are refused. */
export function isPublicAddress(raw: string): boolean {
  const ip = normalizeHostOrIp(raw);
  const kind = isIP(ip);
  if (kind === 4) {
    const octets = parseIpv4Octets(ip);
    if (!octets) return false;
    const [a, b, c] = octets;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 192 && b === 0) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a >= 224) return false;
    return true;
  }
  if (kind === 6) {
    const groups = expandIpv6(ip);
    if (!groups) return false;
    const mapped = extractMappedIpv4(groups);
    if (mapped) return isPublicAddress(mapped);
    if (extractIpv4TranslatedOrCompatible(groups) !== null) return false; // ::/96 (incl. :: and ::1) & ::ffff:0:0:0/96
    if ((groups[0]! & 0xfe00) === 0xfc00) return false; // fc00::/7 ULA
    if ((groups[0]! & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
    if ((groups[0]! & 0xffc0) === 0xfec0) return false; // fec0::/10 deprecated site-local
    if ((groups[0]! & 0xff00) === 0xff00) return false; // ff00::/8 multicast
    if (extractNat64Ipv4(groups) !== null) return false; // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
    if (groups[0] === 0x2002) return false; // 2002::/16 6to4
    if (groups[0] === 0x2001 && groups[1] === 0x0000) return false; // 2001:0000::/32 Teredo
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) return false; // 2001:db8::/32 documentation
    if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return false; // 100::/64 discard
    return true;
  }
  return false;
}

/** Checks whether `ip` belongs to `cidr` (supports IPv4, IPv6, exact IPs without `/prefix`, and IPv4-mapped IPv6). */
export function isIpInCidr(rawIp: string, rawCidr: string): boolean {
  const ip = normalizeHostOrIp(rawIp);
  const cidr = rawCidr.trim().toLowerCase();
  if (!ip || !cidr) return false;

  const slash = cidr.indexOf('/');
  const netPart = normalizeHostOrIp(slash === -1 ? cidr : cidr.slice(0, slash));
  const prefixRaw = slash === -1 ? null : cidr.slice(slash + 1);
  if (prefixRaw !== null && !/^\d+$/.test(prefixRaw)) return false;

  const netKind = isIP(netPart);
  if (netKind === 4) {
    const prefix = prefixRaw === null ? 32 : Number(prefixRaw);
    if (!Number.isSafeInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const netOctets = parseIpv4Octets(netPart);
    if (!netOctets) return false;

    let ipOctets: [number, number, number, number] | null = null;
    const ipKind = isIP(ip);
    if (ipKind === 4) {
      ipOctets = parseIpv4Octets(ip);
    } else if (ipKind === 6) {
      const groups = expandIpv6(ip);
      const mapped = groups ? extractMappedIpv4(groups) : null;
      if (mapped) ipOctets = parseIpv4Octets(mapped);
    }
    if (!ipOctets) return false;

    if (prefix === 0) return true;
    const shift = BigInt(32 - prefix);
    return (ipv4ToBigInt(ipOctets) >> shift) === (ipv4ToBigInt(netOctets) >> shift);
  }

  if (netKind === 6) {
    const prefix = prefixRaw === null ? 128 : Number(prefixRaw);
    if (!Number.isSafeInteger(prefix) || prefix < 0 || prefix > 128) return false;
    const netGroups = expandIpv6(netPart);
    if (!netGroups) return false;

    let ipGroups: number[] | null = null;
    const ipKind = isIP(ip);
    if (ipKind === 6) {
      ipGroups = expandIpv6(ip);
    } else if (ipKind === 4) {
      const octets = parseIpv4Octets(ip);
      if (octets) {
        ipGroups = [0, 0, 0, 0, 0, 0xffff, (octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
      }
    }
    if (!ipGroups) return false;

    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return (ipv6ToBigInt(ipGroups) >> shift) === (ipv6ToBigInt(netGroups) >> shift);
  }

  return false;
}

export function getClusterInternalPort(): number {
  const cfg = clusterConfig();
  if (cfg) return cfg.internalPort;
  const raw = process.env.FOLIO_CLUSTER_INTERNAL_PORT?.trim();
  const parsed = raw ? Number(raw) : DEFAULT_INTERNAL_PORT;
  return Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= 65_535 ? parsed : DEFAULT_INTERNAL_PORT;
}

export function getConfiguredInternalAllowlist(): string[] {
  const cfg = clusterConfig();
  if (cfg && cfg.internalAllowlist.length > 0) {
    return cfg.internalAllowlist.map((entry) => entry.trim().toLowerCase()).filter(Boolean);
  }
  const raw = process.env.FOLIO_CLUSTER_INTERNAL_ALLOWLIST;
  if (!raw) return [];
  return raw
    .split(',')
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
}

/** Matches an IP against CIDR/IP allowlist entries, or a hostname against exact lowercase hostname entries. */
export function isAllowlistedHostOrIp(hostOrIp: string, allowlist: readonly string[]): boolean {
  const candidate = normalizeHostOrIp(hostOrIp);
  if (!candidate || allowlist.length === 0) return false;
  const candidateIsIp = isIP(candidate) !== 0;

  for (const rawEntry of allowlist) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) continue;
    if (entry.includes('/')) {
      if (candidateIsIp && isIpInCidr(candidate, entry)) return true;
      continue;
    }
    const bareEntry = normalizeHostOrIp(entry);
    if (isIP(bareEntry) !== 0) {
      if (candidateIsIp && isIpInCidr(candidate, bareEntry)) return true;
      continue;
    }
    if (!candidateIsIp && candidate === bareEntry) return true;
  }
  return false;
}

function effectivePortForUrl(url: URL): number {
  if (url.port) return Number(url.port);
  return url.protocol === 'https:' ? 443 : 80;
}

/** Validates a single IP address against the SSRF policy (metadata, cluster internal port, public/allowlist). */
export function assertAllowedIp(address: string, options: SsrfPolicyOptions = {}): void {
  const ip = normalizeHostOrIp(address);
  if (isIP(ip) === 0) {
    throw new SsrfGuardError('invalid_url', `Invalid IP address: ${address}`);
  }
  if (isMetadataAddress(ip)) {
    throw new SsrfGuardError('metadata', 'This address is a cloud metadata or link-local address and cannot be used');
  }

  const blockInternalPort = options.blockClusterInternalPort ?? isClusterMode();
  const internalPort = options.clusterInternalPort ?? getClusterInternalPort();
  if (blockInternalPort && options.port !== undefined && options.port === internalPort && !isPublicAddress(ip)) {
    throw new SsrfGuardError('internal_port', 'This address targets the cluster internal port and cannot be used');
  }

  if (isPublicAddress(ip)) return;
  if (options.allowPrivate) return;

  if (options.allowlist !== false) {
    const entries = options.allowlistEntries ?? getConfiguredInternalAllowlist();
    if (isAllowlistedHostOrIp(ip, entries)) return;
    if (options.hostname && isAllowlistedHostOrIp(options.hostname, entries)) return;
  }

  throw new SsrfGuardError('private_address', 'This address is a private or local network address and cannot be used');
}

/** Pure synchronous URL syntax, scheme, metadata-name, internal-port, and literal-IP check (no DNS). */
export function validateUrlSyntax(raw: unknown, options: SsrfPolicyOptions = {}): URL {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new SsrfGuardError('invalid_url', 'A valid URL is required');
  }
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new SsrfGuardError('invalid_url', 'The URL is not valid');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SsrfGuardError('scheme', 'The URL must start with http:// or https://');
  }
  if (options.httpsOnly && url.protocol !== 'https:') {
    throw new SsrfGuardError('scheme', 'Only https:// URLs are allowed');
  }
  if (options.disallowUserinfo && (url.username || url.password)) {
    throw new SsrfGuardError('invalid_url', 'The URL must not contain credentials');
  }

  const host = normalizeHostOrIp(url.hostname);
  if (!host) throw new SsrfGuardError('invalid_url', 'The URL host is empty');
  if (isMetadataHostname(host)) {
    throw new SsrfGuardError('metadata', 'This address is a cloud metadata or link-local address and cannot be used');
  }

  const port = options.port ?? effectivePortForUrl(url);
  const blockInternalPort = options.blockClusterInternalPort ?? isClusterMode();
  const internalPort = options.clusterInternalPort ?? getClusterInternalPort();
  const isLocalHostName = host === 'localhost' || host.endsWith('.localhost');
  if (blockInternalPort && port === internalPort && (isLocalHostName || (isIP(host) !== 0 && !isPublicAddress(host)))) {
    throw new SsrfGuardError('internal_port', 'This address targets the cluster internal port and cannot be used');
  }

  if (isIP(host) !== 0) {
    assertAllowedIp(host, { ...options, hostname: host, port });
  } else if (isLocalHostName && !options.allowPrivate && options.allowlist === false) {
    throw new SsrfGuardError('private_address', 'Localhost addresses cannot be used');
  }
  return url;
}

/** Full pre-request check: validates URL syntax, resolves DNS once, and verifies every resolved address. */
export async function assertAllowedUrl(raw: string, options: SsrfPolicyOptions = {}): Promise<{ url: URL; addresses: SsrfLookupEntry[] }> {
  const url = validateUrlSyntax(raw, options);
  const host = normalizeHostOrIp(url.hostname);
  const port = options.port ?? effectivePortForUrl(url);
  const ipKind = isIP(host);
  if (ipKind !== 0) {
    return { url, addresses: [{ address: host, family: ipKind }] };
  }

  const resolve = options.resolve ?? defaultResolve;
  let addresses: SsrfLookupEntry[];
  try {
    addresses = await resolve(host);
  } catch (err) {
    throw new SsrfGuardError('dns_error', `The host name could not be resolved: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (addresses.length === 0) {
    throw new SsrfGuardError('dns_error', 'The host name could not be resolved');
  }
  for (const entry of addresses) {
    assertAllowedIp(entry.address, { ...options, hostname: host, port });
  }
  return { url, addresses };
}

function makeLookup(policy: SsrfPolicyOptions, port: number, resolve: SsrfHostResolver): typeof dns.lookup {
  return ((hostname: string, options: dns.LookupOptions | number | undefined, callback: (...args: unknown[]) => void) => {
    const opts = typeof options === 'object' && options !== null ? options : {};
    const normalizedHost = normalizeHostOrIp(hostname);
    if (isMetadataHostname(normalizedHost)) {
      return callback(new SsrfGuardError('metadata', 'This address is a cloud metadata or link-local address and cannot be used'));
    }
    resolve(hostname).then(
      (list) => {
        try {
          if (list.length === 0) throw new SsrfGuardError('dns_error', 'The host name could not be resolved');
          for (const entry of list) {
            assertAllowedIp(entry.address, { ...policy, hostname: normalizedHost, port });
          }
        } catch (error) {
          return callback(error);
        }
        if (opts.all) return callback(null, list);
        return callback(null, list[0]!.address, list[0]!.family);
      },
      (error: unknown) => callback(error),
    );
  }) as typeof dns.lookup;
}

async function encodeBody(
  rawBody: RequestInit['body'],
  headers: Record<string, string>,
  stringBodyOnly: boolean,
): Promise<Buffer | undefined> {
  if (rawBody === undefined || rawBody === null) return undefined;
  if (typeof rawBody === 'string') return Buffer.from(rawBody, 'utf8');
  if (stringBodyOnly) throw new TypeError('The guarded fetch sends string bodies only');
  if (Buffer.isBuffer(rawBody)) return rawBody;
  if (rawBody instanceof Uint8Array) return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  if (rawBody instanceof ArrayBuffer) return Buffer.from(rawBody);
  if (ArrayBuffer.isView(rawBody)) return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  if (rawBody instanceof URLSearchParams) {
    if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
      headers['content-type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
    }
    return Buffer.from(rawBody.toString(), 'utf8');
  }
  if (rawBody instanceof ReadableStream) {
    const chunks: Uint8Array[] = [];
    const reader = rawBody.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) chunks.push(value);
    }
    return Buffer.concat(chunks);
  }
  throw new TypeError('Unsupported request body type for SSRF-guarded fetch');
}

function toFetchError(error: unknown): Error {
  if (error instanceof SsrfGuardError) return error;
  if (error instanceof Error && (error.name === 'AbortError' || error.name === 'TimeoutError')) return error;
  const wrapped = new TypeError('fetch failed');
  (wrapped as { cause?: unknown }).cause = error;
  return wrapped;
}

/** The operator proxy for `url`, connected by an address that passed the checks; null when the request goes out directly. */
async function operatorProxyFor(url: URL, port: number, resolve: SsrfHostResolver): Promise<ParsedOperatorProxy | null> {
  if (process.env.NODE_USE_ENV_PROXY !== '1') return null;
  const env = process.env;
  const httpProxy = env.http_proxy || env.HTTP_PROXY;
  const proxy = parseOperatorProxyUrl(url.protocol === 'https:' ? env.https_proxy || env.HTTPS_PROXY || httpProxy : httpProxy);
  if (!proxy || matchesNoProxy(url.hostname, port, env.no_proxy || env.NO_PROXY)) return null;
  return checkedOperatorProxy(proxy, { resolve });
}

/** `proxy` pinned to an address that passed the checks: it may be private, but neither metadata nor the cluster internal port. */
export async function checkedOperatorProxy(
  proxy: ParsedOperatorProxy,
  options: Pick<SsrfPolicyOptions, 'resolve' | 'blockClusterInternalPort' | 'clusterInternalPort'>,
): Promise<ParsedOperatorProxy> {
  const { addresses } = await assertAllowedUrl(`http://${isIP(proxy.host) === 6 ? `[${proxy.host}]` : proxy.host}:${proxy.port}`, {
    ...options,
    allowPrivate: true,
    port: proxy.port,
  });
  return { ...proxy, host: addresses[0]!.address };
}

/**
 * Prepares one request through the operator proxy; the caller creates it and attaches its listeners at once. When the operator lets the proxy resolve names (single-instance mode for
 * scopes that may reach private addresses; in cluster mode, FOLIO_CLUSTER_TRUST_OPERATOR_PROXY_DNS=1 for every scope but the
 * strictly public ones, `allowlist: false`), it gets the host name; a name this server can resolve is still refused when it points to metadata or the cluster internal port. Otherwise the
 * target is resolved and checked here, and the tunnel goes to that address, so the proxy cannot resolve it elsewhere.
 */
async function requestThroughProxy(
  proxy: ParsedOperatorProxy,
  url: URL,
  port: number,
  policy: SsrfPolicyOptions,
  resolve: SsrfHostResolver,
  init: { method: string; headers: Record<string, string>; signal: AbortSignal | undefined; timeout: number },
): Promise<() => http.ClientRequest> {
  const allowPrivate = policy.allowPrivate === true;
  // A strictly public scope is always checked here: the proxy may resolve a user's host name to a private address.
  const proxyResolves = isClusterMode()
    ? clusterConfig()?.trustOperatorProxyDns === true && (allowPrivate || policy.allowlist !== false)
    : allowPrivate;
  const host = url.hostname.replace(/^\[|\]$/g, '');
  let connectHost = host;
  if (proxyResolves) {
    await assertAllowedUrl(url.toString(), { ...policy, allowPrivate: true, port, resolve }).catch((err: unknown) => {
      if (!(err instanceof SsrfGuardError && err.code === 'dns_error')) throw err;
    });
  } else {
    connectHost = (await assertAllowedUrl(url.toString(), { ...policy, port, resolve })).addresses[0]!.address;
  }

  const { auth, path } = urlToHttpOptions(url);
  const headers: Record<string, string> = { ...init.headers };
  if (!Object.keys(headers).some((k) => k.toLowerCase() === 'host')) headers.host = url.host;
  const common = { method: init.method, signal: init.signal, timeout: init.timeout, ...(auth ? { auth } : {}) };

  if (url.protocol === 'http:' && proxyResolves) {
    const target = new URL(url);
    target.username = '';
    target.password = '';
    target.hash = '';
    if (proxy.authHeader) headers['proxy-authorization'] = proxy.authHeader;
    return () => http.request({ ...common, headers, host: proxy.host, port: proxy.port, path: target.toString(), agent: false });
  }

  const { socket, leftover } = await openOperatorConnectTunnel(proxy, connectHost, port, Math.min(init.timeout, 15_000), init.signal);
  // The request reports the failure; until it exists, a broken tunnel must not be an unhandled 'error'.
  socket.on('error', () => undefined);
  if (leftover.length > 0) socket.unshift(leftover);
  return () =>
    http.request({
      ...common,
      headers,
      path,
      createConnection: () =>
        url.protocol === 'https:' ? tls.connect({ socket, host, ...(isIP(host) === 0 ? { servername: host } : {}) }) : socket,
    });
}

/**
 * Creates a `fetch`-compatible function with connect-time DNS pinning and SSRF validation.
 * Literal IPs and metadata hostnames are validated before opening any socket; hostnames are
 * resolved once inside the custom `lookup` hook and every resolved address is verified.
 */
export function createSsrfGuardedFetch(options: SsrfGuardedFetchOptions = {}): typeof fetch {
  const resolveFn = options.resolve ?? defaultResolve;
  const socketTimeoutMs = options.socketTimeoutMs ?? 120_000;
  const maxRedirects = options.maxRedirects ?? 5;
  const policyRedirect = options.redirect ?? 'error';

  const executeHop = async (
    url: URL,
    method: string,
    headers: Record<string, string>,
    body: Buffer | undefined,
    signal: AbortSignal | undefined,
    redirectMode: 'error' | 'follow' | 'manual',
    redirectsLeft: number,
  ): Promise<Response> => {
    const port = effectivePortForUrl(url);
    validateUrlSyntax(url.toString(), { ...options, port });

    if (signal?.aborted) {
      throw signal.reason instanceof Error ? signal.reason : new DOMException('This operation was aborted', 'AbortError');
    }

    const reqHeaders: Record<string, string> = { 'accept-encoding': 'identity', ...headers };
    if (body !== undefined && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'content-length')) {
      reqHeaders['content-length'] = String(body.byteLength);
    }

    const lookup = makeLookup(options, port, resolveFn);
    const mod = url.protocol === 'https:' ? https : http;
    let proxied: (() => http.ClientRequest) | undefined;
    try {
      const proxy = await operatorProxyFor(url, port, resolveFn);
      if (proxy) proxied = await requestThroughProxy(proxy, url, port, options, resolveFn, { method, headers: reqHeaders, signal, timeout: socketTimeoutMs });
    } catch (error) {
      // Like fetch: an abort rejects with the caller's own reason, whatever it is.
      if (signal?.aborted && error === signal.reason) throw error;
      throw toFetchError(error);
    }

    const rawResponse = await new Promise<{ status: number; statusText: string; headers: Headers; res: http.IncomingMessage }>((resolve, reject) => {
      // agent: false prevents Node's keep-alive globalAgent from reusing sockets across policies or DNS rebinding.
      const req = proxied ? proxied() : mod.request(url, { method, headers: reqHeaders, lookup, signal, timeout: socketTimeoutMs, agent: false });
      req.on('response', (res) => {
        const responseHeaders = new Headers();
        for (const [key, value] of Object.entries(res.headers)) {
          if (Array.isArray(value)) for (const item of value) responseHeaders.append(key, item);
          else if (value !== undefined) responseHeaders.set(key, value);
        }
        resolve({ status: res.statusCode ?? 0, statusText: res.statusMessage ?? '', headers: responseHeaders, res });
      });
      req.on('timeout', () => req.destroy(new Error('The server did not answer in time')));
      req.on('error', (error) => reject(toFetchError(error)));
      req.end(body);
    });

    const { status, statusText, headers: responseHeaders, res } = rawResponse;
    if (status >= 300 && status < 400) {
      if (redirectMode === 'error') {
        res.resume();
        throw new TypeError('The server answered with a redirect, which is not followed');
      }
      const location = responseHeaders.get('location');
      if (redirectMode === 'follow' && location) {
        res.resume();
        if (redirectsLeft <= 0) {
          throw new SsrfGuardError('redirect', 'Too many redirects');
        }
        let nextUrl: URL;
        try {
          nextUrl = new URL(location, url);
        } catch {
          throw new SsrfGuardError('invalid_url', 'The server answered with an invalid redirect location');
        }
        const nextHeaders: Record<string, string> = {};
        const crossOrigin = nextUrl.origin !== url.origin;
        for (const [k, v] of Object.entries(headers)) {
          if (crossOrigin && CROSS_ORIGIN_STRIP_HEADERS.has(k.toLowerCase())) continue;
          nextHeaders[k] = v;
        }
        let nextMethod = method;
        let nextBody = body;
        if (status === 303 || ((status === 301 || status === 302) && method === 'POST')) {
          nextMethod = 'GET';
          nextBody = undefined;
          for (const k of Object.keys(nextHeaders)) {
            const low = k.toLowerCase();
            if (low === 'content-length' || low === 'content-type') delete nextHeaders[k];
          }
        }
        return executeHop(nextUrl, nextMethod, nextHeaders, nextBody, signal, redirectMode, redirectsLeft - 1);
      }
    }

    const empty = status === 204 || status === 205 || status === 304 || method === 'HEAD';
    if (empty) res.resume();
    return new Response(empty ? null : (Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>), {
      status,
      statusText,
      headers: responseHeaders,
    });
  };

  return (async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    let rawUrl: string;
    let method = init.method;
    let rawBody = init.body;
    let signal = init.signal ?? undefined;
    const headers: Record<string, string> = {};

    if (typeof input === 'string') {
      rawUrl = input;
    } else if (input instanceof URL) {
      rawUrl = input.toString();
    } else {
      rawUrl = input.url;
      method ??= input.method;
      signal ??= input.signal;
      input.headers.forEach((value, key) => {
        headers[key] = value;
      });
      if (rawBody === undefined && input.body !== null) {
        rawBody = Buffer.from(await input.arrayBuffer());
      }
    }

    if (init.headers) {
      new Headers(init.headers).forEach((value, key) => {
        headers[key] = value;
      });
    }

    const url = validateUrlSyntax(rawUrl, options);
    const body = await encodeBody(rawBody, headers, options.stringBodyOnly ?? false);
    const effectiveRedirect: 'error' | 'follow' | 'manual' =
      policyRedirect === 'error' ? 'error' : ((init.redirect as 'error' | 'follow' | 'manual' | undefined) ?? policyRedirect);

    return executeHop(url, (method ?? 'GET').toUpperCase(), headers, body, signal, effectiveRedirect, maxRedirects);
  }) as typeof fetch;
}
