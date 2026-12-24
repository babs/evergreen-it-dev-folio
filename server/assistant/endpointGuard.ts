/**
 * Where an OpenAI-compatible provider may point (SSRF guard).
 *
 * Delegates core IP, metadata, CIDR allowlist, and cluster internal-port enforcement to
 * `server/net/ssrfGuard.ts`:
 *  - Cloud metadata and link-local addresses are refused for everyone in every mode.
 *  - In cluster mode, the cluster internal port is unconditionally refused on non-public
 *    addresses even for `instance` and `environment` scopes and even when allowlisted, and
 *    private/loopback targets require `FOLIO_CLUSTER_INTERNAL_ALLOWLIST`.
 *  - In single-instance (`off`) mode, `instance` and `environment` scopes may reach localhost
 *    and the LAN.
 *  - `space` and `user` scopes may use only public https URLs in every mode.
 */
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { isClusterMode } from '../cluster/index.js';
import {
  assertAllowedIp,
  isMetadataAddress,
  isMetadataHostname,
  isPublicAddress,
  SsrfGuardError,
  validateUrlSyntax,
  type SsrfErrorCode,
  type SsrfPolicyOptions,
} from '../net/ssrfGuard.js';

export { isMetadataAddress };

export type EndpointScope = 'user' | 'space' | 'instance' | 'environment';

/** The message is safe to show to the person who typed the URL. */
export class EndpointGuardError extends SsrfGuardError {
  constructor(message: string, code: SsrfErrorCode = 'invalid_url') {
    super(code, message);
    this.name = 'EndpointGuardError';
  }
}

export type HostResolver = (host: string) => Promise<string[]>;

function privateScope(scope: EndpointScope): boolean {
  return scope === 'user' || scope === 'space';
}

const metadataRefusal = (): EndpointGuardError =>
  new EndpointGuardError('This address is a cloud metadata or link-local address and cannot be used', 'metadata');
const privateRefusal = (): EndpointGuardError =>
  new EndpointGuardError('Only public https addresses can be used here; an instance admin can connect a private or local server', 'private_address');

/** Policy options passed to `server/net/ssrfGuard.ts` for a given assistant endpoint scope. */
export function ssrfPolicyForScope(scope: EndpointScope, opts: { enforceHttpsForRestricted?: boolean } = {}): SsrfPolicyOptions {
  if (privateScope(scope)) {
    return {
      allowlist: false,
      allowPrivate: false,
      httpsOnly: opts.enforceHttpsForRestricted ?? false,
      blockClusterInternalPort: isClusterMode(),
    };
  }
  const cluster = isClusterMode();
  return {
    allowlist: cluster,
    allowPrivate: !cluster,
    httpsOnly: false,
    blockClusterInternalPort: cluster,
  };
}

function mapGuardError(err: unknown, scope: EndpointScope): EndpointGuardError {
  if (err instanceof EndpointGuardError) return err;
  if (err instanceof SsrfGuardError) {
    if (err.code === 'metadata') return metadataRefusal();
    if (err.code === 'internal_port') return new EndpointGuardError(err.message, 'internal_port');
    if (privateScope(scope) && (err.code === 'private_address' || err.code === 'scheme')) return privateRefusal();
    return new EndpointGuardError(err.message, err.code);
  }
  return new EndpointGuardError(err instanceof Error ? err.message : String(err));
}

/** Syntax and literal-address checks, no network. Returns the URL without query, hash and trailing slash. */
export function validateBaseUrl(raw: unknown, scope: EndpointScope): string {
  if (typeof raw !== 'string' || !raw.trim()) throw new EndpointGuardError('Enter the base URL of the server');
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new EndpointGuardError('The base URL is not valid; expected something like https://host/v1');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new EndpointGuardError('The base URL must start with http:// or https://', 'scheme');
  }
  if (url.username || url.password) {
    throw new EndpointGuardError('The base URL must not contain a user name or password; enter the key separately');
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (isMetadataHostname(host)) throw metadataRefusal();
  if (privateScope(scope)) {
    if (url.protocol !== 'https:') throw privateRefusal();
    if (host === 'localhost' || host.endsWith('.localhost') || (isIP(host) && !isPublicAddress(host))) throw privateRefusal();
  }
  try {
    validateUrlSyntax(url.toString(), ssrfPolicyForScope(scope, { enforceHttpsForRestricted: true }));
  } catch (err) {
    throw mapGuardError(err, scope);
  }
  url.hash = '';
  url.search = '';
  return url.toString().replace(/\/+$/, '');
}

/** The per-address policy of a scope, applied to every address a name resolves to (also at connect time). */
export function assertAllowedAddress(address: string, scope: EndpointScope, opts: { hostname?: string; port?: number } = {}): void {
  try {
    assertAllowedIp(address, { ...ssrfPolicyForScope(scope), hostname: opts.hostname, port: opts.port });
  } catch (err) {
    throw mapGuardError(err, scope);
  }
}

const defaultResolver: HostResolver = async (host) => (await lookup(host, { all: true })).map((entry) => entry.address);

/**
 * The full check before a request: syntax, then DNS, every address. A name that does not resolve is refused for
 * restricted scopes (and in cluster mode) and left to the request for trusted single-instance scopes.
 */
export async function assertAllowedEndpoint(raw: string, scope: EndpointScope, resolve: HostResolver = defaultResolver): Promise<string> {
  const clean = validateBaseUrl(raw, scope);
  const parsed = new URL(clean);
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
  if (isIP(host)) return clean;
  let addresses: string[];
  try {
    addresses = await resolve(host);
  } catch {
    if (privateScope(scope) || isClusterMode()) {
      throw new EndpointGuardError('The host name of the base URL could not be resolved', 'dns_error');
    }
    return clean;
  }
  for (const address of addresses) assertAllowedAddress(address, scope, { hostname: host, port });
  return clean;
}
