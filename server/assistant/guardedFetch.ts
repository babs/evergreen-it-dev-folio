/**
 * A small fetch for OpenAI-compatible servers whose connection is pinned to checked addresses.
 *
 * Delegates to the shared SSRF-guarded fetch (`server/net/ssrfGuard.ts`) with the assistant
 * scope policy (`endpointGuard.ts`), mapping SSRF refusals to `EndpointGuardError`. Every connection is opened for its
 * request alone, so none is reused that another policy opened. Redirects are never followed: a 3xx is an error, or the
 * caller's with `returnRedirects`.
 */
import { createSsrfGuardedFetch, SsrfGuardError } from '../net/ssrfGuard.js';
import { EndpointGuardError, ssrfPolicyForScope, type EndpointScope } from './endpointGuard.js';

export interface GuardedFetchOptions {
  /** Resolves a name to every address; tests inject a fake. Defaults to dns.lookup with `all: true`. */
  resolve?: (host: string) => Promise<Array<{ address: string; family: number }>>;
  /** Hands a 3xx to the caller, who checks the next address itself. Default: a 3xx is an error. */
  returnRedirects?: boolean;
  /** The operator named this host: a private address needs no FOLIO_CLUSTER_INTERNAL_ALLOWLIST entry. Metadata addresses and the cluster internal port stay refused. */
  allowPrivate?: boolean;
  /** Idle limit of the socket in ms. */
  socketTimeoutMs?: number;
}

/** A `fetch` for one URL policy: POST/GET with string bodies, streaming responses, no redirects. */
export function createGuardedFetch(scope: EndpointScope, options: GuardedFetchOptions = {}): typeof fetch {
  return (async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    // Evaluate policy per call so cluster-mode switches or allowlist updates take effect dynamically.
    const inner = createSsrfGuardedFetch({
      ...ssrfPolicyForScope(scope),
      ...(options.allowPrivate ? { allowPrivate: true } : {}),
      resolve: options.resolve,
      socketTimeoutMs: options.socketTimeoutMs ?? 120_000,
      redirect: options.returnRedirects ? 'manual' : 'error',
      stringBodyOnly: true,
    });
    try {
      return await inner(input, init);
    } catch (err) {
      if (err instanceof EndpointGuardError) throw err;
      if (err instanceof SsrfGuardError) throw new EndpointGuardError(err.message, err.code);
      throw err;
    }
  }) as typeof fetch;
}
