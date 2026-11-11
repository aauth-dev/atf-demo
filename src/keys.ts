// Key discovery: every metadata document and JWKS this resource fetches.
//
// Two paths fetch keys. `verifyToken` resolves the agent provider's key from
// `{iss}/.well-known/{dwk}` to check its signature over the agent token. And
// httpsig `verify()` resolves a signer's key under the `jwks_uri` scheme:
// POST /revoke accepts that scheme, and the gate verifies such a signature
// before refusing the scheme.
//
// Both go through `@hellocoop/httpsig` key resolvers built on one store.
// The resolver holds the policy of draft-hardt-httpbis-signature-key
// §Caching and Performance: a 5 s fetch timeout, redirects refused, a
// one-minute refetch floor that also holds after a failed fetch, one refresh
// on an unknown `kid`, `Cache-Control: max-age` honored down to the floor and
// capped at an hour. The store is per isolate and bounded: its keys are URLs
// taken from requests that have not been verified yet.

import {
  BoundedTtlCache,
  createKeyResolver,
  type KeyFetchEvent,
  type KeyResolver,
  type KeyStoreEntry,
} from '@hellocoop/httpsig'
import type { Config } from './config'
import type { EmitInput } from './events'

const keyStore = new BoundedTtlCache<KeyStoreEntry>(500)

/** Empty the discovery cache. For tests, which mint fresh provider keys. */
export function clearKeyCache(): void {
  keyStore.clear()
}

/**
 * A `fetch` that serves key discovery for agent providers named in the
 * dev-only `AGENT_PROVIDER_JWKS` override, and falls through to the network
 * for everything else. Absent the override this is the global fetch and
 * discovery works normally.
 */
export function discoveryFetch(config: Config): typeof fetch {
  const overrides = config.agentProviderJwks
  if (Object.keys(overrides).length === 0) return fetch

  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const href =
      typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const url = new URL(href)
    const jwks = overrides[url.origin]
    if (jwks) {
      // Serve both legs of `{iss}/.well-known/{dwk}` discovery: the metadata
      // document, and the JWKS its `jwks_uri` points at.
      if (url.pathname.startsWith('/.well-known/') && url.pathname.endsWith('.json')) {
        if (url.pathname === '/.well-known/jwks.json') {
          return Response.json(jwks)
        }
        return Response.json({
          issuer: url.origin,
          jwks_uri: `${url.origin}/.well-known/jwks.json`,
        })
      }
    }
    return fetch(input as RequestInfo, init)
  }) as typeof fetch
}

/** The `aauth.atf-demo.key_fetch` event for one metadata or JWKS fetch. */
export function keyFetchEvent(event: KeyFetchEvent): EmitInput {
  return {
    event: 'aauth.atf-demo.key_fetch',
    level: event.ok ? 30 : 40,
    msg: `${event.doc} fetch ${event.ok ? 'ok' : 'failed'} (${event.reason}): ${event.url}`,
    ...event,
  }
}

/**
 * The key resolver for one request. Resolvers share the store, so the cache
 * and the refetch floor hold across requests. Given `report`, every fetch is
 * reported through it as `aauth.atf-demo.key_fetch`; without it the resolver
 * is quiet, for callers with no request in hand.
 */
export function keyResolverFor(
  config: Config,
  report?: (input: EmitInput) => void
): KeyResolver {
  return createKeyResolver({
    store: keyStore,
    fetch: discoveryFetch(config),
    ...(report ? { onFetch: (event: KeyFetchEvent) => report(keyFetchEvent(event)) } : {}),
  })
}
