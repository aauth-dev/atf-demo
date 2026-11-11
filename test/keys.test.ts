// Key discovery: one `aauth.atf-demo.key_fetch` event per outbound fetch.

import { beforeAll, describe, expect, it } from 'vitest'
import { env } from 'cloudflare:test'
import { resolveConfig } from '../src/config'
import type { EmitInput } from '../src/events'
import { clearKeyCache, keyResolverFor } from '../src/keys'
import { generateEd25519, installMockFetch, mockAgentProvider, type TestKey } from './helpers'

// Origins of their own, so this file's cache entries never meet gate.test.ts's.
const PROVIDER = 'https://keys-ap.test'
const UNREACHABLE = 'https://keys-unreachable.test'
const DWK = 'aauth-agent.json'

let providerKey: TestKey

beforeAll(async () => {
  installMockFetch()
  providerKey = await generateEd25519()
  mockAgentProvider(PROVIDER, providerKey)
  clearKeyCache()
})

describe('key discovery', () => {
  it('reports each fetch once, and a cached lookup not at all', async () => {
    const events: EmitInput[] = []
    const keys = keyResolverFor(resolveConfig(env), (event) => events.push(event))

    const key = await keys.resolveKey({ id: PROVIDER, dwk: DWK, kid: providerKey.publicJwk.kid })
    expect(key.kid).toBe(providerKey.publicJwk.kid)

    expect(events.map((e) => [e.event, e.doc, e.reason, e.ok, e.level])).toEqual([
      ['aauth.atf-demo.key_fetch', 'metadata', 'cold', true, 30],
      ['aauth.atf-demo.key_fetch', 'jwks', 'cold', true, 30],
    ])
    expect(events[0].url).toBe(`${PROVIDER}/.well-known/${DWK}`)
    expect(events[0].msg).toBe(`metadata fetch ok (cold): ${PROVIDER}/.well-known/${DWK}`)

    await keys.resolveKey({ id: PROVIDER, dwk: DWK, kid: providerKey.publicJwk.kid })
    expect(events).toHaveLength(2)
  })

  it('reports a failed fetch at level 40, and does not retry inside the floor', async () => {
    const events: EmitInput[] = []
    const keys = keyResolverFor(resolveConfig(env), (event) => events.push(event))

    await expect(keys.getJwks(UNREACHABLE, DWK)).rejects.toThrow()
    expect(events).toHaveLength(1)
    expect(events[0]).toMatchObject({
      event: 'aauth.atf-demo.key_fetch',
      level: 40,
      doc: 'metadata',
      reason: 'cold',
      ok: false,
    })

    // A second request inside the one-minute floor fetches nothing.
    const again = keyResolverFor(resolveConfig(env), (event) => events.push(event))
    await expect(again.getJwks(UNREACHABLE, DWK)).rejects.toThrow()
    expect(events).toHaveLength(1)
  })
})
