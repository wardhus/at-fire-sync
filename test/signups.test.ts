import { expect, test } from 'vitest'
import { hash } from '../src/core/crypto.ts'
import { keys } from '../src/core/keys.ts'
import { Store } from '../src/core/store.ts'
import type { Service } from '../src/app/service.ts'
import { revokeAccount } from '../src/account/revoke.ts'
import { signupPolicy } from '../src/account/signups.ts'
import { createLink } from '../src/firefox/link.ts'
import { browserCookie, pageHeaders, testApp } from './app.ts'

const did = 'did:plc:abcdefghijklmnopqrstuvwx'
const origin = 'https://sync.example.org'
const kid = '1700000000000-' + 'a'.repeat(22)
const proof = 'b'.repeat(43)
const closed = (...allow: string[]) => ({ closed: true, allow: new Set(allow) })

test('sign-up configuration fails closed on typos', () => {
  expect(signupPolicy({})).toEqual({ closed: false, allow: new Set() })
  expect(signupPolicy({ SIGNUPS: 'closed' }).closed).toBe(true)
  expect(
    signupPolicy({ SIGNUPS: 'closed', SIGNUPS_ALLOW: `${did}, did:web:example.org` }).allow,
  ).toEqual(new Set([did, 'did:web:example.org']))
  expect(() => signupPolicy({ SIGNUPS: 'close' })).toThrow()
  expect(() => signupPolicy({ SIGNUPS: 'closed', SIGNUPS_ALLOW: 'alice.example.org' })).toThrow()
  expect(() => signupPolicy({ SIGNUPS_ALLOW: did })).toThrow()
})

async function signIn(signups: Service['signups'], setup?: (db: Store) => Promise<void>) {
  const db = new Store(':memory:')
  const revoked: string[] = []
  const calls: string[] = []
  const oauth = {
    callback: async () => ({ session: { did } }),
    revoke: async (did: string) => void revoked.push(did),
  } as unknown as Service['oauth']
  try {
    const app = testApp(db, origin, {
      oauth,
      signups,
      getRemote: async () => async (method: string) => void calls.push(method),
    })
    await setup?.(db)
    await db.set(keys.state('fixture'), { appState: 'flow' })
    await db.set(keys.loginFlow(hash('flow')), { started: Date.now(), target: '/settings' })
    const response = await app.request('/callback?state=fixture', {
      headers: { cookie: '__Host-flow=flow', accept: 'text/html' },
    })
    return { response, revoked, calls, text: await response.text() }
  } finally {
    await db.close()
  }
}

test('closed sign-ups refuse an unknown account without a session or Space access', async () => {
  const { response, revoked, calls, text } = await signIn(closed('did:plc:someoneelse'))
  expect(response.status).toBe(403)
  expect(text).toContain('isn’t accepting new accounts')
  expect(response.headers.get('set-cookie') ?? '').not.toContain('__Host-session')
  expect(revoked).toEqual([did])
  expect(calls).toEqual([])
})

test.each([
  ['open sign-ups', { closed: false, allow: new Set<string>() }, undefined],
  ['an allowed DID', closed(did), undefined],
  [
    'an account already set up here',
    closed(),
    async (db: Store) => void (await createLink(db, did, origin, kid, proof)),
  ],
  [
    'an account that reset Sync',
    closed(),
    async (db: Store) => {
      await createLink(db, did, origin, kid, proof)
      await revokeAccount(db, did, 'pending')
      await revokeAccount(db, did, 'reset')
      // The fence against logins that started before the reset has passed.
      await db.del(keys.resetAt(did))
    },
  ],
])('%s can sign in', async (_name, signups, setup) => {
  const { response, revoked } = await signIn(signups, setup)
  expect(response.status).toBe(303)
  expect(response.headers.get('set-cookie')).toContain('__Host-session=')
  expect(revoked).toEqual([])
})

test('deleting an account ends its membership', async () => {
  const { response } = await signIn(closed(), async (db) => {
    await createLink(db, did, origin, kid, proof)
    await revokeAccount(db, did, 'pending')
    await revokeAccount(db, did, 'delete')
    await db.del(keys.deletedAt(hash(did)))
  })
  expect(response.status).toBe(403)
})

test('a browser session from before sign-ups closed cannot finish setup', async () => {
  const db = new Store(':memory:')
  const calls: string[] = []
  try {
    const app = testApp(db, origin, {
      signups: closed(),
      getRemote: async () => async (method: string) => void calls.push(method),
    })
    const cookie = await browserCookie(db, did)
    const page = await app.request('/connect', { headers: { cookie } })
    expect(page.status).toBe(403)
    expect(await page.text()).toContain('isn’t accepting new accounts')
    const headers = pageHeaders(origin, did, cookie)
    expect((await app.request('/begin', { method: 'POST', headers })).status).toBe(403)
    await db.set(keys.login(hash('transaction')), { did, browser: hash('fixture') }, 120)
    const finish = await app.request('/finish', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        transaction: 'transaction',
        kid,
        proof,
        challenge: 'c'.repeat(43),
        jwe: 'jwe',
      }),
    })
    expect(finish.status).toBe(403)
    expect(await db.get(keys.link(did))).toBeUndefined()
    expect(calls).toEqual([])
  } finally {
    await db.close()
  }
})

test('the sign-in page says when sign-ups are closed', async () => {
  const db = new Store(':memory:')
  try {
    const notice = 'isn’t accepting new accounts'
    const open = await testApp(db, origin).request('/signin')
    expect(await open.text()).not.toContain(notice)
    const shut = await testApp(db, origin, { signups: closed() }).request('/signin')
    expect(shut.status).toBe(200)
    expect(await shut.text()).toContain(notice)
  } finally {
    await db.close()
  }
})
