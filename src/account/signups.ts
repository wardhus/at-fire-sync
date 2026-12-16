import { keys } from '../core/keys.ts'
import type { Store } from '../core/store.ts'
import { render } from '../http/render.ts'

export type Signups = { closed: boolean; allow: ReadonlySet<string> }

const didPattern = /^did:[a-z]+:[A-Za-z0-9._:%-]*[A-Za-z0-9._-]$/

// A typo must never leave a server that was meant to be closed open.
export function signupPolicy(env: Record<string, string | undefined> = process.env): Signups {
  const mode = env.SIGNUPS || 'open'
  if (mode !== 'open' && mode !== 'closed') throw new Error('SIGNUPS must be "open" or "closed".')
  const allow = new Set((env.SIGNUPS_ALLOW ?? '').split(/[\s,]+/).filter(Boolean))
  for (const did of allow)
    if (!didPattern.test(did))
      throw new Error('SIGNUPS_ALLOW must be a comma-separated list of DIDs, like did:plc:….')
  if (allow.size && mode !== 'closed')
    throw new Error('SIGNUPS_ALLOW only applies with SIGNUPS=closed.')
  return { closed: mode === 'closed', allow }
}

// An account that finished setup here stays admitted, including across a
// Sync reset, until its owner deletes it.
export async function admitted({ db, signups }: { db: Store; signups: Signups }, did: string) {
  return (
    !signups.closed ||
    signups.allow.has(did) ||
    !!(await db.get(keys.link(did))) ||
    !!(await db.get(keys.member(did)))
  )
}

export function signupsClosed() {
  return render(
    `<section class="sheet"><h1>This server isn’t accepting new accounts</h1>
       <p>Only accounts that are already set up here, or that the operator has added, can sign in.
       Nothing was created in your Atmosphere account.</p>
       <a href="/signin">Try another account</a></section>`,
    'standard',
    403,
  )
}
