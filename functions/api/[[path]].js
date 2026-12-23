// MuseGym backend — Cloudflare Worker API handler, single user, D1 storage.
// (Lives under functions/ for history; worker/index.js imports onRequest from here.)
//
// Implements the minimal contract the forked openGym frontend needs (see README):
//   GET  /api/health            GET  /api/config          POST /api/login/password
//   POST /api/register/password (first-run setup only)    POST /api/logout
//   GET  /api/me                GET  /api/data            PUT  /api/data (optimistic lock)
//   GET  /api/data/rev          GET  /api/token/data      PUT  /api/token/data (scoped + stamp)
//   Push (rest-timer alerts):   GET  /api/push/public-key POST /api/push/subscribe
//   POST /api/push/unsubscribe  GET  /api/push/status     POST /api/push/test
//   POST /api/push/rest-timer   POST /api/push/rest-timer/cancel
// Everything else 404s; the frontend hides coach/admin/media/passkey UI because
// /api/config never advertises those flags.
//
// Bindings / env (wrangler.toml + Worker secrets):
//   DB                D1 database binding (schema.sql)
//   REST_TIMER        Durable Object namespace; one object per device holds the
//                     pending rest-timer alarm (worker/index.js RestTimerDO)
//   SESSION_SECRET    required secret, HMAC key for the session cookie
//   INITIAL_PASSWORD  first-run only: invite code that gates /api/register/password;
//                     delete the secret after registering.
//   VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY  Web Push keys (see functions/api/push.js)

import { pushConfigured, ensurePushTable, sendToSubscriptions, testPayload, cleanNext } from './push.js'
//
// Security notes: password stored as PBKDF2-HMAC-SHA256, API tokens stored only as
// SHA-256 hashes, session cookie is an HMAC-signed expiry (no session table).
// SameSite=Lax + same-origin-only API is the CSRF posture; state-changing requests
// additionally require a same-origin Origin header when one is sent.

const USER_ID = 'u1'
const SESSION_DAYS = 30
const PBKDF2_ITERATIONS = 100_000
const HISTORY_KEEP = 50

const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...headers } })
const err = (status, error, extra = {}) => json({ error, ...extra }, status)

// ------------------------------------------------------------------ crypto --
const enc = new TextEncoder()
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)))
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0))
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('')

async function sha256Hex(text) {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(text)))
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(text)))
}

// Constant-time compare for equal-length strings (hashes / hex digests).
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS }, key, 256)
  return `pbkdf2$${PBKDF2_ITERATIONS}$${b64(salt)}$${b64(bits)}`
}

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$')
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false
  const iterations = Number(parts[1])
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 2_000_000) return false
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unb64(parts[2]), iterations }, key, 256)
  return timingSafeEqual(b64(bits), parts[3])
}

// ----------------------------------------------------------------- session --
async function sessionCookie(env) {
  const exp = Date.now() + SESSION_DAYS * 864e5
  const sig = await hmacHex(env.SESSION_SECRET, String(exp))
  return `session=${exp}.${sig}; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`
}
const clearCookie = 'session=; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=0'

async function authed(request, env) {
  const m = /(?:^|;\s*)session=(\d+)\.([0-9a-f]+)/.exec(request.headers.get('cookie') || '')
  if (!m || Number(m[1]) <= Date.now()) return false
  return timingSafeEqual(m[2], await hmacHex(env.SESSION_SECRET, m[1]))
}

async function tokenAuthed(request, env) {
  const m = /^Bearer\s+(.+)$/.exec(request.headers.get('authorization') || '')
  if (!m) return false
  const hash = await sha256Hex(m[1].trim())
  const row = await env.DB.prepare('SELECT id FROM tokens WHERE token_hash = ?').bind(hash).first()
  if (!row) return false
  // Best-effort last-used stamp; never block the request on it.
  try { await env.DB.prepare('UPDATE tokens SET last_used_at = ? WHERE id = ?').bind(Date.now(), row.id).run() } catch { /* ignore */ }
  return true
}

// -------------------------------------------------------------------- body --
async function readBody(request) {
  let text
  if ((request.headers.get('content-encoding') || '').includes('gzip')) {
    const stream = request.body.pipeThrough(new DecompressionStream('gzip'))
    text = await new Response(stream).text()
  } else {
    text = await request.text()
  }
  return text ? JSON.parse(text) : {}
}

// Same-origin guard for state-changing requests (browsers always send Origin on POST/PUT).
function originOK(request) {
  const origin = request.headers.get('origin')
  if (!origin) return true // non-browser client (token API); auth still applies
  try { return new URL(origin).host === new URL(request.url).host } catch { return false }
}

// ------------------------------------------------------------------- state --
const getDoc = env => env.DB.prepare('SELECT rev, wid, doc FROM state WHERE id = 1').first()

// Stamp a scoped token write so the phone's mergeStates cannot overwrite it with an
// older offline copy (stage-2 finding): routine _ts + per-field _f, edited.week /
// edited.dayPlan, and the document _ts all move to now. Only keys the writer sent
// are stamped; a writer that already stamped keeps the later of the two.
function stampScoped(incoming, now) {
  const out = { ...incoming }
  if (Array.isArray(out.routines)) {
    out.routines = out.routines.map(r => {
      if (!r || typeof r !== 'object') return r
      const _f = { ...(r._f || {}) }
      for (const k of Object.keys(r)) if (!k.startsWith('_')) _f[k] = Math.max(_f[k] || 0, now)
      return { ...r, _ts: Math.max(r._ts || 0, now), _f }
    })
  }
  const edited = { ...(out.edited || {}) }
  for (const k of ['week', 'dayPlan']) if (k in out) edited[k] = Math.max(edited[k] || 0, now)
  if (Object.keys(edited).length) out.edited = edited
  out._ts = Math.max(out._ts || 0, now)
  return out
}

async function putData(env, incoming, baseRev, baseWid, scoped) {
  if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming)) return err(400, 'bad state')
  const now = Date.now()
  const current = await getDoc(env)

  if (!current) {
    if (scoped) return err(409, 'not-synced') // phone must sync first; token never creates the doc
    const state = { ...incoming }
    delete state.active // an in-progress workout is device-local, never stored
    const wid = crypto.randomUUID()
    const doc = JSON.stringify(state)
    const res = await env.DB.prepare(
      'INSERT INTO state (id, rev, wid, doc, updated_at) VALUES (1, 1, ?, ?, ?) ON CONFLICT(id) DO NOTHING'
    ).bind(wid, doc, now).run()
    if (!res.meta.changes) { // lost a first-write race: report conflict with the winner's doc
      const winner = await getDoc(env)
      return err(409, 'conflict', { rev: winner.rev, wid: winner.wid, state: JSON.parse(winner.doc) })
    }
    await recordHistory(env, 1, wid, doc, now)
    return json({ ok: true, ts: now, rev: 1, wid })
  }

  if (baseRev !== current.rev || (baseWid && baseWid !== current.wid))
    return err(409, 'conflict', { rev: current.rev, wid: current.wid, state: JSON.parse(current.doc) })

  const currentState = JSON.parse(current.doc)
  const stamped = scoped ? stampScoped(incoming, now) : null
  const next = scoped
    ? {
        ...currentState, ...stamped,
        // edited is a stamp map, not a value: merge it so stamps for keys this
        // write did not touch survive.
        edited: { ...(currentState.edited || {}), ...(stamped.edited || {}) },
      }
    : { ...incoming }
  delete next.active
  const wid = crypto.randomUUID()
  const doc = JSON.stringify(next)
  // Optimistic lock: the UPDATE only lands if rev is still the one we checked.
  const res = await env.DB.prepare(
    'UPDATE state SET rev = rev + 1, wid = ?, doc = ?, updated_at = ? WHERE id = 1 AND rev = ?'
  ).bind(wid, doc, now, current.rev).run()
  if (!res.meta.changes) {
    const winner = await getDoc(env)
    return err(409, 'conflict', { rev: winner.rev, wid: winner.wid, state: JSON.parse(winner.doc) })
  }
  await recordHistory(env, current.rev + 1, wid, doc, now)
  return json({ ok: true, ts: now, rev: current.rev + 1, wid })
}

async function recordHistory(env, rev, wid, doc, now) {
  await env.DB.batch([
    env.DB.prepare('INSERT OR REPLACE INTO state_history (rev, wid, doc, created_at) VALUES (?, ?, ?, ?)').bind(rev, wid, doc, now),
    env.DB.prepare('DELETE FROM state_history WHERE rev <= ?').bind(rev - HISTORY_KEEP),
  ])
}

// ------------------------------------------------------------------ router --
export async function onRequest({ request, env }) {
  const path = new URL(request.url).pathname
  const method = request.method
  try {
    if (!env.SESSION_SECRET) return err(500, 'server not configured: SESSION_SECRET missing')
    if (!env.DB) return err(500, 'server not configured: DB binding missing')

    if (path === '/api/health') return json({ ok: true, users: 1, writable: true })

    if (path === '/api/config')
      return json({
        invite_only: true, allow_guest: false,
        signed_in: await authed(request, env),
        password_login: true, gzip_body: true, default_lang: 'zh-TW',
        push: pushConfigured(env),
      })

    if (method !== 'GET' && !originOK(request)) return err(403, 'bad origin')

    if (path === '/api/register/password' && method === 'POST') {
      const existing = await env.DB.prepare('SELECT id FROM auth WHERE id = 1').first()
      if (existing) return err(403, 'already registered')
      if (!env.INITIAL_PASSWORD) return err(403, 'setup disabled: INITIAL_PASSWORD not set')
      const b = await readBody(request)
      const name = String(b.name || '').trim()
      const password = String(b.password || '')
      // Invite code = INITIAL_PASSWORD, compared via hashes to stay constant-time.
      // Case-insensitive: the frontend invite input uppercases what the user types.
      const normCode = (s) => String(s || '').trim().toUpperCase()
      const codeOK = timingSafeEqual(await sha256Hex(normCode(b.code)), await sha256Hex(normCode(env.INITIAL_PASSWORD)))
      if (!codeOK) return err(401, 'bad invite code')
      if (!name || name.length > 40) return err(400, 'bad name')
      if ([...password].length < 8) return err(400, 'password too short')
      await env.DB.prepare('INSERT INTO auth (id, name, password_hash, created_at) VALUES (1, ?, ?, ?)')
        .bind(name, await hashPassword(password), Date.now()).run()
      return json({ user: { id: USER_ID, name, admin: false } }, 200, { 'set-cookie': await sessionCookie(env) })
    }

    if (path === '/api/login/password' && method === 'POST') {
      const b = await readBody(request)
      const row = await env.DB.prepare('SELECT name, password_hash FROM auth WHERE id = 1').first()
      const nameOK = row && String(b.name || '').trim().toLowerCase() === row.name.toLowerCase()
      // Verify against a dummy hash when the name is wrong, so timing does not leak it.
      const pwOK = await verifyPassword(String(b.password || ''), row?.password_hash ||
        'pbkdf2$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
      if (!nameOK || !pwOK) return err(401, 'bad credentials')
      return json({ user: { id: USER_ID, name: row.name, admin: false } }, 200, { 'set-cookie': await sessionCookie(env) })
    }

    if (path === '/api/logout') return json({ ok: true }, 200, { 'set-cookie': clearCookie })

    if (path === '/api/token/data') {
      if (!(await tokenAuthed(request, env))) return err(401, 'unauthorized')
      if (method === 'GET') {
        const doc = await getDoc(env)
        return doc ? json({ state: JSON.parse(doc.doc), rev: doc.rev, wid: doc.wid }) : err(409, 'not-synced')
      }
      if (method === 'PUT') {
        const b = await readBody(request)
        if (typeof b.baseRev !== 'number') return err(400, 'baseRev required')
        return putData(env, b.state, b.baseRev, b.baseWid, true)
      }
      return err(405, 'method not allowed')
    }

    // The VAPID public key is public information; serving it without a session
    // lets the settings screen (and health checks) read it before sign-in.
    if (path === '/api/push/public-key' && method === 'GET')
      return pushConfigured(env) ? json({ key: env.VAPID_PUBLIC_KEY }) : err(503, 'push not configured')

    // Everything below needs the session cookie.
    if (!(await authed(request, env))) return err(401, 'unauthorized')

    if (path === '/api/me') {
      const row = await env.DB.prepare('SELECT name FROM auth WHERE id = 1').first()
      if (!row) return err(401, 'unauthorized')
      return json({ user: { id: USER_ID, name: row.name, admin: false } })
    }
    if (path === '/api/data' && method === 'GET') {
      const doc = await getDoc(env)
      return doc ? json({ state: JSON.parse(doc.doc), rev: doc.rev, wid: doc.wid }) : json({ state: null, rev: 0, wid: null })
    }
    if (path === '/api/data/rev') {
      const doc = await getDoc(env)
      return json(doc ? { rev: doc.rev, wid: doc.wid } : { rev: 0, wid: null })
    }
    if (path === '/api/data' && method === 'PUT') {
      const b = await readBody(request)
      return putData(env, b.state, b.baseRev, b.baseWid, false)
    }

    // ------------------------------------------------------------ push --
    if (path.startsWith('/api/push/')) {
      if (!pushConfigured(env)) return err(503, 'push not configured')
      await ensurePushTable(env)

      if (path === '/api/push/subscribe' && method === 'POST') {
        const b = await readBody(request)
        const sub = b.subscription || {}
        const endpoint = String(sub.endpoint || '')
        const p256dh = String(sub.keys?.p256dh || '')
        const auth = String(sub.keys?.auth || '')
        let urlOk = false
        try { urlOk = new URL(endpoint).protocol === 'https:' } catch { /* stays false */ }
        if (!urlOk || endpoint.length > 2048 || !p256dh || !auth) return err(400, 'bad subscription')
        const deviceId = /^[A-Za-z0-9_-]{8,64}$/.test(b.deviceId || '') ? b.deviceId : null
        const now = Date.now()
        await env.DB.prepare(
          `INSERT INTO push_subscriptions (endpoint, device_id, p256dh, auth, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(endpoint) DO UPDATE SET device_id = excluded.device_id,
             p256dh = excluded.p256dh, auth = excluded.auth, updated_at = excluded.updated_at`
        ).bind(endpoint, deviceId, p256dh, auth, now, now).run()
        return json({ ok: true })
      }

      if (path === '/api/push/unsubscribe' && method === 'POST') {
        const b = await readBody(request)
        await env.DB.prepare('DELETE FROM push_subscriptions WHERE endpoint = ?')
          .bind(String(b.endpoint || '')).run()
        return json({ ok: true })
      }

      if (path === '/api/push/status' && method === 'GET') {
        const endpoint = new URL(request.url).searchParams.get('endpoint') || ''
        const row = await env.DB.prepare(
          'SELECT device_id FROM push_subscriptions WHERE endpoint = ?').bind(endpoint).first()
        return json({ subscribed: !!row, deviceId: row ? row.device_id : null })
      }

      if (path === '/api/push/test' && method === 'POST') {
        const sent = await sendToSubscriptions(env, testPayload())
        return json({ ok: true, sent })
      }

      if (path === '/api/push/rest-timer' && method === 'POST') {
        const b = await readBody(request)
        const seconds = Math.round(Number(b.seconds))
        if (!Number.isFinite(seconds) || seconds < 1 || seconds > 3600) return err(400, 'bad seconds')
        const deviceId = /^[A-Za-z0-9_-]{8,64}$/.test(b.deviceId || '') ? b.deviceId : 'default'
        if (!env.REST_TIMER) return err(503, 'rest timer not configured')
        const stub = env.REST_TIMER.get(env.REST_TIMER.idFromName(deviceId))
        const res = await stub.fetch('https://rest-timer/schedule', {
          method: 'POST',
          body: JSON.stringify({ deviceId, endsAt: Date.now() + seconds * 1000, next: cleanNext(b.next) }),
        })
        return json({ ok: res.ok })
      }

      if (path === '/api/push/rest-timer/cancel' && method === 'POST') {
        const b = await readBody(request)
        const deviceId = /^[A-Za-z0-9_-]{8,64}$/.test(b.deviceId || '') ? b.deviceId : 'default'
        if (env.REST_TIMER) {
          const stub = env.REST_TIMER.get(env.REST_TIMER.idFromName(deviceId))
          await stub.fetch('https://rest-timer/cancel', { method: 'POST' }).catch(() => {})
        }
        return json({ ok: true })
      }
    }
    return err(404, 'not found')
  } catch (e) {
    return err(500, 'internal error')
  }
}
