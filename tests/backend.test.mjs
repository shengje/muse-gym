// Local logic tests for functions/api/[[path]].js — no Cloudflare, no network.
// D1 is faked with node:sqlite behind the prepare/bind/first/run/batch surface
// the function uses; schema comes from ../schema.sql so the two cannot drift.
// Run: node tests/backend.test.mjs   (Node >= 22 for node:sqlite + TS stripping)
import fs from 'node:fs'
import crypto from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { onRequest } from '../functions/api/[[path]].js'
import { mergeStates } from '../frontend/src/lib/sync-merge.ts'
import { sendToSubscriptions, restPayload, b64url, unb64url } from '../functions/api/push.js'

// ------------------------------------------------------------- fake D1 -----
function fakeD1() {
  const db = new DatabaseSync(':memory:')
  db.exec(fs.readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'))
  const wrap = (sql, params = []) => ({
    bind: (...p) => wrap(sql, p),
    first: async () => db.prepare(sql).get(...params) ?? null,
    run: async () => {
      const r = db.prepare(sql).run(...params)
      return { meta: { changes: Number(r.changes) } }
    },
    all: async () => ({ results: db.prepare(sql).all(...params) }),
    _exec: () => db.prepare(sql).run(...params),
  })
  return {
    prepare: sql => wrap(sql),
    batch: async stmts => stmts.map(s => s._exec()),
    _db: db,
  }
}

const DB = fakeD1()
const env = { DB, SESSION_SECRET: crypto.randomBytes(32).toString('hex'), INITIAL_PASSWORD: 'Mg-TestCode-123' }
// VAPID keys + a fake Durable Object namespace that records schedule/cancel.
const vapid = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
const vapidJwk = vapid.privateKey.export({ format: 'jwk' })
env.VAPID_PUBLIC_KEY = Buffer.concat([Buffer.from([4]), Buffer.from(vapidJwk.x, 'base64url'), Buffer.from(vapidJwk.y, 'base64url')]).toString('base64url')
env.VAPID_PRIVATE_KEY = vapidJwk.d
const doCalls = []
env.REST_TIMER = {
  idFromName: name => name,
  get: name => ({
    fetch: async (url, init) => { doCalls.push([name, new URL(url).pathname, init?.body ? JSON.parse(init.body) : null]); return Response.json({ ok: true }) },
  }),
}
const password = crypto.randomBytes(12).toString('base64url')
const token = crypto.randomBytes(32).toString('base64url')
// Seed the Muse token the way the README instructs: only its SHA-256 hash in D1.
DB._db.prepare('INSERT INTO tokens (id, name, token_hash, created_at) VALUES (?, ?, ?, ?)')
  .run('muse', 'Muse', crypto.createHash('sha256').update(token).digest('hex'), Date.now())

let cookie = ''
const results = []
const check = (name, cond, extra = '') => { results.push([name, !!cond]); console.log(`${cond ? 'PASS' : 'FAIL'} ${name} ${extra}`) }
async function req(method, path, bodyObj, headers = {}) {
  const init = { method, headers: { 'content-type': 'application/json', cookie, ...headers } }
  if (bodyObj !== undefined) init.body = typeof bodyObj === 'string' || bodyObj instanceof Uint8Array ? bodyObj : JSON.stringify(bodyObj)
  const res = await onRequest({ request: new Request('https://example.pages.dev' + path, init), env })
  const setCookie = res.headers.get('set-cookie')
  if (setCookie && headers.cookie === undefined) cookie = setCookie.split(';')[0]
  return { status: res.status, json: await res.json().catch(() => ({})) }
}
const tokenReq = (method, path, bodyObj) => req(method, path, bodyObj, { authorization: `Bearer ${token}`, cookie: '' })

const t0 = Date.now()
// 1. health/config/me before setup
let r = await req('GET', '/api/health'); check('health', r.status === 200 && r.json.ok)
r = await req('GET', '/api/config')
check('config flags', r.json.signed_in === false && r.json.password_login === true && r.json.allow_guest === false && r.json.default_lang === 'zh-TW')
r = await req('GET', '/api/me'); check('me unauthenticated 401', r.status === 401)
r = await req('POST', '/api/login/password', { name: 'tester', password }); check('login before register 401', r.status === 401)

// 2. first-run registration gated by INITIAL_PASSWORD invite code
r = await req('POST', '/api/register/password', { name: 'tester', password, code: 'wrong' })
check('register wrong invite code 401', r.status === 401)
r = await req('POST', '/api/register/password', { name: 'tester', password, code: env.INITIAL_PASSWORD.toUpperCase() })
check('register ok (invite code case-insensitive) + session cookie', r.status === 200 && cookie.startsWith('session='))
r = await req('POST', '/api/register/password', { name: 'other', password, code: env.INITIAL_PASSWORD })
check('second register 403', r.status === 403)
const authRow = DB._db.prepare('SELECT password_hash FROM auth WHERE id = 1').get()
check('password stored as PBKDF2 hash', authRow.password_hash.startsWith('pbkdf2$') && !authRow.password_hash.includes(password))

// 3. login: wrong password 401, right password ok
cookie = ''
r = await req('POST', '/api/login/password', { name: 'tester', password: 'wrong-password' })
check('login wrong password 401', r.status === 401)
r = await req('POST', '/api/login/password', { name: 'tester', password })
check('login ok + cookie', r.status === 200 && cookie.startsWith('session='))
r = await req('GET', '/api/me'); check('me after login', r.status === 200 && r.json.user.name === 'tester' && r.json.user.admin === false)
r = await req('GET', '/api/config'); check('config signed_in=true', r.json.signed_in === true)

// 4. token before first sync -> not-synced; bad token 401
r = await tokenReq('GET', '/api/token/data'); check('token GET before sync 409 not-synced', r.status === 409 && r.json.error === 'not-synced')
r = await req('GET', '/api/token/data', undefined, { authorization: 'Bearer nope', cookie: '' })
check('bad token 401', r.status === 401)
r = await tokenReq('PUT', '/api/token/data', { state: { routines: [] }, baseRev: 0 })
check('token PUT before sync 409 not-synced', r.status === 409 && r.json.error === 'not-synced')

// 5. phone initial PUT (with active workout that must be stripped) + GET roundtrip
const phoneState = {
  _ts: t0, unit: 'kg', active: { startedAt: t0 },
  routines: [{ id: 'push-a', name: 'Push A', _ts: t0, ex: [{ id: '0025', sets: 3, reps: 8, weight: 60 }] }],
  week: { mon: 'push-a' }, edited: { week: t0 }, workouts: [], bodyweight: [], customEx: [],
}
r = await req('PUT', '/api/data', { state: phoneState, stamped: true })
check('initial PUT rev=1', r.status === 200 && r.json.rev === 1, `rev=${r.json.rev}`)
const rev1 = r.json.rev, wid1 = r.json.wid
r = await req('GET', '/api/data')
check('GET roundtrip, active stripped', r.json.rev === 1 && r.json.state.routines[0].ex[0].weight === 60 && !('active' in r.json.state))
r = await req('GET', '/api/data/rev'); check('rev poll', r.json.rev === 1 && r.json.wid === wid1)

// 6. stale baseRev -> 409 with server doc
r = await req('PUT', '/api/data', { state: { ...phoneState, _ts: t0 + 1000 }, stamped: true, baseRev: 99 })
check('stale baseRev 409 + server state', r.status === 409 && r.json.error === 'conflict' && r.json.state.routines.length === 1)

// 7. token scoped write WITHOUT client stamps — server must stamp (stage-2 lesson)
r = await tokenReq('GET', '/api/token/data'); check('token GET state', r.status === 200 && r.json.rev === 1)
const editedRoutine = { id: 'push-a', name: 'Push A', _ts: t0, ex: [{ id: '0025', sets: 3, reps: 8, weight: 62.5 }] }
r = await tokenReq('PUT', '/api/token/data', { state: { routines: [editedRoutine] }, baseRev: 1, baseWid: wid1 })
check('token PUT routine rev=2', r.status === 200 && r.json.rev === 2, `rev=${r.json.rev}`)
const rev2 = r.json.rev
r = await tokenReq('GET', '/api/token/data')
check('scoped write preserved other keys', r.json.state.week.mon === 'push-a' && r.json.state.routines[0].ex[0].weight === 62.5)
check('server stamped routine _ts/_f', r.json.state.routines[0]._ts > t0 && r.json.state.routines[0]._f.ex > t0)
check('edited stamps preserved', r.json.state.edited.week === t0)

// 8. phone polls/pulls the new routine
r = await req('GET', '/api/data/rev'); check('phone rev poll sees rev=2', r.json.rev === rev2)
r = await req('GET', '/api/data'); check('phone pull sees 62.5kg', r.json.state.routines[0].ex[0].weight === 62.5)

// 9. KEY: phone offline with old state logs a workout, pushes stale -> 409 ->
//    real mergeStates -> token routine AND phone workout both survive.
const offlinePhone = JSON.parse(JSON.stringify(phoneState)); delete offlinePhone.active
offlinePhone._ts = Date.now() + 60000
offlinePhone.workouts = [{ id: 'w1', day: '2026-12-22', _ts: offlinePhone._ts, ex: [{ id: '0025', sets: [{ w: 60, r: 8 }] }] }]
r = await req('PUT', '/api/data', { state: offlinePhone, stamped: true, baseRev: rev1, baseWid: wid1 })
check('offline phone stale push 409', r.status === 409 && r.json.rev === rev2)
const merged = mergeStates(offlinePhone, r.json.state)
check('merge keeps token routine 62.5kg', merged.routines.find(x => x.id === 'push-a')?.ex[0].weight === 62.5,
  `weight=${merged.routines.find(x => x.id === 'push-a')?.ex[0].weight}`)
check('merge keeps phone workout', merged.workouts.some(w => w.id === 'w1'))
r = await req('PUT', '/api/data', { state: merged, stamped: true, baseRev: rev2 })
check('merged re-push rev=3', r.status === 200 && r.json.rev === 3)
const rev3 = r.json.rev, wid3 = r.json.wid

// 10. gzip PUT body (config advertises gzip_body)
const gzState = { ...merged, _ts: Date.now() + 120000 }
const gzBody = new Uint8Array(await new Response(
  new Blob([JSON.stringify({ state: gzState, stamped: true, baseRev: rev3, baseWid: wid3 })])
    .stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer())
r = await req('PUT', '/api/data', gzBody, { 'content-encoding': 'gzip' })
check('gzip PUT rev=4', r.status === 200 && r.json.rev === 4)

// 11. history kept, capped logic present
const hist = DB._db.prepare('SELECT COUNT(*) AS n FROM state_history').get()
check('state_history rows recorded', hist.n === 4, `n=${hist.n}`)

// 12. unknown endpoint 404, cross-origin POST 403
r = await req('GET', '/api/coach/whatever'); check('unknown endpoint 404', r.status === 404)
r = await req('POST', '/api/logout', {}, { origin: 'https://evil.example' })
check('cross-origin POST 403', r.status === 403)

// 12b. push: public key, subscribe, status, rest-timer schedule/cancel, send + decrypt
r = await req('GET', '/api/config'); check('config push=true', r.json.push === true)
r = await req('GET', '/api/push/public-key')
check('push public-key', r.status === 200 && r.json.key === env.VAPID_PUBLIC_KEY)
// A fake browser subscription: real P-256 keys so payload encryption is genuine.
const ua = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
const uaJwk = ua.privateKey.export({ format: 'jwk' })
const uaPublic = Buffer.concat([Buffer.from([4]), Buffer.from(uaJwk.x, 'base64url'), Buffer.from(uaJwk.y, 'base64url')])
const authSecret = crypto.randomBytes(16)
const subscription = {
  endpoint: 'https://push.example.test/send/abc123',
  keys: { p256dh: uaPublic.toString('base64url'), auth: authSecret.toString('base64url') },
}
r = await req('POST', '/api/push/subscribe', { subscription, deviceId: 'phone-device-1' })
check('push subscribe ok', r.status === 200 && r.json.ok)
r = await req('POST', '/api/push/subscribe', { subscription: { endpoint: 'http://insecure.test/x', keys: subscription.keys } })
check('push subscribe rejects http endpoint', r.status === 400)
r = await req('GET', '/api/push/status?endpoint=' + encodeURIComponent(subscription.endpoint))
check('push status subscribed + deviceId', r.json.subscribed === true && r.json.deviceId === 'phone-device-1')
r = await req('GET', '/api/push/status?endpoint=' + encodeURIComponent('https://push.example.test/none'))
check('push status unknown endpoint', r.json.subscribed === false)
r = await req('POST', '/api/push/rest-timer', { seconds: 120, deviceId: 'phone-device-1', next: '器械胸推 68.5 kg × 10' })
check('rest-timer scheduled on device DO', r.status === 200 && doCalls.at(-1)[0] === 'phone-device-1' && doCalls.at(-1)[1] === '/schedule' && doCalls.at(-1)[2].next.includes('68.5'))
r = await req('POST', '/api/push/rest-timer', { seconds: 99999, deviceId: 'phone-device-1' })
check('rest-timer rejects absurd seconds', r.status === 400)
r = await req('POST', '/api/push/rest-timer/cancel', { deviceId: 'phone-device-1' })
check('rest-timer cancel', r.status === 200 && doCalls.at(-1)[1] === '/cancel')
// Due send: mock the push service, capture the encrypted body, decrypt it the
// way the browser would (RFC 8291 receiver side) and check the payload.
let captured = null
const mockFetch = async (url, init) => { captured = { url, init }; return new Response(null, { status: 201 }) }
const sent = await sendToSubscriptions(env, restPayload('器械胸推 68.5 kg × 10'), 'phone-device-1', mockFetch)
check('push send to device subscription', sent === 1 && captured.url === subscription.endpoint)
check('push VAPID authorization header', /^vapid t=[\w-]+\.[\w-]+\.[\w-]+, k=/.test(captured.init.headers.authorization))
{
  const body = Buffer.from(captured.init.body)
  const salt = body.subarray(0, 16), asPublic = body.subarray(21, 86), ciphertext = body.subarray(86)
  const asKey = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: asPublic.subarray(1, 33).toString('base64url'), y: asPublic.subarray(33, 65).toString('base64url') }, format: 'jwk' })
  const ecdh = crypto.diffieHellman({ privateKey: ua.privateKey, publicKey: asKey })
  const ikm = Buffer.from(crypto.hkdfSync('sha256', ecdh, authSecret, Buffer.concat([Buffer.from('WebPush: info\0'), uaPublic, asPublic]), 32))
  const cek = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, 'Content-Encoding: aes128gcm\0', 16))
  const nonce = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, 'Content-Encoding: nonce\0', 12))
  const decipher = crypto.createDecipheriv('aes-128-gcm', cek, nonce)
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16))
  const plain = Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - 16)), decipher.final()])
  const payload = JSON.parse(plain.subarray(0, plain.length - 1).toString())
  check('push payload decrypts (RFC 8291)', payload.title.includes('休息結束') && payload.body.includes('68.5') && payload.tag === 'rest-timer')
}
// Dead endpoint (410) is pruned.
const goneFetch = async () => new Response(null, { status: 410 })
await sendToSubscriptions(env, restPayload(''), 'phone-device-1', goneFetch)
r = await req('GET', '/api/push/status?endpoint=' + encodeURIComponent(subscription.endpoint))
check('push 410 endpoint pruned', r.json.subscribed === false)

// 13. logout
r = await req('POST', '/api/logout'); check('logout ok', r.status === 200)
cookie = ''
r = await req('GET', '/api/me'); check('me after logout 401', r.status === 401)

const failed = results.filter(x => !x[1])
console.log(`\n${results.length - failed.length}/${results.length} passed`)
process.exit(failed.length ? 1 : 0)
