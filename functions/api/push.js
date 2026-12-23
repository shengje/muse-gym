// Web Push sending for MuseGym — VAPID (RFC 8292) + aes128gcm payload
// encryption (RFC 8291), implemented on WebCrypto so it runs in the Worker
// with no dependencies. Keys come from Worker secrets:
//   VAPID_PUBLIC_KEY   base64url uncompressed P-256 point (65 bytes)
//   VAPID_PRIVATE_KEY  base64url private scalar d (32 bytes)
//   VAPID_SUBJECT      optional, mailto: or https: contact (default below)

const enc = new TextEncoder()
export const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
export const unb64url = s => {
  const b64 = String(s).replace(/-/g, '+').replace(/_/g, '/')
  return Uint8Array.from(atob(b64 + '='.repeat((4 - b64.length % 4) % 4)), c => c.charCodeAt(0))
}
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let off = 0
  for (const p of parts) { out.set(p, off); off += p.length }
  return out
}

export const pushConfigured = env => !!(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY)

async function vapidPrivateKey(env) {
  const pub = unb64url(env.VAPID_PUBLIC_KEY)
  if (pub.length !== 65 || pub[0] !== 4) throw new Error('bad VAPID_PUBLIC_KEY')
  return crypto.subtle.importKey('jwk', {
    kty: 'EC', crv: 'P-256',
    x: b64url(pub.slice(1, 33)), y: b64url(pub.slice(33, 65)),
    d: env.VAPID_PRIVATE_KEY,
  }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
}

async function vapidHeader(env, endpoint) {
  const aud = new URL(endpoint).origin
  const header = b64url(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })))
  const claims = b64url(enc.encode(JSON.stringify({
    aud,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: env.VAPID_SUBJECT || 'mailto:muse-sjh@muse.ai',
  })))
  const unsigned = `${header}.${claims}`
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, await vapidPrivateKey(env), enc.encode(unsigned))
  return `vapid t=${unsigned}.${b64url(sig)}, k=${env.VAPID_PUBLIC_KEY}`
}

async function hkdf(salt, ikm, info, length) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits'])
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8))
}

// RFC 8291 aes128gcm: ephemeral ECDH against the subscription's p256dh,
// HKDF chain with the auth secret, single record (payloads here are tiny).
export async function encryptPayload(subscription, payloadText) {
  const uaPublic = unb64url(subscription.keys.p256dh)
  const authSecret = unb64url(subscription.keys.auth)
  const ephemeral = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', ephemeral.publicKey))
  const uaKey = await crypto.subtle.importKey(
    'raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: uaKey }, ephemeral.privateKey, 256))
  const ikm = await hkdf(authSecret, ecdhSecret,
    concat(enc.encode('WebPush: info\0'), uaPublic, asPublic), 32)
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16)
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12)
  const aesKey = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt'])
  // Plaintext ends with the 0x02 final-record delimiter (no extra padding).
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce }, aesKey, concat(enc.encode(payloadText), new Uint8Array([2]))))
  const header = concat(salt, new Uint8Array([0, 0, 0x10, 0]), new Uint8Array([asPublic.length]), asPublic)
  return concat(header, ciphertext)
}

// Sends one push. Returns the HTTP status from the push service; callers
// prune subscriptions on 404/410. fetchFn is injectable for tests.
export async function sendPush(env, subscription, payload, fetchFn = fetch) {
  const body = await encryptPayload(subscription, JSON.stringify(payload))
  const res = await fetchFn(subscription.endpoint, {
    method: 'POST',
    headers: {
      authorization: await vapidHeader(env, subscription.endpoint),
      'content-encoding': 'aes128gcm',
      'content-type': 'application/octet-stream',
      ttl: '300',
      urgency: 'high',
    },
    body,
  })
  return res.status
}

// ---------------------------------------------------------- subscriptions --
export async function ensurePushTable(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint TEXT PRIMARY KEY,
    device_id TEXT,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  )`).run()
}

export const cleanNext = v => (typeof v === 'string'
  ? v.replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120)
  : '')

export const restPayload = next => ({
  title: '休息結束 💪',
  body: cleanNext(next) || '該下一組了',
  tag: 'rest-timer',
})
export const testPayload = () => ({
  title: 'MuseGym',
  body: '測試通知 ✅ 休息結束時就會這樣提醒你',
  tag: 'test',
})

// Sends payload to subscriptions matching deviceId (plus rows with no device
// id, which predate device ids and belong to whoever asks), pruning dead
// endpoints. With no deviceId, sends to every subscription (test push).
export async function sendToSubscriptions(env, payload, deviceId = null, fetchFn = fetch) {
  await ensurePushTable(env)
  const { results } = deviceId
    ? await env.DB.prepare(
        'SELECT endpoint, p256dh, auth FROM push_subscriptions WHERE device_id = ? OR device_id IS NULL'
      ).bind(deviceId).all()
    : await env.DB.prepare('SELECT endpoint, p256dh, auth FROM push_subscriptions').all()
  let sent = 0
  for (const row of results || []) {
    try {
      const status = await sendPush(env,
        { endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } }, payload, fetchFn)
      if (status >= 200 && status < 300) sent++
      else if (status === 404 || status === 410)
        await env.DB.prepare('DELETE FROM push_subscriptions WHERE endpoint = ?').bind(row.endpoint).run()
    } catch { /* one dead endpoint must not block the others */ }
  }
  return sent
}
