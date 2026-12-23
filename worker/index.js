// MuseGym Worker entry — Workers static assets + API + rest-timer Durable Object.
//
// Deployed as a Cloudflare Worker (not Pages): the built frontend in
// frontend/dist is served as static assets (binding ASSETS), and /api/*
// is handled by the same handler that used to run as a Pages Function
// (functions/api/[[path]].js, kept as the shared implementation so the
// backend tests keep importing it directly).
//
// wrangler.toml sets run_worker_first = ["/api/*"] so API requests always
// reach this Worker; everything else is served from assets first and only
// falls through to here for paths with no matching file, where we hand it
// back to ASSETS (which applies the SPA not_found_handling).
//
// RestTimerDO: one Durable Object per device (idFromName(deviceId)). The API
// handler books the end of a rest here; the object's alarm fires at that
// moment and sends the Web Push, even if the phone has the app closed.
// SQLite-backed, so it runs on the Workers Free plan.

import { onRequest } from '../functions/api/[[path]].js'
import { sendToSubscriptions, restPayload } from '../functions/api/push.js'

export class RestTimerDO {
  constructor(ctx, env) {
    this.ctx = ctx
    this.env = env
  }

  async fetch(request) {
    const { pathname } = new URL(request.url)
    if (pathname === '/schedule' && request.method === 'POST') {
      const { deviceId, endsAt, next } = await request.json()
      await this.ctx.storage.put('pending', { deviceId, endsAt, next: next || '' })
      await this.ctx.storage.setAlarm(endsAt)
      return Response.json({ ok: true })
    }
    if (pathname === '/cancel' && request.method === 'POST') {
      await this.ctx.storage.delete('pending')
      await this.ctx.storage.deleteAlarm()
      return Response.json({ ok: true })
    }
    return new Response('not found', { status: 404 })
  }

  async alarm() {
    const pending = await this.ctx.storage.get('pending')
    if (!pending) return
    // A newer rest re-booked this object after the alarm was set: wait for it.
    if (pending.endsAt > Date.now() + 1000) {
      await this.ctx.storage.setAlarm(pending.endsAt)
      return
    }
    await this.ctx.storage.delete('pending')
    await sendToSubscriptions(this.env, restPayload(pending.next), pending.deviceId)
  }
}

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url)
    if (pathname === '/api' || pathname.startsWith('/api/')) {
      return onRequest({ request, env, ctx })
    }
    return env.ASSETS.fetch(request)
  },
}
