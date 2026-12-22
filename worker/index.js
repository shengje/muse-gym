// MuseGym Worker entry — Workers static assets + API.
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

import { onRequest } from '../functions/api/[[path]].js'

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url)
    if (pathname === '/api' || pathname.startsWith('/api/')) {
      return onRequest({ request, env, ctx })
    }
    return env.ASSETS.fetch(request)
  },
}
