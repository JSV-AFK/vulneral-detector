// Acceso a la API y al flujo en vivo. Funciona con el servidor en el mismo origen o en otro (?api=https://...).
const params = new URLSearchParams(location.search)
const safe = (fn, d) => { try { return fn() } catch { return d } }

const savedApi = safe(() => localStorage.getItem('vd_api'), '') || ''
if (params.get('api')) safe(() => localStorage.setItem('vd_api', params.get('api')))
export const API_BASE = (params.get('api') || savedApi || import.meta.env.VITE_API_BASE || '').replace(/\/$/, '')

if (params.get('token')) safe(() => localStorage.setItem('vd_token', params.get('token')))
const TOKEN = params.get('token') || safe(() => localStorage.getItem('vd_token'), '') || ''

export function url(path, query = {}) {
  const u = new URL(API_BASE + path, location.href)
  Object.entries(query).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== '' && v !== false) u.searchParams.set(k, v) })
  if (TOKEN) u.searchParams.set('token', TOKEN)
  return u.toString()
}

export async function getJSON(path, query) {
  const r = await fetch(url(path, query))
  if (!r.ok) throw new Error(r.status === 401 ? 'Falta el token de acceso' : `Error ${r.status}`)
  return r.json()
}

// Emisor simple de eventos en vivo, con una sola conexión SSE compartida.
const listeners = new Set()
const stateListeners = new Set()
let source = null
export function startLive() {
  if (source) return
  const connect = () => {
    source = new EventSource(url('/stream'))
    source.onopen = () => stateListeners.forEach((f) => f(true))
    source.onerror = () => stateListeners.forEach((f) => f(false))
    source.addEventListener('event', (m) => {
      try { const d = JSON.parse(m.data); listeners.forEach((f) => f(d)) } catch { /* mensaje ilegible */ }
    })
  }
  connect()
}
export const onLive = (fn) => { listeners.add(fn); return () => listeners.delete(fn) }
export const onLiveState = (fn) => { stateListeners.add(fn); return () => stateListeners.delete(fn) }
