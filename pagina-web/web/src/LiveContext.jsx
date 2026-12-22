import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { onLive, onLiveState, startLive } from './api.js'
import { beep } from './utils.js'
import { browserState, inQuietHours, loadPrefs, savePrefs, shouldNotify } from './prefs.js'

const Ctx = createContext(null)
export const useLiveCtx = () => useContext(Ctx)
const BASE_TITLE = 'Vulneral Detector'

async function showBrowserNotification(title, body, tag, url) {
  const opts = { body, tag, icon: './icon.svg', data: { url } }
  try {
    const reg = navigator.serviceWorker && (await navigator.serviceWorker.getRegistration())
    if (reg && reg.showNotification) { await reg.showNotification(title, opts); return true }
  } catch { /* se intenta el método directo */ }
  try { new Notification(title, opts); return true } catch { return false }
}

export function LiveProvider({ children }) {
  const [connected, setConnected] = useState(false)
  const [missed, setMissed] = useState(0)
  const [prefs, setPrefsState] = useState(loadPrefs)
  const [history, setHistory] = useState([])
  const [toasts, setToasts] = useState([])
  const [bstate, setBstate] = useState(browserState)
  const prefsRef = useRef(prefs)
  prefsRef.current = prefs
  const lastBeep = useRef(0)

  const setPrefs = useCallback((patch) => {
    setPrefsState((p) => { const n = typeof patch === 'function' ? patch(p) : { ...p, ...patch }; savePrefs(n); return n })
  }, [])

  const deliver = useCallback((event, why, opts = {}) => {
    const p = prefsRef.current
    const quiet = inQuietHours(p.quiet)
    const item = { id: `${event.id}:${Date.now()}`, event, why, at: new Date().toISOString(), read: false }
    setHistory((h) => [item, ...h.filter((x) => x.event.id !== event.id)].slice(0, 60))
    if (p.channels.toast || opts.force) {
      setToasts((t) => [item, ...t].slice(0, 4))
      setTimeout(() => setToasts((t) => t.filter((x) => x.id !== item.id)), 9000)
    }
    if ((p.channels.sound || opts.force) && !quiet && Date.now() - lastBeep.current > 2500) { lastBeep.current = Date.now(); beep() }
    if ((p.channels.browser || opts.force) && !quiet && browserState() === 'granted') {
      showBrowserNotification(`Alerta: ${event.title}`, event.source, event.id, event.url)
    }
  }, [])

  useEffect(() => {
    startLive()
    const offState = onLiveState(setConnected)
    const off = onLive(({ status, event }) => {
      if (status === 'replay') { if (event.alert) setMissed((n) => n + 1); return }
      if (status !== 'new' && status !== 'alerted' && status !== 'updated') return
      const verdict = shouldNotify(event, prefsRef.current, status)
      if (verdict) deliver(event, verdict.why)
    })
    return () => { off(); offState() }
  }, [deliver])

  const unread = history.filter((h) => !h.read).length
  useEffect(() => { document.title = unread ? `(${unread}) ${BASE_TITLE}` : BASE_TITLE }, [unread])

  const value = useMemo(() => ({
    connected, missed, prefs, setPrefs, history, toasts, unread, bstate,
    clearMissed: () => setMissed(0),
    markRead: () => setHistory((h) => h.map((x) => ({ ...x, read: true }))),
    clearHistory: () => setHistory([]),
    dismissToast: (id) => setToasts((t) => t.filter((x) => x.id !== id)),
    askBrowser: async () => {
      if (typeof Notification === 'undefined') return
      try { await Notification.requestPermission() } catch { /* el navegador lo bloqueó */ }
      const s = browserState(); setBstate(s)
      if (s === 'granted') setPrefs((p) => ({ ...p, channels: { ...p.channels, browser: true } }))
    },
    refreshBrowserState: () => setBstate(browserState()),
    sendTest: () => deliver({
      id: `prueba-${Date.now()}`, kind: 'vuln', severity: 'critical', alert: true, tags: [],
      title: 'Prueba: así se verá una alerta', source: 'Vulneral Detector', url: '', data: {},
    }, 'prueba', { force: true }),
  }), [connected, missed, prefs, setPrefs, history, toasts, unread, bstate, deliver])

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}
