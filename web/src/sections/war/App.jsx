import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import { useFetch, useTick } from '../../hooks.js'
import { useLiveCtx } from '../../LiveContext.jsx'
import { ago, COUNTRY_LABEL, SEV_LABEL, tone } from '../../utils.js'
import './style.css'

const Globe = lazy(() => import('./Globe.jsx'))  // el mapa carga después del texto

function Count({ value }) {
  const [shown, setShown] = useState(0)
  const from = useRef(0)
  useEffect(() => {
    if (value == null) return
    const start = performance.now(), a = from.current
    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    let frame = requestAnimationFrame(function step(t) {
      const p = still ? 1 : Math.min(1, (t - start) / 900)
      from.current = Math.round(a + (value - a) * (1 - (1 - p) ** 3))
      setShown(from.current)
      if (p < 1) frame = requestAnimationFrame(step)
    })
    return () => cancelAnimationFrame(frame)
  }, [value])
  return value == null ? '·' : shown.toLocaleString('es-CO')
}

export default function WarRoom() {
  useTick()
  const live = useLiveCtx()
  const [focus, setFocus] = useState(null)
  const alerts = useFetch('/api/events', { only_alerts: true, limit: 9 }, { every: 60000 })
  const stats = useFetch('/api/stats', {}, { every: 60000 })
  const health = useFetch('/api/health', {}, { every: 60000 })
  const countries = useFetch('/api/countries', {}, { kinds: ['diplomacy'], every: 120000 })
  const diplomacy = useFetch('/api/events', { kind: 'diplomacy', limit: 100 }, { kinds: ['diplomacy'] })

  const counts = Object.fromEntries((countries.data?.countries || []).map((c) => [c.key, c.count]))
  const links = [...new Set((diplomacy.data?.events || []).flatMap((e) => {
    const c = (e.data?.country || []).filter((k) => COUNTRY_LABEL[k]).sort()
    return c.flatMap((a, i) => c.slice(i + 1).map((b) => `${a}|${b}`))
  }))].map((p) => p.split('|'))

  const go = useCallback((key) => {
    window.dispatchEvent(new CustomEvent('vd:country', { detail: key }))
    const target = document.getElementById('diplomacia')
    target?.scrollIntoView()
    target?.focus({ preventScroll: true })  // para que teclado y lector de pantalla sigan el salto
  }, [])

  const last = stats.data?.last_24h || {}
  const day = (k) => Object.values(last[k] || {}).reduce((a, b) => a + b, 0)
  const figures = [
    ['vulnerabilidades en 24 h', stats.data && day('vuln')],
    ['alertas en 24 h', stats.data?.alerts_24h, 'bad'],
    ['incidentes y caídas en 24 h', stats.data && day('cyber') + day('infra')],
    ['noticias de IA en 24 h', stats.data && day('ai')],
  ]
  const down = Object.entries(health.data?.sources || {}).filter(([, h]) => h.ok === false)

  return (
    <section className="war" id="top">
      <div className="war-wrap">
        <p className="eyebrow">Sala de guerra · en vivo</p>
        <h1>Todo lo que falla en el mundo</h1>
        {live.missed > 0 && (
          <div className="war-missed" role="status">
            Hubo {live.missed} {live.missed === 1 ? 'alerta' : 'alertas'} mientras no estabas conectado.
            <button className="btn" onClick={live.clearMissed}>Entendido</button>
          </div>
        )}
        {stats.error && <p className="error">{stats.error}</p>}
        <div className="war-grid">
          <aside className="war-box war-feed" aria-label="Alertas en vivo">
            <h2>Alertas en vivo</h2>
            <ul>
              {(alerts.data?.events || []).map((e) => (
                <li key={e.id} className={`tone-${tone(e)}`}>
                  <a href={e.url || undefined} target="_blank" rel="noreferrer">{e.title}</a>
                  <small>{SEV_LABEL[e.severity]} · {e.source} · {ago(e.detected_at)}</small>
                </li>
              ))}
            </ul>
            {alerts.data && !alerts.data.events.length && <p className="war-note">Sin alertas todavía.</p>}
          </aside>

          <div className="war-globe">
            <div className="war-radar">
              <Suspense fallback={<div className="war-loading">Cargando el planeta…</div>}>
                <Globe counts={counts} links={links} focus={focus} onSelect={go} />
              </Suspense>
            </div>
            <div className="war-countries">
              {Object.entries(COUNTRY_LABEL).map(([k, v]) => (
                <button key={k} onClick={() => go(k)} onPointerEnter={() => setFocus(k)} onPointerLeave={() => setFocus(null)}
                  onFocus={() => setFocus(k)} onBlur={() => setFocus(null)}>{v} <b>{counts[k] || 0}</b></button>
              ))}
            </div>
            <p className="war-note">Elige un país para ver sus problemas diplomáticos. Arrastra para girar.</p>
          </div>

          <aside className="war-side">
            {figures.map(([label, value, cls]) => (
              <div key={label} className={`war-box war-num ${cls || ''}`}><strong><Count value={value} /></strong><span>{label}</span></div>
            ))}
            <a className="war-box war-num" href="#fuentes">
              <strong className={down.length ? 'amber' : 'green'}>{health.data ? `${health.data.ok}/${health.data.total}` : '·'}</strong>
              <span>fuentes respondiendo{down.length ? ` · ${down.length} con fallo` : ''}</span>
            </a>
          </aside>
        </div>
      </div>
    </section>
  )
}
