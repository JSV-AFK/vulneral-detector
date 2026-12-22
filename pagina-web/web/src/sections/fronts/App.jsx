import { useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'
import './style.css'

const FRONTS = [
  ['cyber', 'Ciberataques', 'Filtraciones masivas y víctimas de ransomware.'],
  ['disaster', 'Sismos y desastres', 'Sismos relevantes, con foco en Colombia, y alertas de desastres de la ONU.'],
  ['health', 'Brotes de salud', 'Avisos de brotes de la Organización Mundial de la Salud.'],
]

export default function Fronts() {
  useTick()
  const [kind, setKind] = useState('cyber')
  const [onlyAlerts, setOnlyAlerts] = useState(false)
  const [limit, setLimit] = useState(5)
  const { data, error, loading } = useFetch('/api/events', { kind, only_alerts: onlyAlerts, limit }, { kinds: [kind] })
  const stats = useFetch('/api/stats', {}, { every: 60000 })
  const events = data?.events || []
  const desc = FRONTS.find((f) => f[0] === kind)[2]
  return (
    <section className="fr-root section" id="frentes">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Más frentes</p>
            <h2>Otras amenazas con peso mundial</h2>
            <p>{desc}</p>
          </div>
          <label className="fr-check"><input type="checkbox" checked={onlyAlerts} onChange={(e) => setOnlyAlerts(e.target.checked)} /> Solo alta y crítica</label>
        </div>
        <div className="tabs" role="tablist" style={{ marginBottom: 14 }}>
          {FRONTS.map(([k, t]) => (
            <button key={k} role="tab" aria-selected={kind === k} className="tab" onClick={() => { setKind(k); setLimit(5) }}>{t} <small>{stats.data ? stats.data.totals?.[k] ?? 0 : '·'}</small></button>
          ))}
        </div>
        {error && <div className="panel error">{error}</div>}
        {loading && !data && <div className="panel empty">Cargando…</div>}
        {data && !events.length && <div className="panel empty">Sin eventos en este frente por ahora.</div>}
        <div>{events.map((e) => <EventCard key={e.id} e={e} />)}</div>
        {data?.next_before && limit < 500 && <p style={{ textAlign: 'center' }}><button className="btn" onClick={() => setLimit(limit + 20)}>Ver más</button></p>}
      </div>
    </section>
  )
}
