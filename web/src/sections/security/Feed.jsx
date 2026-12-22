import { useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'

// Lista genérica de eventos de un módulo, con chips de filtro, búsqueda y "ver más".
export default function Feed({ kind, tag, chips = [], empty, alertsToggle = true, kinds }) {
  useTick()
  const [chip, setChip] = useState(0)
  const [q, setQ] = useState('')
  const [onlyAlerts, setOnlyAlerts] = useState(false)
  const [limit, setLimit] = useState(50)
  const c = chips[chip] || {}
  const query = { kind: c.kind || kind, tag: c.tag || tag, country: c.country, q: q || c.q, only_alerts: onlyAlerts, limit }
  const { data, error, loading } = useFetch('/api/events', query, { kinds: kinds || [c.kind || kind] })
  const events = data?.events || []
  return (
    <div>
      <div className="toolbar">
        {chips.length > 0 && (
          <div className="tabs" role="tablist">
            {chips.map((x, i) => <button key={x.label} role="tab" aria-selected={chip === i} className="tab" onClick={() => { setChip(i); setLimit(50) }}>{x.label}</button>)}
          </div>
        )}
        <input className="input" placeholder="Buscar" value={q} onChange={(e) => { setQ(e.target.value); setLimit(50) }} aria-label="Buscar" />
        {alertsToggle && <label className="sx-check"><input type="checkbox" checked={onlyAlerts} onChange={(e) => setOnlyAlerts(e.target.checked)} /> Solo alertas</label>}
      </div>
      {error && <div className="panel error">{error}</div>}
      {loading && !data && <div className="panel empty">Cargando…</div>}
      {data && !events.length && <div className="panel empty">{empty || 'Sin eventos con estos filtros.'}</div>}
      <div>{events.map((e) => <EventCard key={e.id} e={e} />)}</div>
      {data?.next_before && <div className="sx-more"><button className="btn" onClick={() => setLimit(limit + 50)}>Ver más</button></div>}
    </div>
  )
}
