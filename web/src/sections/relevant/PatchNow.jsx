import { useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'

export default function PatchNow() {
  useTick()
  const [limit, setLimit] = useState(5)
  const query = { kind: 'vuln', exploited: true, patch_status: 'parche_disponible', limit }
  const { data, error, loading } = useFetch('/api/events', query, { kinds: ['vuln'] })
  const events = data?.events || []
  return (
    <section className="section" id="parchea">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Urgente</p>
            <h2>Parchea hoy</h2>
            <p>Fallas que ya se están explotando y que tienen parche disponible.</p>
          </div>
        </div>
        {error && <div className="panel error">{error}</div>}
        {loading && !data && <div className="panel empty">Cargando…</div>}
        {data && !events.length && <div className="panel empty">No hay fallas explotadas con parche pendiente de revisar.</div>}
        <div>{events.map((e) => <EventCard key={e.id} e={e} />)}</div>
        {data?.next_before && limit < 500 && <p style={{ textAlign: 'center' }}><button className="btn" onClick={() => setLimit(limit + 20)}>Ver más</button></p>}
      </div>
    </section>
  )
}
