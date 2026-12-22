import { useEffect, useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'
import { COUNTRY_LABEL } from '../../utils.js'
import './style.css'

export default function Diplomacy() {
  useTick()
  const [country, setCountry] = useState('')
  const [onlyAlerts, setOnlyAlerts] = useState(false)
  const [limit, setLimit] = useState(5)
  useEffect(() => {  // el planeta de la portada filtra esta sección
    const on = (e) => { setCountry(e.detail); setLimit(5) }
    window.addEventListener('vd:country', on)
    return () => window.removeEventListener('vd:country', on)
  }, [])
  const countries = useFetch('/api/countries', {}, { kinds: ['diplomacy'], every: 120000 })
  const { data, error, loading } = useFetch('/api/events', { kind: 'diplomacy', country, only_alerts: onlyAlerts, limit }, { kinds: ['diplomacy'] })
  const events = data?.events || []
  return (
    <section className="dp-root section" id="diplomacia" tabIndex={-1}>
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Crisis y anuncios</p>
            <h2>Diplomacia</h2>
            <p>Sanciones, aranceles, expulsión de embajadores, rupturas, ultimátums y comunicados oficiales de los países que vigilas.</p>
          </div>
          <label className="dp-check"><input type="checkbox" checked={onlyAlerts} onChange={(e) => setOnlyAlerts(e.target.checked)} /> Solo las de alto impacto</label>
        </div>
        <div className="dp-chips" role="tablist" aria-label="País">
          <button role="tab" aria-selected={!country} className={`dp-chip ${!country ? 'on' : ''}`} onClick={() => { setCountry(''); setLimit(5) }}>Todos</button>
          {(countries.data?.countries || []).map((c) => (
            <button key={c.key} role="tab" aria-selected={country === c.key} className={`dp-chip ${country === c.key ? 'on' : ''}`} onClick={() => { setCountry(c.key); setLimit(5) }}>
              {COUNTRY_LABEL[c.key] || c.key}<b>{c.count}</b>
            </button>
          ))}
        </div>
        {error && <div className="panel error">{error}</div>}
        {loading && !data && <div className="panel empty">Cargando…</div>}
        {data && !events.length && <div className="panel empty">Sin eventos diplomáticos con este filtro en las últimas horas.</div>}
        <div>{events.map((e) => <EventCard key={e.id} e={e} />)}</div>
        {data?.next_before && limit < 500 && <p style={{ textAlign: 'center' }}><button className="btn" onClick={() => setLimit(limit + 20)}>Ver más</button></p>}
      </div>
    </section>
  )
}
