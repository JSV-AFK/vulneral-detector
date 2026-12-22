import { useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'

const AREAS = [['', 'Todo'], ['ia', 'IA'], ['sistemas', 'Sistemas operativos'], ['web', 'Web y servidores'],
  ['librerias', 'Lenguajes y librerías'], ['nube', 'Nube y contenedores'], ['redes', 'Redes y cifrado'],
  ['movil', 'Navegadores y móviles'], ['otros', 'Otros']]
const STATES = [['', 'Cualquier estado'], ['parchada', 'Parchadas'], ['actualizada', 'Actualizadas, sin parche confirmado'],
  ['igual', 'Siguen igual']]

export default function Relevant() {
  useTick()
  const [area, setArea] = useState('')
  const [state, setState] = useState('')
  const [limit, setLimit] = useState(5)
  const { data, error, loading } = useFetch('/api/relevant', { area, state, limit }, { kinds: ['vuln'] })
  const events = data?.events || []
  const count = (map, k) => (k ? map?.[k] || 0 : Object.values(map || {}).reduce((a, b) => a + b, 0))
  const tabs = (label, items, value, set, map) => (
    <div className="tabs" role="tablist" aria-label={label} style={{ marginBottom: 14 }}>
      {items.map(([k, t]) => (
        <button key={k} role="tab" aria-selected={value === k} className="tab" onClick={() => { set(k); setLimit(5) }}>{t} · {count(map, k)}</button>
      ))}
    </div>
  )
  return (
    <section className="section" id="relevante">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Vulnerabilidades nuevas</p>
            <h2>Lo más relevante</h2>
            <p>Las críticas, altas, explotadas o de tu lista, y todo lo que toca a la IA. Cada una dice si ya se parchó, si hubo novedades o si sigue igual. <a href="#/ia/seguridad">Noticias de seguridad de IA</a></p>
          </div>
        </div>
        {tabs('Área', AREAS, area, setArea, data?.areas)}
        <div className="toolbar">
          <select className="select" value={state} onChange={(e) => { setState(e.target.value); setLimit(5) }} aria-label="Estado">
            {STATES.map(([k, t]) => <option key={k} value={k}>{t} · {count(data?.states, k)}</option>)}
          </select>
        </div>
        {error && <div className="panel error">{error}</div>}
        {loading && !data && <div className="panel empty">Cargando…</div>}
        {data && !events.length && <div className="panel empty">Nada relevante con estos filtros por ahora.</div>}
        <div>{events.map((e) => <EventCard key={e.id} e={e} state={e.state} />)}</div>
        {data?.total > events.length && limit < 500 && <p style={{ textAlign: 'center' }}><button className="btn" onClick={() => setLimit(limit + 20)}>Ver más</button></p>}
      </div>
    </section>
  )
}
