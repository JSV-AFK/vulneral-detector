import { useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'
import { KIND_LABEL } from '../../utils.js'
import './style.css'

export default function Directory() {
  useTick()
  const [kind, setKind] = useState('')
  const [q, setQ] = useState('')
  const { data, error, loading } = useFetch('/api/directory', { kind, q, limit: 100 }, { every: 120000 })
  const events = data?.events || []
  return (
    <section className="di-root section" id="directorio">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Lo más contundente</p>
            <h2>Directorio de hallazgos</h2>
            <p>Lista permanente de lo que tuvo peso real a nivel mundial: puntaje de {data?.min_score ?? 70} o más sobre 100. No caduca y cada entrada explica por qué está aquí.</p>
          </div>
        </div>
        <div className="toolbar">
          <div className="tabs" role="tablist" aria-label="Tipo">
            {[['', 'Todo'], ...Object.entries(KIND_LABEL)].map(([k, t]) => (
              <button key={k} role="tab" aria-selected={kind === k} className="tab" onClick={() => setKind(k)}>{t}</button>
            ))}
          </div>
          <input className="input" placeholder="Buscar en el directorio" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Buscar en el directorio" />
        </div>
        {error && <div className="panel error">{error}</div>}
        {loading && !data && <div className="panel empty">Cargando…</div>}
        {data && !events.length && <div className="panel empty">Aún no hay hallazgos con ese peso. Aparecerán aquí apenas ocurran.</div>}
        <div className="di-list">{events.map((e) => (
          <div key={e.id} className="di-item"><div className="di-score" title="Peso mundial sobre 100"><strong>{e.score}</strong><span>peso</span></div><EventCard e={e} showReasons /></div>
        ))}</div>
      </div>
    </section>
  )
}
