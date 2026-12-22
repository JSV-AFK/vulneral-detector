import { useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'
import { KIND_LABEL } from '../../utils.js'
import './style.css'

export default function Directory() {
  useTick()
  const [kind, setKind] = useState('')
  const [q, setQ] = useState('')
  const [shown, setShown] = useState(5)
  const { data, error, loading } = useFetch('/api/directory', { kind, q, limit: 100 }, { every: 120000 })
  const events = data?.events || []
  return (
    <div className="di-root">
        <div className="toolbar">
          <select className="select" value={kind} onChange={(e) => { setKind(e.target.value); setShown(5) }} aria-label="Tipo">
            {[['', 'Todos los tipos'], ...Object.entries(KIND_LABEL)].map(([k, t]) => <option key={k} value={k}>{t}</option>)}
          </select>
          <input className="input" placeholder="Buscar en el directorio" value={q} onChange={(e) => { setQ(e.target.value); setShown(5) }} aria-label="Buscar en el directorio" />
        </div>
        {error && <div className="panel error">{error}</div>}
        {loading && !data && <div className="panel empty">Cargando…</div>}
        {data && !events.length && <div className="panel empty">Aún no hay hallazgos con ese peso. Aparecerán aquí apenas ocurran.</div>}
        <div className="di-list">{events.slice(0, shown).map((e) => (
          <div key={e.id} className="di-item"><div className="di-score" title="Peso mundial sobre 100"><strong>{e.score}</strong><span>peso</span></div><EventCard e={e} showReasons /></div>
        ))}</div>
        {events.length > shown && <p style={{ textAlign: 'center' }}><button className="btn" onClick={() => setShown(shown + 20)}>Ver más</button></p>}
    </div>
  )
}
