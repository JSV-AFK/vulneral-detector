import { useState } from 'react'
import { useFetch } from '../../hooks.js'

export default function Atlas() {
  const [q, setQ] = useState('')
  const { data, error, loading } = useFetch('/api/atlas', { q, limit: 300 }, { every: 300000 })
  const list = data?.techniques || []
  return (
    <div>
      <div className="toolbar"><input className="input" placeholder="Buscar técnica (por ejemplo prompt injection)" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Buscar técnica de IA" /></div>
      {error && <div className="panel error">{error}</div>}
      {loading && !data && <div className="panel empty">Cargando…</div>}
      {data && !list.length && <div className="panel empty">Catálogo vacío. Se llena con la primera lectura de MITRE ATLAS.</div>}
      <div className="sx-grid">
        {list.map((t) => (
          <a key={t.id} className="sx-card" href={t.url} target="_blank" rel="noreferrer">
            <span className="sx-card-top"><span className="chip">{t.id}</span>{t.tactics?.slice(0, 2).map((x) => <span key={x} className="chip warn">{x}</span>)}</span>
            <strong>{t.name}</strong>
            <span className="sx-muted sx-clamp">{t.description}</span>
          </a>
        ))}
      </div>
    </div>
  )
}
