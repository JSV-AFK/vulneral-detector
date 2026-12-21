import { useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'
import { PATCH_LABEL, SEV_LABEL, SEV_ORDER } from '../../utils.js'
import './style.css'

export default function Vulnerabilities() {
  useTick()
  const [tab, setTab] = useState('destacadas')
  const [q, setQ] = useState('')
  const [severity, setSeverity] = useState('')
  const [patch, setPatch] = useState('')
  const [limit, setLimit] = useState(60)
  const query = { kind: 'vuln', only_alerts: tab === 'destacadas', q, severity, patch_status: patch, limit }
  const { data, error, loading } = useFetch('/api/events', query, { kinds: ['vuln'] })
  const stats = useFetch('/api/stats', {}, { kinds: ['vuln'], every: 60000 })
  const counts = stats.data?.last_24h?.vuln || {}
  const total = stats.data?.totals?.vuln
  const events = data?.events || []
  return (
    <section className="vu-root section" id="vulnerabilidades">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Apartado principal</p>
            <h2>Vulnerabilidades</h2>
            <p>Todo lo que se registra, de cualquier producto, con su estado de parche y cuántas veces se actualizó. Las destacadas son las críticas, las explotadas y las de tu lista de vigilancia.</p>
          </div>
          <div className="tabs" role="tablist">
            {[['destacadas', 'Destacadas'], ['todas', 'Todas']].map(([k, t]) => (
              <button key={k} role="tab" aria-selected={tab === k} className="tab" onClick={() => { setTab(k); setLimit(60) }}>{t}</button>
            ))}
          </div>
        </div>
        <div className="vu-counts">
          {SEV_ORDER.filter((s) => s !== 'info').map((s) => (
            <button key={s} className={`vu-count sev-${s} ${severity === s ? 'on' : ''}`} onClick={() => setSeverity(severity === s ? '' : s)}>
              <strong>{counts[s] || 0}</strong><span>{SEV_LABEL[s]} · 24 h</span>
            </button>
          ))}
          <div className="vu-count static"><strong>{total ?? '·'}</strong><span>registradas en total</span></div>
        </div>
        <div className="toolbar">
          <input className="input" placeholder="Buscar por CVE, producto o palabra (por ejemplo php)" value={q} onChange={(e) => { setQ(e.target.value); setLimit(60) }} aria-label="Buscar vulnerabilidades" />
          <select className="select" value={patch} onChange={(e) => setPatch(e.target.value)} aria-label="Estado de parche">
            <option value="">Cualquier estado de parche</option>
            {Object.entries(PATCH_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          {(q || severity || patch) && <button className="btn" onClick={() => { setQ(''); setSeverity(''); setPatch('') }}>Limpiar filtros</button>}
        </div>
        {error && <div className="panel error">{error}</div>}
        {loading && !data && <div className="panel empty">Cargando…</div>}
        {data && !events.length && <div className="panel empty">No hay vulnerabilidades con estos filtros. {tab === 'destacadas' ? 'Prueba la pestaña Todas.' : 'El panel sigue escuchando.'}</div>}
        <div>{events.map((e) => <EventCard key={e.id} e={e} />)}</div>
        {data?.next_before && <div className="vu-more"><button className="btn" onClick={() => setLimit(limit + 60)}>Ver más</button></div>}
      </div>
    </section>
  )
}
