import { useEffect, useState } from 'react'
import { createPortal } from 'react-dom'
import EventCard from '../../components/EventCard.jsx'
import { useFetch } from '../../hooks.js'
import { getJSON } from '../../api.js'

const ORIGIN = { rusia: 'Rusia', china: 'China', iran: 'Irán', 'corea-del-norte': 'Corea del Norte', israel: 'Israel', vietnam: 'Vietnam', india: 'India', pakistan: 'Pakistán', turquia: 'Turquía', belarus: 'Bielorrusia', ucrania: 'Ucrania', 'estados-unidos': 'Estados Unidos' }
const TYPE = { apt: 'APT', ransomware: 'Ransomware' }

function Profile({ id, onClose }) {
  const [a, setA] = useState(null)
  const [err, setErr] = useState('')
  useEffect(() => {
    setA(null); setErr('')
    getJSON(`/api/actors/${encodeURIComponent(id)}`).then(setA).catch((e) => setErr(e.message))
  }, [id])
  useEffect(() => {
    const k = (e) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', k); return () => window.removeEventListener('keydown', k)
  }, [onClose])
  return createPortal(
    <div className="nm-overlay" onClick={onClose}>
      <aside className="nm-panel sx-profile" role="dialog" aria-label="Ficha del grupo" onClick={(e) => e.stopPropagation()}>
        <header><h3>{a?.name || 'Ficha del grupo'}</h3><button className="nm-x" aria-label="Cerrar" onClick={onClose}>×</button></header>
        <div className="nm-body">
          {err && <p className="error">{err}</p>}
          {!a && !err && <p className="nm-empty">Cargando…</p>}
          {a && (
            <>
              <div className="sx-chips">
                <span className="chip warn">{TYPE[a.type] || a.type}</span>
                {a.origin && <span className="chip">Origen probable: {ORIGIN[a.origin] || a.origin}</span>}
                {a.first_seen && <span className="chip">Desde {a.first_seen.slice(0, 4)}</span>}
                {a.victims_total != null && <span className="chip">{a.victims_total} víctimas</span>}
                <span className="chip">{a.source}</span>
              </div>
              {a.aliases?.length > 0 && <p className="sx-aliases"><b>También conocido como:</b> {a.aliases.join(', ')}</p>}
              <p className="sx-desc">{a.description}</p>
              {a.origin && <p className="sx-note">El origen sale de la descripción pública del grupo. Es una pista, no una atribución oficial.</p>}
              {a.tactics?.length > 0 && <><h4>Tácticas</h4><div className="sx-chips">{a.tactics.map((t) => <span key={t} className="chip">{t}</span>)}</div></>}
              {a.techniques?.length > 0 && (
                <>
                  <h4>Técnicas documentadas ({a.techniques.length})</h4>
                  <div className="sx-tech">{a.techniques.map((t) => (
                    <a key={t.id} href={`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`} target="_blank" rel="noreferrer"><b>{t.id}</b> {t.name}</a>
                  ))}</div>
                </>
              )}
              {a.software?.length > 0 && <><h4>Herramientas y malware</h4><div className="sx-chips">{a.software.map((s) => <span key={s.id || s.name} className="chip">{s.name}</span>)}</div></>}
              {a.sites?.length > 0 && <><h4>Sitios de filtración</h4><div className="sx-chips">{a.sites.map((s) => <span key={s} className="chip sx-mono">{s}</span>)}</div></>}
              <h4>Actividad reciente en este panel</h4>
              {a.recent_events?.length ? a.recent_events.map((e) => <EventCard key={e.id} e={e} />) : <p className="nm-empty">Ningún evento reciente menciona a este grupo.</p>}
              {a.references?.length > 0 && <><h4>Referencias</h4><ul className="sx-refs">{a.references.map((r) => <li key={r.url}><a href={r.url} target="_blank" rel="noreferrer">{r.name || r.url}</a></li>)}</ul></>}
            </>
          )}
        </div>
      </aside>
    </div>, document.body)
}

export default function Actors() {
  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [origin, setOrigin] = useState('')
  const [open, setOpen] = useState(null)
  const { data, error, loading } = useFetch('/api/actors', { q, type, origin, limit: 400 }, { every: 300000 })
  const list = data?.actors || []
  return (
    <div>
      <div className="toolbar">
        <div className="tabs" role="tablist">{[['', 'Todos'], ['apt', 'APT'], ['ransomware', 'Ransomware']].map(([k, t]) => <button key={k} role="tab" aria-selected={type === k} className="tab" onClick={() => setType(k)}>{t}</button>)}</div>
        <input className="input" placeholder="Buscar por nombre o alias (por ejemplo APT29 o lockbit)" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Buscar grupo" />
        <select className="select" value={origin} onChange={(e) => setOrigin(e.target.value)} aria-label="Origen probable">
          <option value="">Cualquier origen</option>
          {(data?.origins || []).map((o) => <option key={o} value={o}>{ORIGIN[o] || o}</option>)}
        </select>
      </div>
      {error && <div className="panel error">{error}</div>}
      {loading && !data && <div className="panel empty">Cargando…</div>}
      {data && !list.length && <div className="panel empty">El catálogo se llena con la primera lectura de MITRE ATT&CK y ransomware.live. Si acabas de arrancar, espera unos minutos y revisa Fuentes.</div>}
      {data && <p className="sx-count">{data.total} grupos</p>}
      <div className="sx-grid">
        {list.map((a) => (
          <button key={a.id} className="sx-card" onClick={() => setOpen(a.id)}>
            <span className="sx-card-top"><span className="chip warn">{TYPE[a.type] || a.type}</span>{a.origin && <span className="chip">{ORIGIN[a.origin] || a.origin}</span>}</span>
            <strong>{a.name}</strong>
            <span className="sx-muted">{(a.aliases || []).slice(0, 3).join(' · ') || 'Sin alias'}</span>
            <span className="sx-card-foot">
              {a.type === 'ransomware' ? <span>{a.victims_total != null ? `${a.victims_total} víctimas` : 'Ransomware'}</span> : <span>{a.techniques} técnicas · {a.software} herramientas</span>}
              {a.first_seen && <span>{a.first_seen.slice(0, 4)}</span>}
            </span>
          </button>
        ))}
      </div>
      {open && <Profile id={open} onClose={() => setOpen(null)} />}
    </div>
  )
}
