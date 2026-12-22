import { useState } from 'react'
import { useFetch, useTick } from '../../hooks.js'
import { url } from '../../api.js'
import { ago } from '../../utils.js'

const TYPES = [['', 'Todos'], ['hash', 'Hashes'], ['ip', 'IP'], ['url', 'URL'], ['paquete', 'Paquetes'], ['dominio', 'Dominios']]
const TYPE_LABEL = { hash: 'Hash', ip: 'IP', url: 'URL', paquete: 'Paquete', dominio: 'Dominio' }

function Copy({ value }) {
  const [done, setDone] = useState(false)
  return (
    <button className="btn sx-copy" onClick={async () => {
      try { await navigator.clipboard.writeText(value); setDone(true); setTimeout(() => setDone(false), 1500) } catch { window.prompt('Copia el valor:', value) }
    }}>{done ? 'Copiado' : 'Copiar'}</button>
  )
}

export default function Iocs() {
  useTick()
  const [type, setType] = useState('')
  const [q, setQ] = useState('')
  const [limit, setLimit] = useState(60)
  const { data, error, loading } = useFetch('/api/events', { kind: 'ioc', tag: type, q, limit }, { kinds: ['ioc'] })
  const rows = data?.events || []
  return (
    <div>
      <div className="toolbar">
        <div className="tabs" role="tablist">{TYPES.map(([k, t]) => <button key={k} role="tab" aria-selected={type === k} className="tab" onClick={() => { setType(k); setLimit(60) }}>{t}</button>)}</div>
        <input className="input" placeholder="Buscar hash, IP, dominio, familia o paquete" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Buscar indicador" />
        <a className="btn" href={url('/api/iocs/export', { type })} target="_blank" rel="noreferrer" title="Lista en texto plano, un valor por línea">Exportar lista</a>
      </div>
      {error && <div className="panel error">{error}</div>}
      {loading && !data && <div className="panel empty">Cargando…</div>}
      {data && !rows.length && <div className="panel empty">Sin indicadores todavía. Llegan de URLhaus, Feodo Tracker, MalwareBazaar y OpenSSF Malicious Packages.</div>}
      {rows.length > 0 && (
        <div className="panel sx-table" role="table" aria-label="Indicadores de compromiso">
          <div className="sx-tr head" role="row"><span>Tipo</span><span>Valor</span><span>Familia o etiqueta</span><span>Fuente</span><span>Visto</span><span /></div>
          {rows.map((e) => {
            const d = e.data || {}
            return (
              <div className="sx-tr" role="row" key={e.id}>
                <span><span className="chip">{TYPE_LABEL[d.ioc_type] || d.ioc_type}</span></span>
                <span className="sx-mono" title={d.value}>{e.url ? <a href={e.url} target="_blank" rel="noreferrer">{d.value}</a> : d.value}</span>
                <span>{d.family || (d.ecosystem ? d.ecosystem : '') || '·'}</span>
                <span className="sx-muted">{e.source}</span>
                <span className="sx-muted">{ago(e.published_at || e.detected_at)}</span>
                <span><Copy value={d.value} /></span>
              </div>
            )
          })}
        </div>
      )}
      {data?.next_before && <div className="sx-more"><button className="btn" onClick={() => setLimit(limit + 60)}>Ver más</button></div>}
      <p className="sx-note">Los indicadores envejecen. Úsalos para buscar en tus registros, no como lista de bloqueo permanente.</p>
    </div>
  )
}
