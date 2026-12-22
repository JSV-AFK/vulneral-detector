import { useState } from 'react'
import { useFetch, useTick } from '../../hooks.js'
import { ago } from '../../utils.js'
import './style.css'

const dayKey = (d) => d.toLocaleDateString('en-CA')  // AAAA-MM-DD en hora local
const dayName = (d) => d.toLocaleDateString('es-CO', { day: 'numeric', month: 'short' })

const when = (iso) => new Date(iso).toLocaleString('es-CO', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
const reported = (d) => (d.date_only ? dayName(new Date(d.reported_at)) : when(d.reported_at))
const lasted = (a, b) => {
  const min = Math.max(1, Math.round((Date.parse(b) - Date.parse(a)) / 60000))
  return min < 90 ? `${min} min` : min < 2880 ? `${(min / 60).toFixed(1)} h` : `${Math.round(min / 1440)} días`
}

export default function Cloud() {
  useTick()
  const [all, setAll] = useState(false)
  const { data, error } = useFetch('/api/cloud', {}, { kinds: ['infra'], every: 120000 })
  if (error) return <div className="panel error">{error}</div>
  if (!data) return <div className="panel empty">Cargando…</div>
  const days = Array.from({ length: data.days }, (_, i) => {
    const d = new Date()
    d.setDate(d.getDate() - (data.days - 1 - i))
    return d
  })
  const perDay = {}
  for (const [name, at] of data.reports) {
    const k = `${name}|${dayKey(new Date(at))}`
    perDay[k] = [...(perDay[k] || []), new Date(at).toLocaleTimeString('es-CO', { hour: '2-digit', minute: '2-digit' })]
  }
  const max = Math.max(1, ...Object.values(perDay).map((v) => v.length))
  return (
    <>
      <figure className="panel cl-chart">
        <figcaption>Cuándo reportó fallos cada proveedor · últimos {data.days} días</figcaption>
        {data.providers.map((p) => (
          <div key={p.name} className="cl-row">
            <span className="cl-name">{p.name}<small>{p.last ? `último: ${p.date_only ? dayName(new Date(p.last)) : when(p.last)}` : 'sin reportes'}</small></span>
            <div className="cl-days" role="img" aria-label={`${p.name}: ${p.count} fallos en ${data.days} días${p.last ? `, el último ${ago(p.last)}` : ''}`}>
              {days.map((d) => {
                const at = perDay[`${p.name}|${dayKey(d)}`] || []
                return (
                  <div key={dayKey(d)} className="cl-day" title={`${p.name} · ${dayName(d)}: ${at.length ? `${at.length} fallo(s), ${p.date_only ? 'solo publica el día' : `reportado(s) a las ${at.join(', ')}`}` : 'sin reportes'}`}>
                    {at.length > 0 && <i style={{ height: `${(at.length / max) * 100}%` }} />}
                  </div>
                )
              })}
            </div>
            <b>{p.count}</b>
          </div>
        ))}
        <div className="cl-row cl-axis" aria-hidden>
          <span /><div><span>{dayName(days[0])}</span><span>{dayName(days[Math.floor(days.length / 2)])}</span><span>hoy</span></div><span />
        </div>
        <p className="cl-note">Cada columna es un día; más alta, más fallos (máximo {max} en un día). Pasa el ratón para ver las horas.</p>
      </figure>
      {!data.incidents.length && <div className="panel empty">Sin fallos reportados todavía. El primer ciclo tarda unos minutos.</div>}
      {data.incidents.slice(0, all ? 40 : 3).map((e) => {
        const d = e.data
        return (
          <article key={e.id} className={`panel cl-item ${d.status === 'activo' ? 'live' : ''}`}>
            <span className={`chip ${d.status === 'activo' ? 'bad' : 'ok'}`}>{d.status === 'activo' ? 'Sigue activo' : 'Resuelto'}</span>
            <h3>{e.url ? <a href={e.url} target="_blank" rel="noreferrer">{e.title}</a> : e.title}</h3>
            <p>{e.source} · reportado el <b>{reported(d)}</b>
              {d.resolved_at && <> · resuelto el {when(d.resolved_at)}{d.resolved_at > d.reported_at && <> · duró {lasted(d.reported_at, d.resolved_at)}</>}</>}</p>
          </article>
        )
      })}
      {!all && data.incidents.length > 3 && <p style={{ textAlign: 'center' }}><button className="btn" onClick={() => setAll(true)}>Ver más fallos</button></p>}
    </>
  )
}
