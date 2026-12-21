import { useFetch } from '../../hooks.js'
import EventCard from '../../components/EventCard.jsx'

export default function Overview({ modules }) {
  const stats = useFetch('/api/stats', {}, { every: 60000 })
  const actors = useFetch('/api/actors', { limit: 1 }, { every: 300000 })
  const feed = useFetch('/api/events', { only_alerts: true, limit: 80 }, { every: 60000 })
  const t = stats.data?.totals || {}
  const l = stats.data?.last_24h || {}
  const day = (k) => Object.values(l[k] || {}).reduce((a, b) => a + b, 0)
  const secKinds = new Set(modules.flatMap((m) => m.kinds || []))
  const alerts = (feed.data?.events || []).filter((e) => secKinds.has(e.kind)).slice(0, 8)
  return (
    <div>
      <div className="sx-cards">
        {modules.filter((m) => m.kinds || m.id === 'actores').map((m) => {
          const total = m.id === 'actores' ? actors.data?.total : m.tagKey ? stats.data?.tag_totals?.[m.tagKey] : (m.kinds || []).reduce((a, k) => a + (t[k] || 0), 0)
          const d = m.id === 'actores' ? null : m.tagKey ? stats.data?.tag_24h?.[m.tagKey] : (m.kinds || []).reduce((a, k) => a + day(k), 0)
          return (
            <a key={m.id} className="sx-mod" href={`#/seguridad/${m.id}`}>
              <strong>{m.label}</strong>
              <span className="sx-muted">{m.short}</span>
              <span className="sx-mod-n"><b>{total ?? '·'}</b> en total{d !== null && <> · <b>{d}</b> en 24 h</>}</span>
            </a>
          )
        })}
      </div>
      <h3 className="sx-sub">Últimas alertas de seguridad</h3>
      {feed.data && !alerts.length && <div className="panel empty">Sin alertas de seguridad recientes.</div>}
      {alerts.map((e) => <EventCard key={e.id} e={e} />)}
    </div>
  )
}
