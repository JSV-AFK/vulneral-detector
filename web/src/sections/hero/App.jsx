import { useLiveCtx } from '../../LiveContext.jsx'
import { useFetch } from '../../hooks.js'
import './style.css'

function Stat({ value, label, tone }) {
  return <div className={`hero-stat ${tone || ''}`}><strong>{value ?? '·'}</strong><span>{label}</span></div>
}

export default function Hero() {
  const live = useLiveCtx()
  const stats = useFetch('/api/stats', {}, { every: 60000, kinds: ['vuln', 'diplomacy', 'market', 'cyber', 'infra', 'disaster', 'health'] })
  const health = useFetch('/api/health', {}, { every: 60000 })
  const dir = useFetch('/api/directory', { limit: 500 }, { every: 120000 })
  const last = stats.data?.last_24h || {}
  const sum = (k) => Object.values(last[k] || {}).reduce((a, b) => a + b, 0)
  const other = ['cyber', 'infra', 'disaster', 'health'].reduce((a, k) => a + sum(k), 0)
  return (
    <section className="hero-root" id="top">
      <div className="wrap">
        <p className="eyebrow">Monitor de amenazas con peso mundial</p>
        <h1>Todo lo que sale mal en el mundo, en una sola pantalla.</h1>
        <p className="hero-sub">Vulnerabilidades, caídas de monedas, crisis diplomáticas, ciberataques, caídas de nube, sismos y brotes. Se actualiza solo y avisa aquí mismo, sin pasar por ninguna app de mensajería.</p>
        {live.missed > 0 && (
          <div className="hero-missed" role="status">
            Hubo {live.missed} {live.missed === 1 ? 'alerta' : 'alertas'} mientras no estabas conectado.
            <button className="btn" onClick={live.clearMissed}>Entendido</button>
          </div>
        )}
        {stats.error && <p className="error">{stats.error}</p>}
        <div className="hero-stats">
          <Stat value={sum('vuln')} label="vulnerabilidades en 24 h" />
          <Stat value={stats.data?.alerts_24h} label="alertas en 24 h" tone="hot" />
          <Stat value={dir.data?.events?.length} label="hallazgos en el directorio" />
          <Stat value={sum('diplomacy') + sum('market')} label="eventos diplomáticos y de mercado" />
          <Stat value={other} label="otros frentes en 24 h" />
          <Stat value={health.data ? `${health.data.ok}/${health.data.total}` : null} label="fuentes respondiendo" tone={health.data && health.data.ok < health.data.total ? 'warn' : 'ok'} />
        </div>
      </div>
    </section>
  )
}
