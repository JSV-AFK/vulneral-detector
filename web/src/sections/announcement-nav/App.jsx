import { useLiveCtx } from '../../LiveContext.jsx'
import { useFetch, useTick } from '../../hooks.js'
import { ago, SEV_LABEL } from '../../utils.js'
import NotificationMenu from '../../notifications/NotificationMenu.jsx'
import './style.css'

const LINKS = [
  ['vulnerabilidades', 'Vulnerabilidades'], ['directorio', 'Directorio'], ['diplomacia', 'Diplomacia'],
  ['mercados', 'Mercados'], ['frentes', 'Más frentes'], ['fuentes', 'Fuentes'],
]

export default function AnnouncementNav() {
  useTick()
  const live = useLiveCtx()
  const { data } = useFetch('/api/events', { only_alerts: true, limit: 1 }, { every: 120000 })
  const last = live.history[0]?.event || data?.events?.[0]
  return (
    <header className="an-root">
      <div className={`an-bar ${last ? `sev-${last.severity}` : ''}`} role="status" aria-live="polite">
        <div className="wrap an-bar-in">
          {last ? (
            <>
              <span className="an-tag">Última alerta · {SEV_LABEL[last.severity]}</span>
              <span className="an-text">{last.title}</span>
              <span className="an-when">{ago(last.detected_at)}</span>
            </>
          ) : <span className="an-text">Sin alertas todavía. El panel está vigilando.</span>}
        </div>
      </div>
      <nav className="an-nav">
        <div className="wrap an-nav-in">
          <a className="an-brand" href="#top"><svg width="22" height="22" viewBox="0 0 64 64" aria-hidden><circle cx="32" cy="32" r="20" fill="none" stroke="#2a3140" strokeWidth="5"/><circle cx="32" cy="32" r="11" fill="none" stroke="#6ea8ff" strokeWidth="5"/><circle cx="32" cy="32" r="4" fill="#ff5c5c"/></svg>Vulneral Detector</a>
          <div className="an-links">
            <a className="an-cat" href="#/seguridad">Seguridad informática</a>
            {LINKS.map(([id, t]) => <a key={id} href={`#${id}`}>{t}</a>)}
          </div>
          <div className="an-tools">
            <span className={`an-live ${live.connected ? 'on' : ''}`} title={live.connected ? 'Conectado en vivo' : 'Reconectando'}>
              <i /> {live.connected ? 'En vivo' : 'Sin conexión'}
            </span>
            <NotificationMenu />
          </div>
        </div>
      </nav>
    </header>
  )
}
