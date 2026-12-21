import { useLiveCtx } from '../LiveContext.jsx'
import { SEV_LABEL } from '../utils.js'
import './style.css'

export default function Toasts() {
  const { toasts, dismissToast } = useLiveCtx()
  return (
    <div className="nm-toasts" role="region" aria-live="assertive" aria-label="Alertas nuevas">
      {toasts.map((t) => (
        <div key={t.id} className={`nm-toast sev-${t.event.severity}`}>
          <div className="nm-toast-top"><span className={`chip sev-${t.event.severity}`}>{SEV_LABEL[t.event.severity]}</span>
            <button className="nm-x" aria-label="Cerrar aviso" onClick={() => dismissToast(t.id)}>×</button></div>
          {t.event.url ? <a href={t.event.url} target="_blank" rel="noreferrer">{t.event.title}</a> : <span>{t.event.title}</span>}
          <small>{t.event.source}</small>
        </div>
      ))}
    </div>
  )
}
