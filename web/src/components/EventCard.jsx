import { ago, lag, PATCH_LABEL, SEV_LABEL, COUNTRY_LABEL, reasons, tone } from '../utils.js'
import './event-card.css'

function PatchChip({ d }) {
  const s = d.patch_status || 'desconocido'
  const cls = s === 'parche_disponible' ? 'ok' : s === 'sin_parche' ? 'bad' : ''
  const extra = s === 'parche_disponible' && d.fixed_versions?.length ? ` · ${d.fixed_versions.slice(0, 2).join(', ')}` : ''
  return <span className={`chip ${cls}`}>{PATCH_LABEL[s]}{extra}</span>
}

const STATE = { parchada: ['ok', 'Parchada'], actualizada: ['warn', 'Actualizada'], igual: ['', 'Sigue igual'] }

export default function EventCard({ e, showReasons = false, state, note }) {
  const d = e.data || {}
  const countries = (d.country || []).map((c) => COUNTRY_LABEL[c] || c)
  const sources = (d.sources || [e.source]).join(' · ')
  return (
    <article className={`ev sev-${e.severity} tone-${tone(e)}`}>
      <div className="ev-bar" aria-hidden />
      <div className="ev-body">
        <div className="ev-top">
          <span className={`chip sev-${e.severity}`}>{SEV_LABEL[e.severity] || e.severity}</span>
          {state && <span className={`chip ${STATE[state][0]}`}>{STATE[state][1]}</span>}
          {e.kind === 'vuln' && <PatchChip d={d} />}
          {d.exploited && <span className="chip bad">Explotada activamente</span>}
          {d.ransomware && <span className="chip bad">Ransomware</span>}
          {typeof d.cvss === 'number' && <span className="chip">CVSS {d.cvss.toFixed(1)}</span>}
          {typeof d.epss === 'number' && <span className="chip">EPSS {(d.epss * 100).toFixed(1)}%</span>}
          {e.kind === 'market' && typeof d.drop_pct === 'number' && <span className="chip bad">{d.drop_pct.toFixed(2)}%</span>}
          {d.status === 'resuelto' && <span className="chip ok">Resuelto</span>}
          {(e.tags || []).includes('corroborado') && <span className="chip warn">Corroborado</span>}
          {countries.map((c) => <span key={c} className="chip">{c}</span>)}
          {e.alert && <span className="chip warn">Alerta</span>}
        </div>
        <h3 className="ev-title">{e.url ? <a href={e.url} target="_blank" rel="noreferrer">{e.title}</a> : e.title}</h3>
        {note}
        {showReasons && <p className="ev-why">Incluido por: {reasons(e).join(' · ')}</p>}
        <p className="ev-meta">
          <span>{sources}</span>
          {e.published_at && <span>Publicado {ago(e.published_at)}</span>}
          <span>Detectado {ago(e.detected_at)}</span>
          {lag(e) && <span>{lag(e)}</span>}
          {d.updates > 0 && <span>Actualizado {d.updates} {d.updates === 1 ? 'vez' : 'veces'}{e.updated_at ? `, última ${ago(e.updated_at)}` : ''}</span>}
          {e.score >= 70 && <span className="ev-score">Peso {e.score}</span>}
        </p>
      </div>
    </article>
  )
}
