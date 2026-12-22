import { useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'

const asText = (events) => [`Vulneral Detector · resumen del ${new Date().toLocaleDateString('es-CO', { day: 'numeric', month: 'long' })}`,
  ...events.map((e, i) => `${i + 1}. ${e.title} (${e.source})${e.url ? `\n   ${e.url}` : ''}`)].join('\n')

export default function Summary() {
  useTick()
  const [copied, setCopied] = useState('')
  const { data, error, loading } = useFetch('/api/summary', {}, { every: 120000 })
  const events = data?.events || []
  const copy = async () => {
    try { await navigator.clipboard.writeText(asText(events)); setCopied('Copiado') } catch { setCopied('Tu navegador no dejó copiar') }
    setTimeout(() => setCopied(''), 3000)
  }
  return (
    <section className="section" id="resumen">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Últimas 24 horas</p>
            <h2>Resumen del día</h2>
            <p>Lo más grave de hoy, con un máximo de dos por tema.</p>
          </div>
          {events.length > 0 && <button className="btn" onClick={copy} aria-live="polite">{copied || 'Copiar resumen'}</button>}
        </div>
        {error && <div className="panel error">{error}</div>}
        {loading && !data && <div className="panel empty">Cargando…</div>}
        {data && !events.length && <div className="panel empty">Nada grave en las últimas 24 horas.</div>}
        <div>{events.map((e) => <EventCard key={e.id} e={e} />)}</div>
      </div>
    </section>
  )
}
