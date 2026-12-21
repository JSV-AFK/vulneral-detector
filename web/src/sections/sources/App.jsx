import { useFetch, useTick } from '../../hooks.js'
import { ago } from '../../utils.js'
import './style.css'

const NAMES = {
  'cve.org': 'CVE.org', kev: 'CISA KEV', ghsa: 'GitHub Advisories', osv: 'OSV', nvd: 'NVD', epss: 'EPSS',
  'vendor-rss': 'Boletines de proveedores', markets: 'Divisas y BTC', stocks: 'Bolsas', gdelt: 'GDELT',
  'diplomacy-rss': 'RSS diplomáticos y sanciones', hibp: 'Have I Been Pwned', ransomware: 'Ransomware',
  status: 'Estado de nubes', usgs: 'USGS sismos', gdacs: 'GDACS desastres', who: 'OMS brotes',
}

export default function Sources() {
  useTick()
  const { data, error } = useFetch('/api/health', {}, { every: 30000 })
  const entries = Object.entries(data?.sources || {})
  return (
    <section className="so-root section" id="fuentes">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Cobertura</p>
            <h2>Estado de las fuentes</h2>
            <p>Si una fuente falla, aquí se ve en rojo con el motivo. Así un hueco de cobertura nunca pasa en silencio.</p>
          </div>
          {data && <span className={`chip ${data.ok === data.total ? 'ok' : 'warn'}`}>{data.ok} de {data.total} respondiendo</span>}
        </div>
        {error && <div className="panel error">{error}</div>}
        <div className="so-grid">
          {entries.map(([k, h]) => (
            <div key={k} className={`so-card ${h.ok === false ? 'bad' : h.ok ? 'ok' : ''}`}>
              <div className="so-name"><i />{NAMES[k] || k}</div>
              <div className="so-meta">
                {h.ok === null && 'Esperando el primer ciclo'}
                {h.ok && `Último dato bueno ${ago(h.last_ok)}`}
                {h.ok === false && <>Falló. {h.last_ok ? `Último dato bueno ${ago(h.last_ok)}.` : 'Aún sin datos buenos.'}<span className="so-err">{h.last_error}</span></>}
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  )
}
