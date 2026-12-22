import { useFetch, useTick } from '../../hooks.js'
import { ago } from '../../utils.js'
import './style.css'

const NAMES = {
  'cve.org': 'CVE.org', kev: 'CISA KEV', ghsa: 'GitHub Advisories', osv: 'OSV', nvd: 'NVD', epss: 'EPSS',
  'vendor-rss': 'Boletines de proveedores', markets: 'Divisas y BTC', stocks: 'Bolsas', guardian: 'The Guardian',
  'diplomacy-rss': 'RSS diplomáticos y sanciones', hibp: 'Have I Been Pwned', ransomware: 'Ransomware',
  'cloud-status': 'Estado de nubes', usgs: 'USGS sismos', gdacs: 'GDACS desastres', who: 'OMS brotes',
  attack: 'MITRE ATT&CK', 'ransom-groups': 'Grupos de ransomware', atlas: 'MITRE ATLAS', abusech: 'abuse.ch',
  malpkg: 'Paquetes maliciosos', 'sec-feeds': 'Avisos e investigación', 'sec-8k': 'SEC 8-K',
  detection: 'Reglas Sigma y YARA', certs: 'Certificados TLS', cyberwar: 'Guerra cibernética', regulation: 'Regulación',
  'ai-feeds': 'Canales oficiales de IA', 'ai-releases': 'Lanzamientos de IA', 'ai-incidents': 'Incidentes de IA',
  'ai-security': 'Seguridad de IA', 'ai-regulation': 'Regulación de IA', 'supply-chain': 'Cadena de suministro',
  'software-failures': 'Fallos de software', 'product-recalls': 'Retiros de productos',
  'infra-failures': 'Fallas de infraestructura', 'infra-colombia': 'Infraestructura en Colombia', postmortems: 'Informes de fallos',
}

function Card({ id, h }) {
  return (
    <div className={`so-card ${h.ok === false ? 'bad' : h.ok ? 'ok' : ''}`}>
      <div className="so-name"><i />{NAMES[id] || id}</div>
      <div className="so-meta">
        {h.ok === null && 'Esperando el primer ciclo'}
        {h.ok && `Último dato bueno ${ago(h.last_ok)}`}
        {h.ok === false && <>Falló. {h.last_ok ? `Último dato bueno ${ago(h.last_ok)}.` : 'Aún sin datos buenos.'}<span className="so-err">{h.last_error}</span></>}
      </div>
    </div>
  )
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
          {entries.filter(([, h]) => h.ok === false).map(([k, h]) => <Card key={k} id={k} h={h} />)}
        </div>
        <details>
          <summary className="btn" style={{ display: 'inline-block', margin: '14px 0' }}>Ver las {entries.length} fuentes</summary>
          <div className="so-grid">{entries.map(([k, h]) => <Card key={k} id={k} h={h} />)}</div>
        </details>
      </div>
    </section>
  )
}
