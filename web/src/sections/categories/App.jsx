import { useFetch } from '../../hooks.js'
import './style.css'

const SEC_KINDS = ['vuln', 'cyber', 'advisory', 'ioc', 'detection', 'research', 'regulation', 'cyberwar', 'cert']

export default function Categories() {
  const stats = useFetch('/api/stats', {}, { every: 60000 })
  const actors = useFetch('/api/actors', { limit: 1 }, { every: 300000 })
  const t = stats.data?.totals || {}
  const secTotal = SEC_KINDS.reduce((a, k) => a + (t[k] || 0), 0)
  return (
    <section className="ct-root section" id="categorias">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Categorías</p>
            <h2>Explora por tema</h2>
            <p>El inicio es un resumen. Cada categoría tiene sus propios módulos, directorios y fuentes.</p>
          </div>
        </div>
        <div className="ct-grid">
          <a className="ct-card on" href="#/seguridad">
            <span className="chip ok">Disponible</span>
            <h3>Seguridad informática</h3>
            <p>Indicadores de compromiso, incidentes, grupos de amenaza, zero-day, parches, reglas de detección, certificados, guerra cibernética, regulación e investigación.</p>
            <div className="ct-stats">
              <span><b>{secTotal}</b> eventos</span>
              <span><b>{actors.data?.total ?? '·'}</b> grupos de amenaza</span>
            </div>
            <span className="ct-go">Abrir categoría →</span>
          </a>
          {[['Geopolítica', 'Crisis diplomáticas, sanciones y conflictos entre países.'],
            ['Economía y mercados', 'Monedas, bolsas y señales de crisis financiera.'],
            ['Desastres y salud', 'Sismos, desastres naturales y brotes.']].map(([t2, d]) => (
            <div key={t2} className="ct-card off">
              <span className="chip">Próximamente</span>
              <h3>{t2}</h3>
              <p>{d}</p>
              <span className="ct-go">Hoy ya aparece resumido en el inicio</span>
            </div>
          ))}
        </div>
      </div>
    </section>
  )
}
