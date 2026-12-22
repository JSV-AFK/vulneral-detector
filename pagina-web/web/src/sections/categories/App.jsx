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
          {[['ia', 'Inteligencia artificial', 'Lanzamientos, investigación, incidentes, seguridad y regulación de la IA.', t.ai],
            ['ingenieria', 'Ingeniería', 'Fallos de software, infraestructura y retiros de productos.', t.engineering],
            ['tecnologia', 'Mi tecnología', 'Elige lo que usas y recibe solo lo que te afecta.', null]].map(([id, name, d, n]) => (
            <a key={id} className="ct-card on" href={`#/${id}`}>
              <span className="chip ok">Disponible</span>
              <h3>{name}</h3>
              <p>{d}</p>
              {n !== null && <div className="ct-stats"><span><b>{n || 0}</b> eventos</span></div>}
              <span className="ct-go">Abrir categoría →</span>
            </a>
          ))}
        </div>
      </div>
    </section>
  )
}
