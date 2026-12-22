import Feed from './Feed.jsx'
import Iocs from './Iocs.jsx'
import Actors from './Actors.jsx'
import Atlas from './Atlas.jsx'
import Directory from '../directory/App.jsx'
import Cloud from '../fronts/Cloud.jsx'
import Overview from './Overview.jsx'
import { COUNTRY_LABEL } from '../../utils.js'
import './style.css'

const countryChips = [{ label: 'Todos' }, ...Object.entries(COUNTRY_LABEL).map(([k, v]) => ({ label: v, country: k }))]

export const MODULES = [
  { id: 'resumen', label: 'Resumen', short: 'Vista general de la categoría', desc: 'Cómo va cada módulo y las últimas alertas.' },
  { id: 'directorio', label: 'Directorio de hallazgos', desc: 'Lista permanente de lo que tuvo más peso, con la razón de cada entrada.', render: () => <Directory /> },
  { id: 'ioc', label: 'IOC Directory', short: 'Hashes, IP, URL y paquetes maliciosos', kinds: ['ioc'],
    desc: 'Directorio de indicadores de compromiso reportados por URLhaus, Feodo Tracker, MalwareBazaar y OpenSSF Malicious Packages.' },
  { id: 'incidentes', label: 'Incidentes', short: 'Incidentes informáticos confirmados', kinds: ['cyber'],
    desc: 'Historial de incidentes: ransomware, filtraciones y reportes de empresas ante la SEC (8-K, punto 1.05). Cada ficha muestra cuántas veces se actualizó.',
    render: () => <Feed kind="cyber" chips={[{ label: 'Todos' }, { label: 'Ransomware', tag: 'ransomware' }, { label: 'Filtraciones', tag: 'filtracion' }, { label: 'SEC 8-K', tag: 'sec-8k' }]} empty="Sin incidentes todavía." /> },
  { id: 'actores', label: 'Threat Actors', short: 'Fichas de grupos de amenaza', desc: 'Directorio permanente de grupos APT y de ransomware, con alias, técnicas, herramientas y actividad reciente.' },
  { id: 'zeroday', label: 'Zero-Day Watch', short: 'Día cero y sin parche', kinds: ['vuln'], tagKey: 'zero-day',
    desc: 'Vulnerabilidades descritas como día cero o explotadas sin parche disponible.',
    render: () => <Feed kind="vuln" tag="zero-day" empty="Ningún zero-day detectado por ahora." kinds={['vuln']} /> },
  { id: 'parches', label: 'Patch Intelligence', short: 'Parches y mitigaciones urgentes', kinds: ['vuln'], tagKey: 'parche-urgente',
    desc: 'Parches disponibles para fallos críticos o explotados, y boletines de los proveedores.',
    render: () => <Feed kind="vuln" chips={[{ label: 'Parches urgentes', tag: 'parche-urgente' }, { label: 'Boletines de proveedores', tag: 'boletin' }]} kinds={['vuln']} empty="Sin parches urgentes por ahora." /> },
  { id: 'cadena', label: 'Cadena de suministro', short: 'Paquetes y dependencias comprometidas', kinds: ['cyber', 'ioc'], tagKey: 'cadena-suministro',
    desc: 'Paquetes maliciosos y noticias de ataques a la cadena de suministro de software.',
    render: () => <Feed tag="cadena-suministro" kinds={['cyber', 'ioc']} alertsToggle={false} chips={[{ label: 'Todo' }, { label: 'Paquetes maliciosos', tag: 'paquete-malicioso' }, { label: 'Noticias', tag: 'cadena-noticia' }]} empty="Sin eventos de cadena de suministro todavía." /> },
  { id: 'deteccion', label: 'Detection Engineering', short: 'Reglas Sigma y YARA', kinds: ['detection'],
    desc: 'Cambios recientes en los repositorios SigmaHQ y signature-base (YARA). "new" son reglas nuevas.',
    render: () => <Feed kind="detection" alertsToggle={false} chips={[{ label: 'Todas' }, { label: 'Nuevas', tag: 'new' }, { label: 'Sigma', tag: 'sigma' }, { label: 'YARA', tag: 'yara' }]} empty="Sin cambios de reglas todavía." /> },
  { id: 'certificados', label: 'Certificate Watch', short: 'Certificados TLS de tus dominios', kinds: ['cert'],
    desc: 'Certificados nuevos de los dominios que vigilas, vía Certificate Transparency. Marca los emisores que nunca habías visto.',
    render: () => <Feed kind="cert" empty="Sin dominios vigilados. Agrega los tuyos en config.json, clave cert_domains, por ejemplo [&quot;tudominio.com&quot;]." /> },
  { id: 'ciberguerra', label: 'Cyber Warfare', short: 'Ciberataques entre países', kinds: ['cyberwar'],
    desc: 'Noticias de ciberataques ligados a conflictos internacionales (Rusia, China, Irán, Corea del Norte, Ucrania, Israel y Taiwán).',
    render: () => <Feed kind="cyberwar" chips={countryChips} empty="Sin noticias de guerra cibernética en las últimas horas." /> },
  { id: 'regulacion', label: 'Cyber Regulation', short: 'Normas y sanciones', kinds: ['regulation'],
    desc: 'Cambios normativos, multas y obligaciones de ciberseguridad.',
    render: () => <Feed kind="regulation" empty="Sin novedades regulatorias recientes." /> },
  { id: 'investigacion', label: 'Security Research', short: 'Investigaciones y publicaciones', kinds: ['research'],
    desc: 'Publicaciones técnicas de Google TAG, Microsoft, Project Zero, Talos, Unit 42, Krebs, BleepingComputer, The Hacker News, SANS y Cloudflare.',
    render: () => <Feed kind="research" alertsToggle={false} chips={[{ label: 'Todas' }, { label: 'Google TAG', tag: 'google-tag' }, { label: 'Microsoft', tag: 'microsoft' }, { label: 'Project Zero', tag: 'project-zero' }, { label: 'Talos', tag: 'talos' }, { label: 'Unit 42', tag: 'unit42' }, { label: 'Krebs', tag: 'krebs' }, { label: 'BleepingComputer', tag: 'bleepingcomputer' }, { label: 'The Hacker News', tag: 'thehackernews' }, { label: 'SANS', tag: 'sans-isc' }]} empty="Sin publicaciones todavía." /> },
  { id: 'avisos', label: 'Avisos oficiales', short: 'CISA, ICS, CERT-EU, NCSC, INCIBE', kinds: ['advisory'],
    desc: 'Avisos de agencias y CERT: campañas de amenaza, seguridad industrial (ICS) y alertas tempranas.',
    render: () => <Feed kind="advisory" chips={[{ label: 'Todos' }, { label: 'CISA', tag: 'cisa' }, { label: 'Industrial (ICS)', tag: 'ics' }, { label: 'CERT-EU', tag: 'cert-eu' }, { label: 'NCSC UK', tag: 'ncsc-uk' }, { label: 'INCIBE', tag: 'incibe' }]} empty="Sin avisos todavía." /> },
  { id: 'ia', label: 'Amenazas contra IA', short: 'Técnicas MITRE ATLAS', desc: 'Catálogo de técnicas de ataque contra sistemas de inteligencia artificial.' },
]

const COMPANIES = [{ label: 'Todas' }, ...['Anthropic', 'OpenAI', 'DeepSeek', 'Google', 'Meta', 'Mistral'].map((n) => ({ label: n, q: n.toLowerCase() }))]
const aiModule = (id, label, tag, desc) => ({ id, label, desc,
  render: () => <Feed kind="ai" tag={tag} chips={COMPANIES} empty="Sin novedades todavía." /> })

const AI_MODULES = [
  aiModule('todo', 'Todo', undefined, 'Avances y problemas de la inteligencia artificial. Solo los problemas generan alertas.'),
  aiModule('lanzamientos', 'Lanzamientos', 'lanzamiento', 'Modelos y productos nuevos.'),
  aiModule('investigacion', 'Investigación', 'investigacion', 'Publicaciones técnicas de laboratorios de IA.'),
  aiModule('incidentes', 'Incidentes', 'incidente', 'Caídas de servicio, filtraciones, abusos y demandas.'),
  aiModule('seguridad', 'Seguridad de IA', 'seguridad-ia', 'Jailbreaks, inyección de instrucciones y vulnerabilidades.'),
  aiModule('regulacion', 'Regulación', 'ia-regulacion', 'Leyes, prohibiciones, multas y fallos judiciales.'),
  { id: 'tecnicas', label: 'Técnicas de ataque', desc: 'Catálogo MITRE ATLAS de ataques contra sistemas de IA.', render: () => <Atlas /> },
]

const ENG_MODULES = [
  { id: 'software', label: 'Software e infraestructura', desc: 'Fallos de software, caídas de gran alcance e informes de causa raíz.',
    render: () => <Feed kind="engineering" tag="software" empty="Sin fallos de software todavía." /> },
  { id: 'infraestructura', label: 'Infraestructura', desc: 'Colapsos, explosiones, apagones y fallas estructurales.',
    render: () => <Feed kind="engineering" tag="infraestructura" chips={[{ label: 'Todo' }, { label: 'Colombia', tag: 'infra-colombia' }]} empty="Sin fallas de infraestructura por ahora." /> },
  { id: 'retiros', label: 'Retiros de productos', desc: 'Productos retirados por fallas de diseño o fabricación, sin vehículos.',
    render: () => <Feed kind="engineering" tag="retiro-producto" empty="Sin retiros por ahora." /> },
  { id: 'nube', label: 'Caídas de nube', desc: 'Fallos reportados por cada proveedor, con gráficas.', render: () => <Cloud /> },
]

export const CATEGORIES = {
  seguridad: { title: 'Seguridad informática', modules: MODULES },
  ia: { title: 'Inteligencia artificial', modules: AI_MODULES },
  ingenieria: { title: 'Ingeniería', modules: ENG_MODULES },
}

function Body({ m }) {
  if (m.id === 'resumen') return <Overview modules={MODULES} />
  if (m.id === 'ioc') return <Iocs />
  if (m.id === 'actores') return <Actors />
  if (m.id === 'ia') return <Atlas />
  return m.render()
}

export default function Category({ page, module }) {
  const { title, modules } = CATEGORIES[page]
  const m = modules.find((x) => x.id === module) || modules[0]
  return (
    <section className="sx-root">
      <div className="wrap">
        <p className="sx-crumb"><a href="#top">Inicio</a> / {title}</p>
        <h1 className="sx-title">{title}</h1>
        <div className="sx-layout">
          <nav className="sx-nav" aria-label="Módulos">
            {modules.map((x) => <a key={x.id} href={`#/${page}/${x.id}`} aria-current={x.id === m.id ? 'page' : undefined} className={x.id === m.id ? 'on' : ''}>{x.label}</a>)}
          </nav>
          <div className="sx-main">
            <h2>{m.label}</h2>
            <p className="sx-desc-top">{m.desc}</p>
            <Body m={m} key={m.id} />
          </div>
        </div>
      </div>
    </section>
  )
}
