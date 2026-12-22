// Preferencias de notificaciones. Se guardan en este navegador.
import { isDirect, typesOf } from './mytech.js'
import { SEV_ORDER } from './utils.js'

export const GROUPS = [
  ['Seguridad informática', [
    ['vuln', 'Vulnerabilidades', 'Críticas, explotadas o de tu lista de vigilancia'],
    ['zeroday', 'Zero-day', 'Vulnerabilidades sin parche o explotadas antes del parche'],
    ['parche', 'Parches urgentes', 'Parche disponible para algo crítico o explotado'],
    ['cyber', 'Incidentes y filtraciones', 'Ransomware, filtraciones y reportes ante la SEC'],
    ['advisory', 'Avisos oficiales', 'CISA, CERT-EU, NCSC e INCIBE'],
    ['cyberwar', 'Guerra cibernética', 'Ataques ligados a conflictos entre países'],
    ['cert', 'Certificados TLS', 'Emisores nuevos en tus dominios vigilados'],
    ['regulation', 'Regulación', 'Normas, multas y obligaciones de ciberseguridad'],
    ['ioc', 'Indicadores (IOC)', 'Hashes, IP, URL y paquetes maliciosos nuevos'],
    ['detection', 'Reglas de detección', 'Sigma y YARA nuevas'],
    ['research', 'Investigación', 'Publicaciones y descubrimientos técnicos'],
  ]],
  ['IA e ingeniería', [
    ['ai', 'Inteligencia artificial', 'Fallos, filtraciones y ataques a sistemas de IA'],
    ['engineering', 'Fallos de software', 'Caídas y fallos de gran alcance'],
  ]],
  ['Mundo', [
    ['diplomacy', 'Diplomacia', 'Crisis y anuncios de los países vigilados'],
    ['market', 'Mercados', 'Caídas fuertes de monedas, BTC y bolsas'],
    ['infra', 'Caídas de nube', 'AWS, Azure, Google Cloud, Cloudflare y GitHub'],
    ['disaster', 'Sismos y desastres', 'Sismos relevantes y alertas de desastres'],
    ['health', 'Brotes de salud', 'Avisos de la OMS'],
  ]],
]
export const CATEGORY_KEYS = GROUPS.flatMap(([, items]) => items.map((i) => i[0]))
const OFF_BY_DEFAULT = ['ioc', 'detection', 'research']

export const DEFAULTS = {
  channels: { sound: false, browser: false, toast: true },
  onlyAlerts: true,
  minSeverity: 'low',
  categories: Object.fromEntries(CATEGORY_KEYS.map((k) => [k, !OFF_BY_DEFAULT.includes(k)])),
  countries: [],
  keywords: [],
  mytech: { techs: [], see: ['vuln', 'parche', 'actualizacion', 'noticia'], notify: ['vuln', 'parche'], versions: {}, seen: '' },
  quiet: { enabled: false, from: '23:00', to: '07:00' },
}

const KEY = 'vd_prefs_v1'
export function loadPrefs() {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) || '{}')
    return {
      ...DEFAULTS, ...raw,
      channels: { ...DEFAULTS.channels, ...(raw.channels || {}) },
      categories: { ...DEFAULTS.categories, ...(raw.categories || {}) },
      quiet: { ...DEFAULTS.quiet, ...(raw.quiet || {}) },
      mytech: { ...DEFAULTS.mytech, ...(raw.mytech || {}) },
    }
  } catch { return DEFAULTS }
}
export function savePrefs(p) { try { localStorage.setItem(KEY, JSON.stringify(p)) } catch { /* sin almacenamiento */ } }

export function eventCategories(e) {
  const t = e.tags || [], out = [e.kind]
  if (t.includes('zero-day')) out.push('zeroday')
  if (t.includes('parche-urgente')) out.push('parche')
  return out
}

export function inQuietHours(q, now = new Date()) {
  if (!q.enabled) return false
  const m = now.getHours() * 60 + now.getMinutes()
  const [fh, fm] = q.from.split(':').map(Number), [th, tm] = q.to.split(':').map(Number)
  const a = fh * 60 + fm, b = th * 60 + tm
  return a <= b ? m >= a && m < b : m >= a || m < b
}

export function shouldNotify(e, p, status = 'new') {
  const mine = p.mytech
  if (mine?.techs.length && isDirect(e, mine.techs)) {
    // En una actualización solo interesa el parche o el cambio, no volver a anunciar la falla.
    const types = typesOf(e).concat(status === 'updated' && e.kind === 'vuln' ? ['actualizacion'] : [])
      .filter((t) => status !== 'updated' || t === 'parche' || t === 'actualizacion')
    if (types.some((t) => mine.notify.includes(t))) return { why: 'tu tecnología' }
  }
  if (status === 'updated') return null
  const text = `${e.title} ${(e.tags || []).join(' ')}`.toLowerCase()
  if (p.keywords.some((k) => k && text.includes(k.toLowerCase()))) return { why: 'palabra clave' }
  if (!eventCategories(e).some((c) => p.categories[c])) return null
  if (SEV_ORDER.indexOf(e.severity) > SEV_ORDER.indexOf(p.minSeverity === 'info' ? 'info' : p.minSeverity)) return null
  if (p.onlyAlerts && !e.alert) return null
  if (e.kind === 'diplomacy' && p.countries.length && !(e.data?.country || []).some((c) => p.countries.includes(c))) return null
  return { why: 'preferencias' }
}

// Estado real de los avisos del navegador, con el motivo cuando no funcionan.
export function browserState() {
  if (typeof Notification === 'undefined') return 'unsupported'
  if (typeof window !== 'undefined' && window.isSecureContext === false) return 'insecure'
  return Notification.permission
}
