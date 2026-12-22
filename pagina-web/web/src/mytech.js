// Catálogo de tecnologías y coincidencias. La selección se guarda en las preferencias de cada navegador.
export const TECHS = [
  ['Desarrollo', [['git', 'Git'], ['github', 'GitHub'], ['gitlab', 'GitLab'], ['jenkins', 'Jenkins'], ['npm', 'npm'], ['pypi', 'PyPI', 'pip']]],
  ['Nube y contenedores', [['docker', 'Docker'], ['kubernetes', 'Kubernetes', 'k8s'], ['aws', 'AWS', 'amazon web services'], ['azure', 'Azure'],
    ['gcp', 'Google Cloud'], ['cloudflare', 'Cloudflare'], ['vmware', 'VMware'], ['terraform', 'Terraform']]],
  ['Lenguajes y frameworks', [['python', 'Python'], ['nodejs', 'Node.js'], ['java', 'Java'], ['php', 'PHP'], ['react', 'React'],
    ['django', 'Django'], ['dotnet', '.NET']]],
  ['Servidores y datos', [['nginx', 'nginx'], ['apache', 'Apache'], ['wordpress', 'WordPress'], ['postgresql', 'PostgreSQL', 'postgres'],
    ['mysql', 'MySQL'], ['redis', 'Redis'], ['mongodb', 'MongoDB']]],
  ['Sistemas y redes', [['linux', 'Linux'], ['windows', 'Windows'], ['macos', 'macOS'], ['android', 'Android'], ['ios', 'iOS'],
    ['chrome', 'Chrome'], ['firefox', 'Firefox'], ['openssl', 'OpenSSL'], ['cisco', 'Cisco'], ['fortinet', 'Fortinet', 'fortios']]],
]

export const TYPES = [['vuln', 'Vulnerabilidades'], ['parche', 'Parches'], ['actualizacion', 'Actualizaciones'], ['noticia', 'Noticias relacionadas']]

const BY_ID = Object.fromEntries(TECHS.flatMap(([, list]) => list.map(([id, label, ...more]) => [id, { label, more }])))

export const techLabel = (id) => BY_ID[id]?.label || id
export const termsFor = (ids) => ids.flatMap((id) => (BY_ID[id] ? [BY_ID[id].label.toLowerCase(), ...BY_ID[id].more] : [id.toLowerCase()]))

const hasWord = (text, word) => new RegExp(`(?<![a-z0-9])${word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9])`).test(text)

export function matchesTech(e, ids) {
  const d = e.data || {}
  const text = [e.title, ...(e.tags || []), ...(d.products || []), ...(d.ecosystems || [])].join(' ').toLowerCase().replaceAll('github.com/', ' ')  // ruta de un paquete, no GitHub
  return termsFor(ids).some((w) => hasWord(text, w))
}

// Propia: la falla es del producto en sí (el servidor lo marca en own_of) o la noticia lo nombra en el título.
export function isDirect(e, ids) {
  const products = (e.data?.products || []).map((p) => String(p).toLowerCase())
  if (ids.some((id) => e.own_of?.includes(id) || products.includes(id.toLowerCase()))) return true
  const title = String(e.title).toLowerCase()
  return e.kind !== 'vuln' && termsFor(ids).some((w) => hasWord(title, w))
}

export function typesOf(e) {
  if (e.kind !== 'vuln') return ['noticia']
  const d = e.data || {}
  return ['vuln', ...(d.patch_status === 'parche_disponible' ? ['parche'] : []), ...(d.updates > 0 ? ['actualizacion'] : [])]
}
