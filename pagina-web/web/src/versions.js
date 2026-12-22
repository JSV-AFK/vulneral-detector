// ¿Te afecta tu versión? Las fuentes casi nunca publican rangos afectados, solo la versión que corrige.
// Por eso solo se opina cuando la falla es del propio programa y la corrección es de tu misma rama.
const PACKAGES = {
  git: ['git'], gitlab: ['gitlab'], jenkins: ['jenkins'],
  docker: ['docker', 'docker engine', 'github.com/docker/docker', 'github.com/moby/moby', 'github.com/moby/moby/v2'],
  kubernetes: ['kubernetes', 'k8s.io/kubernetes', 'github.com/kubernetes/kubernetes'], terraform: ['terraform'],
  python: ['python', 'cpython'], nodejs: ['node', 'node.js', 'nodejs'], php: ['php'], react: ['react'], django: ['django'],
  nginx: ['nginx', 'nginx open source'], apache: ['apache', 'http server', 'apache http server'], wordpress: ['wordpress'],
  postgresql: ['postgresql'], mysql: ['mysql', 'mysql server'], redis: ['redis'], mongodb: ['mongodb', 'mongodb server'],
  openssl: ['openssl'],
}
const VENDORS = ['apache software foundation', 'f5', 'oracle', 'oracle corporation', 'the php group', 'openjs foundation', 'djangoproject', 'redis ltd', 'mongodb inc', 'gitlab inc.']
const DISTRO = /debian|ubuntu|alpine|centos|red hat|redhat|rocky|alma|suse|fedora|root|tuxcare|chainguard|wolfi|hardened|minimos|echo|amazon linux/i
// En estos la rama es solo el primer número, desde la versión en que cambiaron de esquema.
const MAJOR_ONLY_FROM = { postgresql: 10, nodejs: 4 }

export const hasVersions = (tech) => tech in PACKAGES
export const isVersion = (v) => /^v?\d{1,6}(\.\d{1,6}){0,3}$/.test(v)

const nums = (v) => v.replace(/^v/, '').split('.').map(Number)
const compare = (a, b) => {
  const x = nums(a), y = nums(b)
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0)
  return 0
}

// Con los rangos de la fuente. null = no alcanzan para opinar.
function byRanges(d, names, version) {
  const mine = (d.affected || []).filter((r) => names.includes(r.n) && !DISTRO.test(r.eco || ''))
  const hits = mine.filter((r) => !r.partial && (!r.from || compare(version, r.from) >= 0) && (!r.lt || compare(version, r.lt) < 0) && (!r.lte || compare(version, r.lte) <= 0))
  if (hits.length) {
    const distro = (d.ecosystems || []).some((x) => DISTRO.test(x))
    const later = distro ? [] : (d.fixed_versions || []).filter((f) => isVersion(f) && compare(f, version) > 0 && nums(f)[0] === nums(version)[0]).sort(compare)
    const limits = hits.map((r) => r.lt).filter(Boolean).sort(compare)
    return { status: 'afectada', fix: limits.at(-1) || later[0] || '' }
  }
  if (!mine.length) return null
  return { status: mine.some((r) => r.partial) ? 'sin-confirmar' : 'no-afectada', fix: '' }
}

export function verdict(e, tech, version) {
  const names = PACKAGES[tech]
  const d = e.data || {}
  const products = (d.products || []).map((p) => String(p).toLowerCase())
  if (e.kind !== 'vuln' || !names || !isVersion(version)) return null
  const ranged = byRanges(d, names, version)
  if (ranged && ranged.status !== 'sin-confirmar') return ranged
  // lista incompleta: queda la versión corregida, y si tampoco dice nada, "sin confirmar"
  if (!products.some((p) => names.includes(p))) return ranged
  if (!products.every((p) => names.includes(p) || VENDORS.includes(p))) return ranged // las correcciones podrían ser de otro
  const distro = (d.ecosystems || []).some((x) => DISTRO.test(x))
  const fixes = distro ? [] : (d.fixed_versions || []).filter(isVersion)
  const depth = nums(version)[0] >= MAJOR_ONLY_FROM[tech] ? 1 : 2
  const branch = (v) => nums(v).slice(0, depth).join('.')
  const mine = fixes.filter((f) => branch(f) === branch(version)).sort(compare).pop()
  if (!mine) return { status: 'sin-confirmar', fix: fixes.sort(compare).join(', ') }
  return { status: compare(version, mine) < 0 ? 'afectada' : 'arreglada', fix: mine }
}

// Cuántas fallas corrige actualizar, y hasta qué versión hay que subir para cubrirlas todas.
export function upgrade(events, tech, version) {
  const hits = events.map((e) => verdict(e, tech, version)).filter((r) => r?.status === 'afectada')
  const fixes = hits.map((r) => r.fix).filter(Boolean).sort(compare)
  return hits.length ? { count: hits.length, fix: fixes.at(-1) || '' } : null
}
