export const SEV_LABEL = { critical: 'Crítica', high: 'Alta', medium: 'Media', low: 'Baja', info: 'Info' }
export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']
export const KIND_LABEL = {
  vuln: 'Vulnerabilidad', diplomacy: 'Diplomacia', market: 'Mercados', cyber: 'Ciberataque',
  infra: 'Caída de nube', disaster: 'Desastre', health: 'Salud',
  ioc: 'Indicador', advisory: 'Aviso oficial', detection: 'Regla', research: 'Investigación',
  regulation: 'Regulación', cyberwar: 'Guerra cibernética', cert: 'Certificado',
  ai: 'Inteligencia artificial', engineering: 'Ingeniería',
}
export const PATCH_LABEL = {
  parche_disponible: 'Parche disponible', sin_parche: 'Sin parche conocido', desconocido: 'Estado desconocido',
}
export const COUNTRY_LABEL = {
  china: 'China', usa: 'Estados Unidos', espana: 'España', japon: 'Japón', colombia: 'Colombia', israel: 'Israel',
}

// Color según el estado: rojo sin parche o explotada, verde parchada, ámbar actualizada sin parche.
export function tone(e) {
  const d = e.data || {}
  if (e.kind !== 'vuln') return e.severity === 'critical' || e.severity === 'high' ? 'red' : 'violet'
  if (d.patch_status === 'parche_disponible') return 'green'
  if (d.exploited || d.patch_status === 'sin_parche') return 'red'
  return d.updates > 0 ? 'amber' : 'violet'
}

export function ago(iso) {
  if (!iso) return ''
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 60) return 'hace instantes'
  if (s < 3600) return `hace ${Math.floor(s / 60)} min`
  if (s < 86400) return `hace ${Math.floor(s / 3600)} h`
  return `hace ${Math.floor(s / 86400)} d`
}

export function lag(e) {
  if (!e.published_at || !e.detected_at) return ''
  const s = (new Date(e.detected_at) - new Date(e.published_at)) / 1000
  if (s < 0 || s > 3600) return ''  // más de 1 h suele ser carga inicial, no latencia real
  if (s < 90) return 'detectado en menos de 2 min'
  return `detectado ${Math.round(s / 60)} min después`
}

export function reasons(e) {
  const d = e.data || {}, out = []
  if (e.kind === 'vuln') {
    if (d.exploited) out.push('Explotada activamente')
    if (d.ransomware) out.push('Usada en ransomware')
    if (e.severity === 'critical') out.push('Severidad crítica')
    if ((d.epss || 0) >= 0.5) out.push('Alta probabilidad de explotación')
    if (!out.length) out.push('Producto vigilado')
  } else if (e.kind === 'diplomacy') {
    if ((e.tags || []).includes('corroborado')) out.push('Varias fuentes lo reportan')
    ;(d.country || []).forEach((c) => out.push(COUNTRY_LABEL[c] || c))
    if (e.severity === 'high') out.push('Medida de alto impacto')
  } else if (e.kind === 'market') {
    out.push('Caída de al menos el doble del umbral')
  } else {
    out.push(`Severidad ${SEV_LABEL[e.severity]?.toLowerCase() || e.severity}`)
    ;(d.country || []).forEach((c) => out.push(COUNTRY_LABEL[c] || c))
  }
  return out
}

export function beep() {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext
    const ctx = new Ctx(), o = ctx.createOscillator(), g = ctx.createGain()
    o.type = 'sine'; o.frequency.value = 880; g.gain.value = 0.08
    o.connect(g); g.connect(ctx.destination); o.start()
    g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.5)
    o.stop(ctx.currentTime + 0.5)
  } catch { /* sin audio disponible */ }
}
