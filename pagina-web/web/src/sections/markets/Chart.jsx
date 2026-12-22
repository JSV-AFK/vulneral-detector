import { useState } from 'react'

const W = 300, H = 90

// Una línea por moneda. `goodUp` es falso cuando subir significa que la moneda se debilita (yen, peso).
export default function Chart({ points, goodUp, format, label }) {
  const [at, setAt] = useState(null)
  if (!points || points.length < 2) return <div className="mk-empty">Reuniendo historia…</div>
  const xs = points.map((p) => Date.parse(p[0])), ys = points.map((p) => p[1])
  const x0 = xs[0], dx = xs[xs.length - 1] - x0 || 1, lo = Math.min(...ys), dy = Math.max(...ys) - lo || 1
  const xy = points.map((_, i) => [((xs[i] - x0) / dx) * W, H - 6 - ((ys[i] - lo) / dy) * (H - 12)])
  // Si el panel estuvo apagado no hay datos: la línea se corta en vez de inventar el tramo.
  const gap = Math.max(600e3, (dx / points.length) * 4)
  const runs = []
  xy.forEach((p, i) => { if (!i || xs[i] - xs[i - 1] > gap) runs.push([]); runs[runs.length - 1].push(p) })
  const path = (r) => r.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join('')
  const line = runs.map((r) => (r.length > 1 ? path(r) : `${path(r)}h0.5`)).join('')
  const area = runs.map((r) => `${path(r)}L${r[r.length - 1][0]} ${H}L${r[0][0]} ${H}Z`).join('')
  const change = ((ys[ys.length - 1] - ys[0]) / ys[0]) * 100 * (goodUp ? 1 : -1)
  const tone = change < 0 ? 'neg' : 'pos'
  const pick = (e) => {
    const r = e.currentTarget.getBoundingClientRect(), t = x0 + ((e.clientX - r.left) / r.width) * dx
    setAt(xs.reduce((best, v, i) => (Math.abs(v - t) < Math.abs(xs[best] - t) ? i : best), 0))
  }
  const i = Math.min(at ?? points.length - 1, points.length - 1)  // el refresco puede traer menos puntos
  const step = (e) => {
    const d = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0
    if (!d) return
    e.preventDefault()
    setAt(Math.max(0, Math.min(points.length - 1, i + d)))
  }
  return (
    <figure className={`mk-chart ${tone}`}>
      <figcaption>
        <b>{format(ys[i])}</b>
        <span>{at === null ? `${change < 0 ? '▼' : '▲'} ${Math.abs(change).toFixed(2)}%` : new Date(xs[i]).toLocaleString('es-CO', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}</span>
      </figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={`${label}: ${change < 0 ? 'cae' : 'sube'} ${Math.abs(change).toFixed(2)} por ciento en el periodo`}
        onPointerMove={pick} onPointerLeave={() => setAt(null)}
        tabIndex={0} onKeyDown={step} onBlur={() => setAt(null)}>
        <path className="mk-area" d={area} />
        <path className="mk-line" d={line} />
        {at !== null && <line className="mk-cross" x1={xy[i][0]} x2={xy[i][0]} y1="0" y2={H} />}
      </svg>
    </figure>
  )
}
