import { useEffect, useRef } from 'react'
import { geoDistance, geoGraticule10, geoInterpolate, geoOrthographic, geoPath } from 'd3-geo'
import { feature } from 'topojson-client'
import world from 'world-atlas/countries-110m.json'
import { COUNTRY_LABEL } from '../../utils.js'

// clave -> [código ISO numérico del mapa, lon, lat del marcador]
export const PLACES = {
  china: ['156', 104, 35], usa: ['840', -98, 39], espana: ['724', -3.7, 40.4],
  japon: ['392', 138, 36.5], colombia: ['170', -74, 4.6], israel: ['376', 35, 31.5],
}
const land = feature(world, world.objects.countries).features
const SIZE = 500

export default function Globe({ counts, links, focus, onSelect }) {
  const svg = useRef(null)
  const live = useRef({})
  live.current = { focus, links }

  useEffect(() => {
    const root = svg.current
    const projection = geoOrthographic().scale(SIZE / 2 - 8).translate([SIZE / 2, SIZE / 2]).clipAngle(90)
    const path = geoPath(projection)
    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const q = (s) => root.querySelector(s)
    let lon = 60, lat = -20, drag = null, frame = 0, last = 0, seen = '', visible = true, hovering = false

    const grid = geoGraticule10()
    const world110 = { type: 'FeatureCollection', features: land }
    const shapes = Object.fromEntries(Object.entries(PLACES).map(([k, [id]]) => [k, land.find((f) => f.id === id)]))

    const draw = () => {
      projection.rotate([lon, lat])
      q('.gl-grid').setAttribute('d', path(grid))
      q('.gl-land').setAttribute('d', path(world110))
      for (const [key, [, x, y]] of Object.entries(PLACES)) {
        q(`[data-country="${key}"]`).setAttribute('d', path(shapes[key]) || '')
        const mark = q(`[data-mark="${key}"]`)
        const visible = geoDistance([x, y], [-lon, -lat]) < Math.PI / 2
        mark.style.display = visible ? '' : 'none'
        if (visible) mark.setAttribute('transform', `translate(${projection([x, y])})`)
      }
      // Arcos: solo entre países que aparecen juntos en una misma noticia.
      q('.gl-arcs').setAttribute('d', live.current.links.map(([a, b]) => {
        const at = geoInterpolate(PLACES[a].slice(1), PLACES[b].slice(1))
        return path({ type: 'LineString', coordinates: Array.from({ length: 33 }, (_, i) => at(i / 32)) }) || ''
      }).join(''))
    }

    const tick = (t) => {
      frame = requestAnimationFrame(tick)
      if (!visible || t - last < 33) return
      const dt = Math.min(100, t - last)
      last = t
      const target = live.current.focus && PLACES[live.current.focus]
      if (drag || hovering) { /* manda el puntero: el país no se escapa del cursor */ } else if (target) {
        const dl = ((-target[1] - lon + 540) % 360) - 180, ease = still ? 1 : 0.12
        lon += dl * ease; lat += (-target[2] * 0.8 - lat) * ease
      } else if (!still) lon += dt * 0.006
      // Solo se redibuja si algo cambió.
      const state = `${lon.toFixed(2)} ${lat.toFixed(2)} ${live.current.links}`
      if (state !== seen) { seen = state; draw() }
    }
    const io = new IntersectionObserver(([en]) => { visible = en.isIntersecting })
    io.observe(root)
    const over = (e) => { hovering = e.pointerType === 'mouse' && !!e.target.closest('[data-key]') }
    const leave = () => { hovering = false }
    const cancel = () => { drag = null }
    frame = requestAnimationFrame(tick)

    const down = (e) => { drag = { x: e.clientX, y: e.clientY, lon, lat, moved: false } }
    const move = (e) => {
      if (!drag) return
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y
      if (Math.abs(dx) + Math.abs(dy) > 5) drag.moved = true
      lon = drag.lon + dx * 0.35; lat = Math.max(-60, Math.min(60, drag.lat - dy * 0.35))
    }
    const up = (e) => {
      if (drag && !drag.moved) {
        const key = e.target.closest?.('[data-key]')?.dataset.key
        if (key) onSelect(key)
      }
      drag = null
    }
    root.addEventListener('pointerdown', down)
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
    window.addEventListener('pointercancel', cancel)
    root.addEventListener('pointerover', over)
    root.addEventListener('pointerleave', leave)
    return () => {
      cancelAnimationFrame(frame)
      root.removeEventListener('pointerdown', down)
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      window.removeEventListener('pointercancel', cancel)
      root.removeEventListener('pointerover', over)
      root.removeEventListener('pointerleave', leave)
      io.disconnect()
    }
  }, [onSelect])

  const hover = (key) => ({ 'data-key': key })
  return (
    // Decorativo para lectores de pantalla: los botones de país de debajo hacen lo mismo con teclado.
    <svg ref={svg} className="gl" viewBox={`0 0 ${SIZE} ${SIZE}`} aria-hidden>
      <circle className="gl-sea" cx={SIZE / 2} cy={SIZE / 2} r={SIZE / 2 - 8} />
      <path className="gl-grid" />
      <path className="gl-land" />
      {Object.keys(PLACES).map((k) => <path key={k} data-country={k} className={`gl-watch ${focus === k ? 'on' : ''}`} {...hover(k)} />)}
      <path className="gl-arcs" />
      {Object.keys(PLACES).map((k) => (
        <g key={k} data-mark={k} className={`gl-mark ${focus === k ? 'on' : ''}`} {...hover(k)}>
          <circle r="16" fill="transparent" />
          {counts[k] > 0 && <circle className="gl-ping" r="5" />}
          <circle className="gl-dot" r="4.5" />
          <text y="-11">{COUNTRY_LABEL[k]} · {counts[k] || 0}</text>
        </g>
      ))}
    </svg>
  )
}
