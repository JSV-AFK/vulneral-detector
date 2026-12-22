import { useEffect, useState } from 'react'
import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'
import { useLiveCtx } from '../../LiveContext.jsx'
import { TECHS, TYPES, techLabel, termsFor } from '../../mytech.js'
import { decodeSelection, encodeSelection } from '../../share.js'
import { hasVersions, isVersion, upgrade, verdict } from '../../versions.js'
import TechLogo from './TechLogo.jsx'
import '../security/style.css'
import './style.css'

const MODULES = [
  ['panel', 'Mi panel', 'Lo último sobre lo que usas.'],
  ['elegir', 'Mis tecnologías', 'Toca cada tecnología que uses. Se guarda solo en este navegador.'],
  ['avisos', 'Qué ver y avisos', 'Decide qué aparece en tu panel y de qué quieres que te avisemos.'],
]
const KNOWN = new Set(TECHS.flatMap(([, list]) => list.map(([id]) => id)))

export default function MyTech({ module }) {
  useTick()
  const { prefs, setPrefs, bstate, askBrowser } = useLiveCtx()
  const mine = prefs.mytech
  // se decide al entrar: si no, marcar la primera tecnología saltaría al panel
  const [initial] = useState(() => (mine.techs.length ? 'panel' : 'elegir'))
  const current = module || initial
  const [, label, desc] = MODULES.find(([id]) => id === current) || MODULES[0]
  const set = (patch) => setPrefs((p) => ({ ...p, mytech: { ...p.mytech, ...patch } }))
  const toggle = (key, id) => set({ [key]: mine[key].includes(id) ? mine[key].filter((x) => x !== id) : [...mine[key], id] })
  return (
    <section className="sx-root mt-root">
      <div className="wrap">
        <p className="sx-crumb"><a href="#top">Inicio</a> / Mi tecnología</p>
        <h1 className="sx-title">Mi tecnología</h1>
        <div className="sx-layout">
          <nav className="sx-nav" aria-label="Módulos">
            {MODULES.map(([id, t]) => <a key={id} href={`#/tecnologia/${id}`} aria-current={id === current ? 'page' : undefined} className={id === current ? 'on' : ''}>{t}</a>)}
          </nav>
          <div className="sx-main" key={current}>
            <h2>{label}</h2>
            <p className="sx-desc-top">{desc}</p>
            <Incoming set={set} />
            {current === 'elegir' && <Pick mine={mine} toggle={toggle} set={set} />}
            {current === 'avisos' && <Notices mine={mine} toggle={toggle} bstate={bstate} askBrowser={askBrowser} />}
            {current === 'panel' && <Panel mine={mine} set={set} />}
          </div>
        </div>
      </div>
    </section>
  )
}

// Una selección que llega en un enlace nunca se aplica sola: reemplazaría la tuya.
function Incoming({ set }) {
  const shared = decodeSelection(location.hash)
  if (!shared) return null
  const names = shared.techs.map((t) => techLabel(t) + (shared.versions[t] ? ` ${shared.versions[t]}` : ''))
  return (
    <div className="panel mt-incoming" role="alert">
      <p>Este enlace trae {names.length} tecnologías: <b>{names.join(', ')}</b>. Si la usas, reemplaza tu selección actual.</p>
      <button className="btn mt-go" onClick={() => { set(shared); location.hash = '#/tecnologia/panel' }}>Usar esta selección</button>
      <button className="mt-link" onClick={() => { location.hash = '#/tecnologia' }}>Ignorar</button>
    </div>
  )
}

function Versions({ mine, set }) {
  const techs = mine.techs.filter(hasVersions)
  if (!techs.length) return null
  return (
    <>
      <h3 className="mt-group">Tu versión (opcional)</h3>
      <p className="mt-note">Si la escribes, tu panel intenta decirte si cada falla te afecta.</p>
      <div className="mt-versions">
        {techs.map((t) => {
          const v = mine.versions[t] || ''
          return (
            <label key={t}>
              <TechLogo id={t} /><span>{techLabel(t)}</span>
              <input className="input" value={v} placeholder="ej. 1.24.0" maxLength={24} inputMode="decimal" aria-invalid={v !== '' && !isVersion(v)}
                onChange={(e) => set({ versions: { ...mine.versions, [t]: e.target.value.trim() } })} />
            </label>
          )
        })}
      </div>
    </>
  )
}

function Share({ mine }) {
  const [link, setLink] = useState('')
  const [copied, setCopied] = useState(false)
  const share = async () => {
    const url = `${location.origin}${location.pathname}#/tecnologia/elegir?s=${encodeSelection(mine)}`
    setLink(url)
    try { await navigator.clipboard.writeText(url); setCopied(true) } catch { setCopied(false) }
  }
  return (
    <div className="mt-share">
      <button className="btn" onClick={share}>Compartir mi selección</button>
      {link && <input className="input" readOnly value={link} onFocus={(e) => e.target.select()} aria-label="Enlace con tu selección" />}
      {link && <span className="mt-note" role="status">{copied ? 'Enlace copiado' : 'Cópialo del cuadro'}</span>}
    </div>
  )
}

const VERDICT = {
  afectada: (fix) => ['bad', fix ? `te afecta: actualiza a ${fix} o superior` : 'te afecta: la fuente no indica a qué versión actualizar'],
  'no-afectada': () => ['ok', 'según la fuente, no está entre las versiones afectadas'],
  arreglada: (fix) => ['ok', `ya incluye la corrección (${fix})`],
  'sin-confirmar': (fix) => ['', `sin confirmar si te afecta${fix ? ` (corregida en ${fix})` : ''}`],
}

function Verdicts({ e, mine }) {
  return mine.techs.map((t) => {
    const version = mine.versions[t]
    const r = version && verdict(e, t, version)
    if (!r) return null
    const [cls, text] = VERDICT[r.status](r.fix)
    return <p key={t} className={`mt-verdict ${cls}`}>Tu {techLabel(t)} {version}: {text}</p>
  })
}

// Mira más allá de la primera página del panel: la falla que te afecta puede no ser la más reciente.
function Upgrade({ tech, version }) {
  const { data } = useFetch('/api/mytech', { terms: termsFor([tech]).join(','), types: 'vuln', scope: 'direct', limit: 500 }, { kinds: ['vuln'] })
  const r = upgrade(data?.events || [], tech, version)
  if (!r) return null
  return (
    <div className="panel mt-upgrade">
      <TechLogo id={tech} />
      <p>Tu {techLabel(tech)} {version}: <b>{r.fix ? `actualiza a ${r.fix} o superior` : 'revisa las fallas marcadas'}</b>. Te {r.count === 1 ? 'afecta 1 falla' : `afectan ${r.count} fallas`} de las registradas aquí.</p>
    </div>
  )
}

function Tile({ id, name, on, onClick, i, remove }) {
  return (
    <button className={`mt-tile ${on ? 'on' : ''}`} style={{ '--i': i }} aria-pressed={remove ? undefined : on} aria-label={remove ? `Quitar ${id}` : undefined} onClick={onClick}>
      <TechLogo id={id} />
      <span>{name}</span>
    </button>
  )
}

function Pick({ mine, toggle, set }) {
  const [custom, setCustom] = useState('')
  const add = () => {
    const typed = custom.trim().toLowerCase().replace(/,/g, ' ')
    const known = TECHS.flatMap(([, list]) => list).find(([id, name, ...more]) => [id, name.toLowerCase(), ...more].includes(typed))
    const v = known ? known[0] : typed
    if (v && !mine.techs.includes(v)) set({ techs: [...mine.techs, v] })
    setCustom('')
  }
  const own = mine.techs.filter((t) => !KNOWN.has(t))
  let i = 0
  return (
    <>
      <div className="mt-bar">
        <span aria-live="polite"><b>{mine.techs.length}</b> elegidas</span>
        {mine.techs.length > 0 && <>
          <button className="mt-link" onClick={() => window.confirm('¿Quitar todas las tecnologías elegidas?') && set({ techs: [] })}>Quitar todas</button>
          <a className="btn mt-go" href="#/tecnologia/panel">Ver mi panel →</a>
        </>}
      </div>
      {TECHS.map(([group, list]) => (
        <div key={group}>
          <h3 className="mt-group">{group}</h3>
          <div className="mt-grid">
            {list.map(([id, name]) => <Tile key={id} id={id} name={name} i={Math.min(i++, 20)} on={mine.techs.includes(id)} onClick={() => toggle('techs', id)} />)}
          </div>
        </div>
      ))}
      <h3 className="mt-group">Otra que no esté en la lista</h3>
      <div className="mt-add">
        <input className="input" value={custom} placeholder="Por ejemplo: grafana" maxLength={40} onChange={(e) => setCustom(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && add()} aria-label="Otra tecnología" />
        <button className="btn" onClick={add}>Añadir</button>
      </div>
      {own.length > 0 && <div className="mt-grid">{own.map((t) => <Tile key={t} id={t} name={`${t} ×`} i={0} on remove onClick={() => toggle('techs', t)} />)}</div>}
      <Versions mine={mine} set={set} />
      {mine.techs.length > 0 && <Share mine={mine} />}
      {mine.techs.length > 0 && <p className="mt-end"><a className="btn mt-go" href="#/tecnologia/panel">Ver mi panel →</a></p>}
    </>
  )
}

function Notices({ mine, toggle, bstate, askBrowser }) {
  return (
    <div className="panel mt-notices">
      <table className="mt-types">
        <thead><tr><th scope="col">Contenido</th><th scope="col">Ver</th><th scope="col">Avisarme</th></tr></thead>
        <tbody>
          {TYPES.map(([id, label]) => (
            <tr key={id}><th scope="row">{label}</th>
              {[['see', 'Ver'], ['notify', 'Avisarme de']].map(([key, verb]) => (
                <td key={key}><input type="checkbox" role="switch" className="mt-switch" checked={mine[key].includes(id)} onChange={() => toggle(key, id)} aria-label={`${verb} ${label}`} /></td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-note">Los avisos llegan mientras tengas la página abierta.</p>
      {bstate === 'default' && <button className="btn" onClick={askBrowser}>Activar avisos del navegador</button>}
    </div>
  )
}

function Panel({ mine, set }) {
  const [only, setOnly] = useState('')
  // al abrir el panel, lo anterior cuenta como visto para el aviso del inicio
  useEffect(() => { set({ seen: `${new Date().toISOString().slice(0, 19)}Z` }) }, [])
  const [limit, setLimit] = useState(10)
  const [scope, setScope] = useState('direct')
  const pick = (id) => { setOnly(id); setLimit(10) }
  const techs = only && mine.techs.includes(only) ? [only] : mine.techs
  const on = techs.length > 0 && mine.see.length > 0
  const { data, error, loading } = useFetch('/api/mytech', { terms: termsFor(techs).join(','), types: mine.see.join(',') || 'nada', limit, scope }, { kinds: ['vuln'] })
  const events = on ? data?.events || [] : []
  if (!mine.techs.length) return <div className="panel empty">Aún no elegiste tecnologías. <a href="#/tecnologia/elegir">Elígelas aquí</a>.</div>
  if (!mine.see.length) return <div className="panel empty">No marcaste nada para ver. <a href="#/tecnologia/avisos">Cámbialo aquí</a>.</div>
  return (
    <>
      <div className="mt-filter" role="group" aria-label="Filtrar por tecnología">
        <button aria-pressed={!only} className={`mt-pill ${!only ? 'on' : ''}`} onClick={() => pick('')}>Todas</button>
        {mine.techs.map((t) => (
          <button key={t} aria-pressed={only === t} className={`mt-pill ${only === t ? 'on' : ''}`} onClick={() => pick(t)}><TechLogo id={t} />{techLabel(t)}</button>
        ))}
      </div>
      {techs.filter((t) => isVersion(mine.versions[t] || '') && hasVersions(t)).map((t) => <Upgrade key={t + mine.versions[t]} tech={t} version={mine.versions[t]} />)}
      <div className="mt-filter" role="group" aria-label="Qué tan directo">
        {[['direct', 'Directas', 'Del producto en sí'], ['related', 'Relacionadas', 'Plugins, librerías y menciones']].map(([id, name, hint]) => (
          <button key={id} aria-pressed={scope === id} title={hint} className={`mt-pill ${scope === id ? 'on' : ''}`} onClick={() => { setScope(id); setLimit(10) }}>{name}{data?.counts && ` (${data.counts[id]})`}</button>
        ))}
      </div>
      {error && <div className="panel error">{error}</div>}
      {loading && !data && <div className="panel empty">Cargando…</div>}
      {data && !events.length && <div className="panel empty">{scope === 'direct' && data.counts.related ? 'Nada directo sobre tus tecnologías. Mira en «Relacionadas».' : 'Nada sobre tus tecnologías con estos filtros.'}</div>}
      <div className={loading ? 'mt-stale' : ''} aria-busy={loading}>{events.map((e) => <EventCard key={e.id} e={e} note={<Verdicts e={e} mine={mine} />} />)}</div>
      {on && data?.total > events.length && limit < 500 && <p style={{ textAlign: 'center' }}><button className="btn" onClick={() => setLimit(limit + 20)}>Ver más ({data.total})</button></p>}
    </>
  )
}
