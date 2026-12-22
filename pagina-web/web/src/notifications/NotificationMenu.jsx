import { useEffect, useState } from 'react'
import { createPortal } from 'react-dom'
import { useLiveCtx } from '../LiveContext.jsx'
import { GROUPS } from '../prefs.js'
import { ago, COUNTRY_LABEL, SEV_LABEL } from '../utils.js'
import './style.css'

const BROWSER_HELP = {
  unsupported: 'Este navegador no admite avisos del sistema. Seguirás viendo avisos en pantalla y sonido.',
  insecure: 'Los avisos del sistema solo funcionan desde localhost o desde una dirección HTTPS. Abre el panel con http://localhost:8765 o ponle HTTPS.',
  denied: 'El navegador los tiene bloqueados. Haz clic en el candado de la barra de direcciones, permite las notificaciones y recarga.',
  default: 'Aún no diste permiso. Pulsa el botón para activarlos.',
  granted: 'Activados. Si no ves nada, revisa que el sistema no esté en modo No molestar.',
}

function Toggle({ checked, onChange, label, hint, disabled }) {
  return (
    <label className={`nm-row ${disabled ? 'off' : ''}`}>
      <span><b>{label}</b>{hint && <small>{hint}</small>}</span>
      <input type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
    </label>
  )
}

function Preferences() {
  const live = useLiveCtx()
  const { prefs, setPrefs } = live
  const [kw, setKw] = useState('')
  const set = (patch) => setPrefs(patch)
  const addKw = () => {
    const v = kw.trim()
    if (v && !prefs.keywords.includes(v)) set({ keywords: [...prefs.keywords, v] })
    setKw('')
  }
  return (
    <div className="nm-prefs">
      <h4>Cómo avisar</h4>
      <Toggle label="Avisos en pantalla" hint="Tarjetas que aparecen abajo a la derecha" checked={prefs.channels.toast} onChange={(v) => set({ channels: { ...prefs.channels, toast: v } })} />
      <Toggle label="Sonido" checked={prefs.channels.sound} onChange={(v) => set({ channels: { ...prefs.channels, sound: v } })} />
      <Toggle label="Avisos del navegador" hint="Aparecen aunque tengas otra pestaña abierta"
        checked={prefs.channels.browser && live.bstate === 'granted'} disabled={live.bstate !== 'granted'}
        onChange={(v) => set({ channels: { ...prefs.channels, browser: v } })} />
      <p className={`nm-help ${live.bstate}`}>{BROWSER_HELP[live.bstate]}</p>
      <div className="nm-actions">
        {live.bstate === 'default' && <button className="btn" onClick={live.askBrowser}>Activar avisos del navegador</button>}
        {live.bstate === 'denied' && <button className="btn" onClick={live.refreshBrowserState}>Ya los permití, comprobar</button>}
        <button className="btn" onClick={live.sendTest}>Enviar una prueba</button>
      </div>

      <h4>Qué quieres recibir</h4>
      <Toggle label="Solo alertas" hint="Desactívalo para recibir cada evento nuevo de las categorías elegidas" checked={prefs.onlyAlerts} onChange={(v) => set({ onlyAlerts: v })} />
      <label className="nm-row">
        <span><b>Severidad mínima</b></span>
        <select className="select" value={prefs.minSeverity} onChange={(e) => set({ minSeverity: e.target.value })}>
          {['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>{SEV_LABEL[s]}{s === 'info' ? ' (todo)' : ' o más'}</option>)}
        </select>
      </label>
      {GROUPS.map(([group, items]) => (
        <div key={group} className="nm-group">
          <div className="nm-group-head"><span>{group}</span>
            <button className="nm-link" onClick={() => set({ categories: { ...prefs.categories, ...Object.fromEntries(items.map((i) => [i[0], true])) } })}>Todas</button>
            <button className="nm-link" onClick={() => set({ categories: { ...prefs.categories, ...Object.fromEntries(items.map((i) => [i[0], false])) } })}>Ninguna</button>
          </div>
          {items.map(([k, label, hint]) => (
            <Toggle key={k} label={label} hint={hint} checked={!!prefs.categories[k]} onChange={(v) => set({ categories: { ...prefs.categories, [k]: v } })} />
          ))}
        </div>
      ))}

      <h4>Países en diplomacia</h4>
      <p className="nm-help">Sin selección recibes los seis.</p>
      <div className="nm-chips">
        {Object.entries(COUNTRY_LABEL).map(([k, v]) => (
          <button key={k} className={`nm-chip ${prefs.countries.includes(k) ? 'on' : ''}`} aria-pressed={prefs.countries.includes(k)}
            onClick={() => set({ countries: prefs.countries.includes(k) ? prefs.countries.filter((c) => c !== k) : [...prefs.countries, k] })}>{v}</button>
        ))}
      </div>

      <h4>Palabras clave</h4>
      <p className="nm-help">Si un evento nombra alguna, te avisa siempre, sin importar las demás reglas. Por ejemplo: php, nginx, lockbit.</p>
      <div className="nm-kw">
        <input className="input" value={kw} placeholder="Añadir palabra" onChange={(e) => setKw(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && addKw()} aria-label="Nueva palabra clave" />
        <button className="btn" onClick={addKw}>Añadir</button>
      </div>
      <div className="nm-chips">
        {prefs.keywords.map((k) => <button key={k} className="nm-chip on" onClick={() => set({ keywords: prefs.keywords.filter((x) => x !== k) })} title="Quitar">{k} ×</button>)}
      </div>

      <h4>Horas de silencio</h4>
      <Toggle label="Sin sonido ni avisos del navegador" hint="Las tarjetas en pantalla y el historial siguen funcionando" checked={prefs.quiet.enabled} onChange={(v) => set({ quiet: { ...prefs.quiet, enabled: v } })} />
      {prefs.quiet.enabled && (
        <div className="nm-quiet">
          <label>Desde <input type="time" className="input" value={prefs.quiet.from} onChange={(e) => set({ quiet: { ...prefs.quiet, from: e.target.value } })} /></label>
          <label>Hasta <input type="time" className="input" value={prefs.quiet.to} onChange={(e) => set({ quiet: { ...prefs.quiet, to: e.target.value } })} /></label>
        </div>
      )}
      <p className="nm-help">Estas preferencias se guardan en este navegador.</p>
    </div>
  )
}

function Recent() {
  const live = useLiveCtx()
  return (
    <div className="nm-recent">
      {!live.history.length && <p className="nm-empty">Todavía no llegó ninguna alerta mientras tenías el panel abierto.</p>}
      {live.history.map((h) => (
        <a key={h.id} className={`nm-item sev-${h.event.severity}`} href={h.event.url || undefined} target="_blank" rel="noreferrer">
          <span className="nm-dot" />
          <span><b>{h.event.title}</b><small>{h.event.source} · {SEV_LABEL[h.event.severity]} · {ago(h.at)} · por {h.why}</small></span>
        </a>
      ))}
      {live.history.length > 0 && <button className="nm-link" onClick={live.clearHistory}>Vaciar historial</button>}
    </div>
  )
}

export default function NotificationMenu() {
  const live = useLiveCtx()
  const [open, setOpen] = useState(false)
  const [tab, setTab] = useState('recientes')
  useEffect(() => {
    if (!open) return
    live.refreshBrowserState()
    const onKey = (e) => e.key === 'Escape' && setOpen(false)
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])
  return (
    <>
      <button className="nm-bell btn" aria-label={`Notificaciones, ${live.unread} sin leer`} aria-haspopup="dialog"
        onClick={() => { setOpen(true); live.markRead() }}>
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>
        {live.unread > 0 && <span className="nm-badge">{live.unread > 9 ? '9+' : live.unread}</span>}
      </button>
      {open && createPortal(
        <div className="nm-overlay" onClick={() => setOpen(false)}>
          <aside className="nm-panel" role="dialog" aria-label="Notificaciones" onClick={(e) => e.stopPropagation()}>
            <header>
              <h3>Notificaciones</h3>
              <button className="nm-x" aria-label="Cerrar" onClick={() => setOpen(false)}>×</button>
            </header>
            <div className="tabs" role="tablist">
              {[['recientes', 'Recientes'], ['preferencias', 'Preferencias']].map(([k, t]) => (
                <button key={k} role="tab" aria-selected={tab === k} className="tab" onClick={() => setTab(k)}>{t}</button>
              ))}
            </div>
            <div className="nm-body">{tab === 'recientes' ? <Recent /> : <Preferences />}</div>
          </aside>
        </div>, document.body)}
    </>
  )
}
