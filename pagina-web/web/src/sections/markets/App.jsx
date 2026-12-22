import EventCard from '../../components/EventCard.jsx'
import { useFetch, useTick } from '../../hooks.js'
import Chart from './Chart.jsx'
import './style.css'

const NAME = { USD: 'Dólar', EUR: 'Euro', JPY: 'Yen', COP: 'Peso colombiano', BTC: 'Bitcoin' }
const fmtPct = (v) => (v === null || v === undefined ? 'sin datos' : `${v > 0 ? '+' : ''}${v.toFixed(2)}%`)
const fmtPrice = (c, p) => (p == null ? '' : c === 'BTC' ? `US$ ${Math.round(p).toLocaleString('es-CO')}` : c === 'EUR' ? `US$ ${p.toFixed(4)} por euro` : c === 'JPY' ? `¥ ${p.toFixed(2)} por US$` : c === 'COP' ? `$ ${Math.round(p).toLocaleString('es-CO')} por US$` : '')

// moneda, símbolo, si subir es bueno
const SERIES = [['EUR', 'EURUSD', true], ['JPY', 'USDJPY', false], ['COP', 'USDCOP', false], ['BTC', 'BTCUSD', true]]

function Bar({ v }) {
  if (v === null || v === undefined) return <div className="mk-bar" />
  const w = Math.min(100, Math.abs(v) * 8)
  return <div className="mk-bar"><i className={v < 0 ? 'neg' : 'pos'} style={{ width: `${w}%` }} /></div>
}

export default function Markets() {
  useTick()
  const m = useFetch('/api/markets', {}, { every: 60000 })
  const drops = useFetch('/api/events', { kind: 'market', limit: 20 }, { kinds: ['market'] })
  const history = useFetch('/api/markets/history', {}, { every: 60000 })
  const rows = m.data?.ranking || []
  return (
    <section className="mk-root section" id="mercados">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">Dólar, euro, yen, peso colombiano y bitcoin</p>
            <h2>Mercados</h2>
            <p>Ranking de las mayores caídas frente a las demás monedas. El dólar se mide contra el euro y el yen. El resto, contra el dólar. Las tasas se leen cada minuto, así que el historial de 7 días se completa con el tiempo.</p>
          </div>
        </div>
        {m.error && <div className="panel error">{m.error}</div>}
        <div className="mk-grid">
          {SERIES.map(([c, sym, goodUp]) => (
            <div key={c} className="panel mk-card">
              <h3>{NAME[c]} <small>{sym.slice(0, 3)}/{sym.slice(3)}</small></h3>
              <Chart label={NAME[c]} goodUp={goodUp} points={history.data?.history?.[sym]} format={(v) => fmtPrice(c, v)} />
            </div>
          ))}
        </div>
        <p className="mk-note">Últimos 7 días guardados. Verde: la moneda se fortalece; rojo: se debilita. El dólar se compara en la tabla contra el euro y el yen.</p>
        <div className="panel mk-table" role="table" aria-label="Ranking de caídas">
          <div className="mk-row head" role="row"><span>Moneda</span><span>24 horas</span><span>7 días</span><span className="mk-price">Precio</span></div>
          {rows.map((r) => (
            <div className="mk-row" role="row" key={r.currency}>
              <span className="mk-name"><b>{r.currency}</b> {NAME[r.currency]}</span>
              <span className="mk-cell"><em className={r.change_24h_pct < 0 ? 'neg' : r.change_24h_pct > 0 ? 'pos' : ''}>{fmtPct(r.change_24h_pct)}</em><Bar v={r.change_24h_pct} /></span>
              <span className="mk-cell"><em className={r.change_7d_pct < 0 ? 'neg' : r.change_7d_pct > 0 ? 'pos' : ''}>{fmtPct(r.change_7d_pct)}</em></span>
              <span className="mk-price">{fmtPrice(r.currency, r.price)}</span>
            </div>
          ))}
          {m.data && !rows.length && <div className="empty">Reuniendo los primeros precios…</div>}
        </div>
        <h3 className="mk-sub">Caídas que superaron el umbral</h3>
        {drops.data && !drops.data.events.length && <div className="panel empty">Ninguna caída fuerte por ahora. Se alerta cuando una moneda baja más de su umbral en 24 horas.</div>}
        <div>{(drops.data?.events || []).map((e) => <EventCard key={e.id} e={e} />)}</div>
      </div>
    </section>
  )
}
