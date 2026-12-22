import { useState } from 'react'
import { useFetch } from '../../hooks.js'
import { useLiveCtx } from '../../LiveContext.jsx'
import { termsFor } from '../../mytech.js'
import './technews.css'

export default function TechNews() {
  const { prefs: { mytech } } = useLiveCtx()
  const [dayAgo] = useState(() => `${new Date(Date.now() - 864e5).toISOString().slice(0, 19)}Z`)
  const { data } = useFetch('/api/mytech', { terms: termsFor(mytech.techs).join(','), types: mytech.see.join(',') || 'nada', since: mytech.seen || dayAgo, limit: 1, scope: 'direct' }, { kinds: ['vuln'] })
  const n = mytech.techs.length ? data?.total || 0 : 0
  if (!n) return null
  return (
    <div className="wrap tn-wrap">
      <a className="tn" href="#/tecnologia/panel"><b>{n}</b> {n === 1 ? 'novedad' : 'novedades'} en tu tecnología <span aria-hidden>→</span></a>
    </div>
  )
}
