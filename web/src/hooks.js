import { useCallback, useEffect, useRef, useState } from 'react'
import { getJSON, onLive } from './api.js'

// Carga una lista desde la API y la refresca (con espera corta) cuando llega un evento en vivo del tipo indicado.
export function useFetch(path, query, { kinds, every } = {}) {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const key = JSON.stringify([path, query])
  const timer = useRef(null)
  const seq = useRef(0)

  const load = useCallback(() => {
    const n = ++seq.current
    const latest = () => n === seq.current
    getJSON(path, query).then((d) => { if (latest()) { setData(d); setError('') } }).catch((e) => latest() && setError(e.message)).finally(() => latest() && setLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])

  useEffect(() => { setLoading(true); load() }, [load])
  useEffect(() => {
    const off = onLive((m) => {
      if (kinds && !kinds.includes(m.event.kind)) return
      clearTimeout(timer.current)
      timer.current = setTimeout(load, 600)
    })
    const iv = every ? setInterval(load, every) : null
    return () => { off(); clearTimeout(timer.current); if (iv) clearInterval(iv) }
  }, [load, every, JSON.stringify(kinds)])

  return { data, error, loading, reload: load }
}

export function useTick(ms = 30000) {
  const [, set] = useState(0)
  useEffect(() => { const i = setInterval(() => set((n) => n + 1), ms); return () => clearInterval(i) }, [ms])
}
