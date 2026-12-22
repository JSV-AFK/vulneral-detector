import { useEffect, useState } from 'react'

// Rutas por hash. #/seguridad y #/seguridad/<modulo> abren la categoría. Cualquier otro hash es el inicio.
export function parseHash(h = location.hash) {
  const m = h.match(/^#\/(seguridad|ia|ingenieria|frentes|tecnologia)(?:\/([\w-]+))?/)
  return m ? { page: m[1], module: m[2] || '' } : { page: 'home', module: '' }
}

export function useRoute() {
  const [route, setRoute] = useState(parseHash)
  useEffect(() => {
    const on = () => setRoute(parseHash())
    window.addEventListener('hashchange', on)
    return () => window.removeEventListener('hashchange', on)
  }, [])
  return route
}
