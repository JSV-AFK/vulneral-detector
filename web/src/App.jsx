import { useEffect } from 'react'
import { LiveProvider } from './LiveContext.jsx'
import { useRoute } from './router.js'
import Toasts from './notifications/Toasts.jsx'
import AnnouncementNav from './sections/announcement-nav/App.jsx'
import Hero from './sections/hero/App.jsx'
import Categories from './sections/categories/App.jsx'
import Vulnerabilities from './sections/vulnerabilities/App.jsx'
import Directory from './sections/directory/App.jsx'
import Diplomacy from './sections/diplomacy/App.jsx'
import Markets from './sections/markets/App.jsx'
import Fronts from './sections/fronts/App.jsx'
import Sources from './sections/sources/App.jsx'
import Footer from './sections/footer/App.jsx'
import Security from './sections/security/App.jsx'

export default function App() {
  const route = useRoute()
  // Al volver al inicio desde otra página, el ancla se resuelve cuando ya existe la sección.
  useEffect(() => {
    if (route.page !== 'home') { window.scrollTo(0, 0); return }
    const id = location.hash.replace('#', '')
    const el = id && document.getElementById(id)
    if (el) el.scrollIntoView(); else if (!id) window.scrollTo(0, 0)
  }, [route.page])
  return (
    <LiveProvider>
      <AnnouncementNav />
      <main>
        {route.page === 'seguridad' ? <Security module={route.module} /> : (
          <>
            <Hero />
            <Categories />
            <Vulnerabilities />
            <Directory />
            <Diplomacy />
            <Markets />
            <Fronts />
            <Sources />
          </>
        )}
      </main>
      <Footer />
      <Toasts />
    </LiveProvider>
  )
}
