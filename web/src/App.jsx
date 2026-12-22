import { useEffect } from 'react'
import { LiveProvider } from './LiveContext.jsx'
import { useRoute } from './router.js'
import Toasts from './notifications/Toasts.jsx'
import AnnouncementNav from './sections/announcement-nav/App.jsx'
import WarRoom from './sections/war/App.jsx'
import Summary from './sections/summary/App.jsx'
import MyTech from './sections/mytech/App.jsx'
import TechNews from './sections/mytech/TechNews.jsx'
import PatchNow from './sections/relevant/PatchNow.jsx'
import Relevant from './sections/relevant/App.jsx'
import Categories from './sections/categories/App.jsx'
import Vulnerabilities from './sections/vulnerabilities/App.jsx'
import Diplomacy from './sections/diplomacy/App.jsx'
import Markets from './sections/markets/App.jsx'
import Fronts from './sections/fronts/App.jsx'
import CloudSection from './sections/fronts/CloudSection.jsx'
import Sources from './sections/sources/App.jsx'
import Footer from './sections/footer/App.jsx'
import Category, { CATEGORIES } from './sections/security/App.jsx'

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
        {route.page === 'tecnologia' ? <MyTech module={route.module} /> : route.page === 'frentes' ? <Fronts /> : CATEGORIES[route.page] ? <Category key={route.page} page={route.page} module={route.module} /> : (
          <>
            <TechNews />
            <WarRoom />
            <Summary />
            <Categories />
            <PatchNow />
            <Relevant />
            <CloudSection />
            <Markets />
            <Vulnerabilities />
            <Diplomacy />
            <Sources />
          </>
        )}
      </main>
      <Footer />
      <Toasts />
    </LiveProvider>
  )
}
