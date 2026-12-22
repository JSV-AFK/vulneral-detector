import './style.css'

export default function Footer() {
  return (
    <footer className="ft-root">
      <div className="wrap ft-in">
        <div>
          <strong>Vulneral Detector</strong>
          <p>Monitor de amenazas con peso mundial. Lee fuentes públicas y gratuitas directamente, sin intermediarios de mensajería.</p>
        </div>
        <p className="ft-note">Ninguna fuente pública es instantánea. El panel sondea cada pocos minutos y muestra cuándo publicó la fuente y cuándo lo detectó. No es asesoría de inversión ni de seguridad.</p>
      </div>
    </footer>
  )
}
