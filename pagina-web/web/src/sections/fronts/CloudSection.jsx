import Cloud from './Cloud.jsx'

export default function CloudSection() {
  return (
    <section className="section" id="nube">
      <div className="wrap">
        <div className="section-head">
          <div>
            <p className="eyebrow">AWS, Azure, Google Cloud, Cloudflare y GitHub</p>
            <h2>Caídas de la nube</h2>
            <p>Lo que cada proveedor reportó en su página de estado: cuándo, cuánto duró y si sigue activo.</p>
          </div>
        </div>
        <Cloud />
      </div>
    </section>
  )
}
