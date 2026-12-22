// La selección viaja en el enlace: #/tecnologia/elegir?s=docker,nginx@1.24.0
import { isVersion } from './versions.js'

export const encodeSelection = ({ techs, versions = {} }) => techs
  .map((t) => encodeURIComponent(t) + (versions[t] && isVersion(versions[t]) ? `@${versions[t]}` : '')).join(',')

// Lo que llega en un enlace es ajeno: se limita en cantidad y largo, y las versiones se validan.
export function decodeSelection(hash) {
  const raw = hash.match(/[?&]s=([^&]*)/)?.[1]
  if (!raw) return null
  const techs = [], versions = {}
  try {
    for (const part of raw.split(',').slice(0, 60)) {
      const [name, version] = part.split('@')
      const tech = decodeURIComponent(name).toLowerCase().replace(/,/g, ' ').trim().slice(0, 40)
      if (!tech || techs.includes(tech)) continue
      techs.push(tech)
      if (version && isVersion(version)) versions[tech] = version
    }
  } catch { return null }
  return techs.length ? { techs, versions } : null
}
