// Logos de Simple Icons (archivos CC0; las marcas son de sus dueños). Van en un solo color, el de la paleta.
import {
  siAndroid, siApache, siCisco, siCloudflare, siDjango, siDocker, siDotnet, siFirefoxbrowser, siFortinet, siGit, siGithub,
  siGitlab, siGooglechrome, siGooglecloud, siIos, siJenkins, siKubernetes, siLinux, siMacos, siMongodb, siMysql, siNginx,
  siNodedotjs, siNpm, siOpenjdk, siOpenssl, siPhp, siPostgresql, siPypi, siPython, siReact, siRedis, siTerraform, siVmware,
  siWordpress,
} from 'simple-icons'

const ICONS = {
  git: siGit, github: siGithub, gitlab: siGitlab, jenkins: siJenkins, npm: siNpm, pypi: siPypi, docker: siDocker,
  kubernetes: siKubernetes, gcp: siGooglecloud, cloudflare: siCloudflare, vmware: siVmware, terraform: siTerraform,
  python: siPython, nodejs: siNodedotjs, java: siOpenjdk, php: siPhp, react: siReact, django: siDjango, dotnet: siDotnet,
  nginx: siNginx, apache: siApache, wordpress: siWordpress, postgresql: siPostgresql, mysql: siMysql, redis: siRedis,
  mongodb: siMongodb, linux: siLinux, macos: siMacos, android: siAndroid, ios: siIos, chrome: siGooglechrome,
  firefox: siFirefoxbrowser, openssl: siOpenssl, cisco: siCisco, fortinet: siFortinet,
}
// Marcas que la librería no distribuye, y tecnologías escritas a mano: iniciales.
const LETTERS = { aws: 'AWS', azure: 'Az', windows: 'Win' }

export default function TechLogo({ id }) {
  const icon = ICONS[id]
  if (!icon) return <span className="mt-letters" aria-hidden>{LETTERS[id] || id.slice(0, 2).toUpperCase()}</span>
  return <svg className="mt-logo" viewBox="0 0 24 24" fill="currentColor" aria-hidden><path d={icon.path} /></svg>
}
