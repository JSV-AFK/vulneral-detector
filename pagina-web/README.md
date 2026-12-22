# Vulneral Detector · página web

**Todo lo que falla en el mundo, visto desde la ingeniería y la ciberseguridad.** Un panel propio que lee fuentes públicas y oficiales y muestra vulnerabilidades con su estado de parche, incidentes, caídas de nube, fallos de software e infraestructura, avances y problemas de la IA, diplomacia y mercados. Sin cuentas, sin pagos y sin intermediarios de mensajería.

![Inicio: globo interactivo y alertas en vivo](docs/img/inicio.png)

## Qué incluye

| Apartado | Para qué sirve |
|---|---|
| Sala de guerra | Globo con los países vigilados y alertas en vivo |
| Resumen | Lo más grave de las últimas 24 horas, listo para copiar |
| Parchea hoy | Fallas explotadas que ya tienen parche |
| Relevante y Vulnerabilidades | Qué es nuevo, qué se parchó, qué se actualizó y qué sigue igual |
| Seguridad informática (`#/seguridad`) | Indicadores, incidentes, grupos de amenaza, día cero, reglas de detección y más |
| Inteligencia artificial (`#/ia`) | Lanzamientos, investigación, incidentes, seguridad y regulación |
| Ingeniería (`#/ingenieria`) | Fallos de software, infraestructura, retiros de productos y caídas de nube |
| Mi tecnología (`#/tecnologia`) | Solo lo que afecta a lo que tú usas |
| Nube, mercados y diplomacia | Reportes por proveedor, divisas y noticias por país |

## Mi tecnología

![Panel con veredicto por versión](docs/img/mi-tecnologia.png)

- Eliges tus tecnologías (Docker, AWS, nginx, Python…) y, si quieres, tu versión.
- El panel separa las fallas **directas** (del producto) de las **relacionadas** (plugins, librerías y menciones).
- Cuando la fuente publica los rangos afectados, dice si tu versión está afectada y a cuál actualizar. Si no hay datos suficientes, dice «sin confirmar».
- Puedes compartir tu selección con un enlace y elegir de qué quieres avisos.
- La selección se guarda solo en tu navegador.

## Inicio rápido

```bash
git clone https://github.com/JSV-AFK/vulneral-detector
cd vulneral-detector/pagina-web
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python -m monitor serve     # abre http://localhost:8765
```

La interfaz ya viene compilada. La primera vez las fuentes tardan unos minutos en llenar el panel.

## Cómo está hecho

Python (FastAPI y SQLite) recoge y combina las fuentes; React y Vite muestran el panel, que se actualiza en vivo.

## Seguridad informática en detalle

| Módulo | Qué muestra | Fuentes |
|---|---|---|
| IOC Directory | Hashes, IP, URL y paquetes maliciosos, con exportación en texto | URLhaus, Feodo Tracker, MalwareBazaar, OpenSSF Malicious Packages (vía OSV) |
| Incidentes | Ransomware, filtraciones y reportes 8-K punto 1.05 | ransomware.live, HIBP, SEC EDGAR |
| Threat Actors | Fichas de grupos APT y de ransomware: alias, técnicas, herramientas, actividad reciente | MITRE ATT&CK, ransomware.live |
| Zero-Day Watch | Día cero y explotadas sin parche | CVE.org, CISA KEV, avisos |
| Patch Intelligence | Parches para fallos críticos o explotados y boletines | CVE.org, KEV, boletines de proveedores |
| Detection Engineering | Reglas Sigma y YARA nuevas | SigmaHQ, signature-base (GitHub) |
| Certificate Watch | Certificados nuevos y emisores nunca vistos en tus dominios | crt.sh |
| Cyber Warfare | Ciberataques ligados a conflictos entre países | Feeds RSS de medios especializados |
| Cyber Regulation | Normas, multas y obligaciones | Feeds RSS de medios y organismos oficiales |
| Security Research | Publicaciones técnicas | Google TAG, Microsoft, Project Zero, Talos, Unit 42, Krebs, BleepingComputer, The Hacker News, SANS, Cloudflare |
| Avisos oficiales | Campañas, ICS y alertas tempranas | CISA, CISA ICS, CERT-EU, NCSC UK, INCIBE |
| Amenazas contra IA | Técnicas de ataque contra sistemas de IA | MITRE ATLAS |

Para Certificate Watch añade tus dominios en `config.json`: `"cert_domains": ["tudominio.com"]`.

Fuentes más pesadas: ATT&CK baja un archivo de unos 40 MB una vez al día y necesita cerca de 500 MB de memoria durante unos segundos.

## Notificaciones

La campana de la barra abre el historial y las preferencias: avisos en pantalla, sonido, avisos del navegador, categorías, severidad mínima, países, palabras clave y horas de silencio. Se guardan en cada navegador. Los avisos del sistema exigen `localhost` o HTTPS, y el permiso del navegador.

## Desarrollo

```bash
PYTHONPATH=src python -m monitor check     # prueba cada fuente en vivo
PYTHONPATH=src python -m pytest -q         # pruebas del servidor
cd web && npm install && npm test          # pruebas de la interfaz
npm run dev                                # puerto 5173, con proxy a 8765
npm run build                              # vuelve a compilar web/dist
```

Si una fuente falla, el apartado Fuentes del panel muestra el error; las direcciones se corrigen en `config.json`.

## Otros equipos y celular

- Misma red: usa la dirección LAN que imprime `serve` (por ejemplo `http://192.168.1.20:8765`). En WSL puede hacer falta reenviar el puerto.
- Fuera de casa: Tailscale, sin abrir puertos.
- Instalable como app desde el navegador (PWA).
- Variable `MONITOR_TOKEN`: exige token. Abre el panel una vez con `?token=TU_TOKEN`.
- Servidor y panel en equipos distintos: abre el panel con `?api=https://tu-servidor` y define `MONITOR_CORS`.

## Docker y AWS

```bash
docker build -t vulneral-detector .
docker run -d -p 8765:8765 -v vd-data:/data -e MONITOR_TOKEN=cambia-esto vulneral-detector
```

En AWS: una instancia pequeña (EC2 o Lightsail) o ECS Fargate con un volumen persistente para `/data`. Pon HTTPS delante (Caddy o un balanceador) y define siempre `MONITOR_TOKEN`. Una sola instancia: la base es SQLite.

## Variables

`MONITOR_DB`, `MONITOR_PORT`, `MONITOR_HOST`, `MONITOR_CONFIG`, `MONITOR_WEB`, `MONITOR_TOKEN`, `MONITOR_CORS`, `GITHUB_TOKEN` (sube el límite de la API de avisos de GitHub).

## Fuente con clave

Sin esta variable, la sección Fuentes la muestra en rojo y el resto funciona igual. No pongas la clave en `config.json`.

| Variable | Cómo se obtiene | Condición |
|---|---|---|
| `GUARDIAN_API_KEY` | https://open-platform.theguardian.com/access/ | Gratis solo para uso no comercial |

```bash
export GUARDIAN_API_KEY=tu-clave
PYTHONPATH=src python -m monitor serve
```

## Límites honestos

- Ninguna fuente pública es instantánea: espera de 2 a 10 minutos entre la publicación y la alerta.
- No ver un aviso no significa estar a salvo. Confirma en la fuente oficial antes de decidir sobre un sistema importante.
- CVE no tiene un campo de «sin parche»: ese estado se deduce de la descripción.
- La primera vuelta de cada fuente guarda datos sin alertar.
- Antes de publicarlo en internet, revisa las condiciones de uso de cada fuente y define `MONITOR_TOKEN`.
- No es asesoría de inversión ni de seguridad. Los logos son marcas de sus dueños.

La versión de terminal está en [`../terminal`](../terminal) y no depende de esta.
