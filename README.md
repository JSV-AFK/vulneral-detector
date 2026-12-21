# Vulneral Detector

Panel local de amenazas con peso mundial. Vulnerabilidades (todas, con estado de parche), directorio de hallazgos, diplomacia (China, EE. UU., España, Japón, Colombia, Israel), divisas (USD, EUR, JPY, COP y BTC), ciberataques, caídas de nube, sismos, brotes de salud y sanciones. Las alertas aparecen dentro del panel, sin mensajería.

## Categorías

El inicio es un resumen. La categoría **Seguridad informática** (`#/seguridad`) agrega estos módulos:

| Módulo | Qué muestra | Fuentes |
|---|---|---|
| IOC Directory | Hashes, IP, URL y paquetes maliciosos, con exportación en texto | URLhaus, Feodo Tracker, MalwareBazaar, OpenSSF Malicious Packages (vía OSV) |
| Incidentes | Ransomware, filtraciones y reportes 8-K punto 1.05 | ransomware.live, HIBP, SEC EDGAR |
| Threat Actors | Fichas de grupos APT y de ransomware: alias, técnicas, herramientas, actividad reciente | MITRE ATT&CK, ransomware.live |
| Zero-Day Watch | Día cero y explotadas sin parche | CVE.org, CISA KEV, avisos |
| Patch Intelligence | Parches para fallos críticos o explotados y boletines | CVE.org, KEV, boletines de proveedores |
| Detection Engineering | Reglas Sigma y YARA nuevas | SigmaHQ, signature-base (GitHub) |
| Certificate Watch | Certificados nuevos y emisores nunca vistos en tus dominios | crt.sh |
| Cyber Warfare | Ciberataques ligados a conflictos entre países | Google News RSS |
| Cyber Regulation | Normas, multas y obligaciones | Google News RSS |
| Security Research | Publicaciones técnicas | Google TAG, Microsoft, Project Zero, Talos, Unit 42, Krebs, BleepingComputer, The Hacker News, SANS, Cloudflare |
| Avisos oficiales | Campañas, ICS y alertas tempranas | CISA, CISA ICS, CERT-EU, NCSC UK, INCIBE |
| Amenazas contra IA | Técnicas de ataque contra sistemas de IA | MITRE ATLAS |

Para Certificate Watch añade tus dominios en `config.json`: `"cert_domains": ["tudominio.com"]`.

Fuentes más pesadas: ATT&CK baja un archivo de unos 40 MB una vez al día y necesita cerca de 500 MB de memoria durante unos segundos.

## Notificaciones

La campana de la barra abre el historial y las preferencias: avisos en pantalla, sonido, avisos del navegador, categorías, severidad mínima, países, palabras clave y horas de silencio. Se guardan en cada navegador. Los avisos del sistema exigen `localhost` o HTTPS, y el permiso del navegador.

## Ejecutar en local (WSL o Linux)

```bash
cd /mnt/c/proyectos/vulneral-detector
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python -m monitor check     # prueba cada fuente en vivo
PYTHONPATH=src python -m monitor serve     # abre http://localhost:8765
```

La interfaz ya viene compilada en `web/dist`. Para cambiarla: `cd web && npm install && npm run dev` (puerto 5173, con proxy a 8765) y `npm run build`.

## Primer paso: verifica las fuentes

`check` imprime qué fuentes responden. Varias direcciones de RSS en `config.json` son estimaciones (php.net, MSRC, Debian, Cisco, Departamento de Estado, OFAC, Consejo de la UE, OMS, ransomware.live). Corrige las que fallen en `config.json` y vuelve a ejecutar. La sección Fuentes del panel muestra el error de cada una.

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

## Límites honestos

Ninguna fuente pública es instantánea. Espera de 2 a 10 minutos entre la publicación y la alerta. CVE no tiene un campo de "sin parche": ese estado se deduce de la descripción. La primera vuelta de cada fuente guarda datos sin alertar.

## Pruebas

```bash
PYTHONPATH=src python -m pytest -q
```
