# Vulneral Detector

**Todo lo que falla en el mundo, visto desde la ingeniería y la ciberseguridad.**

![Sala de guerra: globo interactivo y alertas en vivo](pagina-web/docs/img/inicio.png)

## Por qué existe

Enterarse de lo que se rompe obliga a revisar decenas de sitios: bases de fallas, avisos de cada proveedor, páginas de estado, medios de seguridad y noticias. Este proyecto los reúne en un solo lugar, con la ingeniería y la ciberseguridad en el centro, y responde a dos preguntas:

1. **¿Qué está fallando ahora?** La página web.
2. **¿Me afecta a mí?** La terminal, que mira lo que tienes instalado.

Tres reglas guían las dos:

- **Fuentes públicas leídas directamente**, sin intermediarios de mensajería.
- **Menos falsas alarmas:** si no hay datos suficientes dice «sin confirmar» o «por confirmar», no «vulnerable».
- **No ver un aviso no significa estar a salvo**, y el programa lo dice.

## Las dos herramientas

Son independientes: puedes usar una sin la otra.

| | [Página web](pagina-web/) | [Terminal](terminal/) |
|---|---|---|
| Para qué | Seguir en vivo vulnerabilidades, incidentes, IA, ingeniería, nube, diplomacia y mercados | Saber si lo que tienes instalado es vulnerable y a qué versión subir o bajar|
| Necesita | Python, sus dependencias y un navegador | Solo Python 3.9 o superior |
| Guía completa | [pagina-web/README.md](pagina-web/README.md) | [terminal/README.md](terminal/README.md) |

## Página web

### Lo urgente primero

El resumen reúne lo más grave de las últimas 24 horas. «Parchea hoy» deja solo las fallas que ya se están explotando **y** tienen parche: lo que se puede arreglar ahora.

| Resumen del día | Parchea hoy |
|---|---|
| ![Resumen del día](pagina-web/docs/img/resumen.png) | ![Parchea hoy](pagina-web/docs/img/parchea.png) |

### Mi tecnología

Eliges lo que usas y el panel muestra solo lo que te afecta, separando las fallas directas del producto de las relacionadas. Si la fuente publica los rangos afectados, dice si tu versión lo está y a cuál subir. La selección se guarda en tu navegador.

| Elegir | Mi panel |
|---|---|
| ![Selector de tecnologías](pagina-web/docs/img/mis-tecnologias.png) | ![Veredicto por versión](pagina-web/docs/img/mi-tecnologia.png) |

### Seguridad, IA e ingeniería

| Seguridad informática | Inteligencia artificial |
|---|---|
| ![Módulos de seguridad](pagina-web/docs/img/seguridad.png) | ![Novedades de inteligencia artificial](pagina-web/docs/img/ia.png) |

### Nube, mercados y diplomacia

Una caída de un proveedor, una moneda que se desploma o una crisis entre países también son cosas que fallan.

![Caídas de AWS, Azure, Google Cloud, Cloudflare y GitHub](pagina-web/docs/img/nube.png)

| Mercados | Diplomacia |
|---|---|
| ![Divisas y bitcoin](pagina-web/docs/img/mercados.png) | ![Noticias por país](pagina-web/docs/img/diplomacia.png) |

## Terminal

Pregunta qué fuentes consultar y cuánto guardar los informes, revisa y recomienda. No instala nada por su cuenta.

![Arranque de la herramienta de terminal](pagina-web/docs/img/terminal-inicio.png)

El resumen dice cuántas fallas hay, cuál es la peor, a qué versión subir y **cuántas seguirían** después de actualizar (ejemplo con versiones antiguas escritas a mano):

![Resumen con versiones recomendadas](pagina-web/docs/img/terminal-resumen.png)

Además:

- **Busca solo 65 herramientas** de desarrollo, seguridad y bases de datos.
- **Revisa un proyecto:** las librerías de `package-lock.json` y `requirements.txt`.
- **Ve todo lo instalado** y avisa de actualizaciones pendientes.
- **Revisión semanal** que avisa solo de lo nuevo.

**Funciona mejor en Linux** (Ubuntu o Debian): ahí compara todos los paquetes del sistema y sabe cuáles ya tienen parche. En Windows y macOS revisa las herramientas conocidas y, del resto, solo dice qué tiene actualización pendiente.

## Cómo funciona

```mermaid
flowchart LR
    F["Fuentes públicas<br/>CVE.org · NVD · CISA KEV · OSV<br/>proveedores · medios"] --> C["Recolectores<br/>Python + httpx"]
    C --> D[("SQLite<br/>une los duplicados")]
    D --> A["API FastAPI"]
    A -->|consultas y eventos en vivo| W["Web React"]
    O["NVD · OSV · CISA KEV<br/>sitios oficiales"] --> T["Terminal<br/>solo librería estándar"]
    E["Tu equipo<br/>versiones instaladas"] --> T
```

## Tecnologías y por qué

### Página web

| Tecnología | Para qué se usa | Por qué |
|---|---|---|
| Python y `asyncio` | Recolectar muchas fuentes | Casi todo el tiempo es espera de red; en paralelo, una fuente lenta no frena a las demás |
| `httpx` | Peticiones a las fuentes | Cliente HTTP asíncrono |
| `feedparser` | Leer RSS y Atom | Los feeds reales vienen con formatos irregulares que no conviene interpretar a mano |
| `PyYAML` | Leer reglas y catálogos en YAML | Es el formato en que se publican, por ejemplo MITRE ATLAS |
| SQLite | Guardar y unir los eventos | Un solo archivo, sin servidor de base de datos que instalar |
| FastAPI y Uvicorn | API y entrega de la web | Ligeros y asíncronos, como los recolectores |
| Server-Sent Events | Actualizar en vivo | Los datos solo van del servidor al navegador; no hace falta WebSocket |
| Memoria de 15 segundos y gzip | Atender a varias personas | Cada consulta se calcula una vez para todos y viaja comprimida |
| React 18 y Vite | Interfaz | Componentes para muchos apartados y compilación rápida |
| `d3-geo`, `topojson-client`, `world-atlas` | El globo | Proyectan el mapa en el navegador sin depender de un servicio de mapas |
| `simple-icons` | Logos de tecnologías | Los incluye en la propia web, sin pedirlos a terceros |
| CSS propio | Diseño y animaciones | Sin librerías de estilos ni de animación que cargar |
| Docker | Despliegue | El mismo entorno en cualquier servidor |

### Terminal

| Decisión | Por qué |
|---|---|
| Solo la librería estándar de Python | Una herramienta de seguridad que no obliga a instalar paquetes de terceros |
| NVD y lo declarado por cada publicador | NVD tarda en analizar las fallas recientes; sin lo segundo se escapaban |
| Parches de Ubuntu y Debian (vía OSV) | La distribución corrige sin cambiar el número principal de versión |
| CISA KEV | Distingue lo que ya se está explotando |
| Un catálogo con identificadores oficiales | Buscar por nombre confunde productos distintos |
| Nunca instala ni ejecuta lo descargado | La decisión de actualizar es tuya |

## Probarlo

```bash
git clone https://github.com/JSV-AFK/vulneral-detector
cd vulneral-detector
```

**Terminal**

```bash
cd terminal
./vulneral          # Linux, macOS y WSL
vulneral.cmd        # Windows
```

**Página web**

```bash
cd pagina-web
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python -m monitor serve     # http://localhost:8765
```

La interfaz ya viene compilada. La primera vez las fuentes tardan unos minutos en llenar el panel. Las noticias de The Guardian necesitan una clave gratuita ([detalles](pagina-web/README.md#fuente-con-clave)).

## Pruebas automáticas

[![Pruebas](https://github.com/JSV-AFK/vulneral-detector/actions/workflows/pruebas.yml/badge.svg)](https://github.com/JSV-AFK/vulneral-detector/actions/workflows/pruebas.yml)

GitHub ejecuta las pruebas en cada cambio y cada lunes, la terminal en Linux, Windows y macOS. Dependabot avisa de dependencias con fallas o desactualizadas.

## Estado y límites

El proyecto está **en desarrollo**.

- En una prueba local, la web atendió 60 cargas simultáneas sin fallos; la peor respuesta tardó 6 segundos. No se ha probado a través de internet.
- Ninguna fuente pública es instantánea y los titulares se muestran en su idioma original.
- La terminal no se ha probado en macOS.
- Antes de publicar la web en internet hay que revisar las condiciones de cada fuente.
- No es asesoría de seguridad ni de inversión. Las marcas y logos son de sus dueños.
