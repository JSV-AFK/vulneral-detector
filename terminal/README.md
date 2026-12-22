# Vulneral Detector · terminal

Revisa lo que tienes instalado, lo compara con las fallas conocidas y dice qué actualizar. Funciona en Linux, macOS, Windows y WSL. Solo necesita Python 3.9 o superior: no hay que instalar dependencias ni tener la página web.

## Uso

```bash
git clone https://github.com/JSV-AFK/vulneral-detector
cd vulneral-detector/terminal
./vulneral                          # Linux, macOS y WSL
vulneral.cmd                        # Windows
./vulneral php=8.1.2 nginx=1.24.0   # revisar versiones que escribas
```

Primero aparece el nombre y después tres preguntas:

1. Qué fuentes consultar.
2. Cuántos días guardar los informes (0 = no guardar y borrar los anteriores). Se guardan en `~/.vulneral`.
3. Si puede revisar lo instalado. Solo ejecuta las órdenes de versión de PHP, Python, Node.js, nginx, Apache, OpenSSL, Git y Docker.

Por cada falla explica qué puede hacer un atacante, en qué versión se corrige y enlaza la ficha oficial. Al final puede abrir el sitio oficial o descargar el archivo a `~/Downloads/vulneral`. **Nunca instala ni ejecuta lo descargado.**

## Fuentes

| Fuente | Para qué |
|---|---|
| NVD (NIST) | Qué versiones están afectadas |
| Ubuntu y Debian (vía OSV) | Paquetes del sistema, con sus propios parches |
| CISA KEV | Marca las que se están explotando |
| Base de la página web | Opcional: fallas recientes, si tienes `../pagina-web/monitor.db` o defines `MONITOR_DB` |

Las versiones nuevas y las descargas se piden al sitio oficial de cada proyecto.

## Límites

- La explicación en español es una frase corta según el tipo de falla; el detalle original está en inglés.
- Los paquetes de repositorios de terceros pueden tener parches que el número de versión no refleja.
- nginx y Docker no publican SHA-256: esas descargas no se verifican y el programa lo avisa.
- NVD limita las consultas, así que tarda un par de minutos. Con `NVD_API_KEY` va más rápido.
- No ver fallas no garantiza estar a salvo.
- macOS aún no está probado en un equipo real.

## Pruebas

```bash
python -m pytest -q     # requiere pytest
```
