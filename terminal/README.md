# Vulneral Detector · terminal

Revisa lo que tienes instalado, lo compara con las fallas conocidas y dice qué actualizar. Funciona en Linux, macOS, Windows y WSL. Solo necesita Python 3.9 o superior: no hay que instalar dependencias ni tener la página web.

> **Funciona mejor en Linux (Ubuntu o Debian).** Ahí compara *todos* los paquetes del sistema con las fallas de la propia distribución y sabe cuáles ya tienen parche. En Windows y macOS revisa una lista de herramientas conocidas y, del resto, solo puede decir qué tiene una actualización pendiente.

| Qué hace | Linux (Ubuntu/Debian) | Windows | macOS |
|---|---|---|---|
| Revisar herramientas conocidas | Sí, con los parches de la distribución | Sí | Sí |
| Revisar las librerías de un proyecto | Sí | Sí | Sí |
| Todo lo instalado | Fallas y parches de cada paquete | Actualizaciones pendientes (`winget`) | Actualizaciones pendientes (`brew`) |
| Revisión semanal | `cron` | Programador de tareas | `cron` |

## Uso

```bash
git clone https://github.com/JSV-AFK/vulneral-detector
cd vulneral-detector/terminal
./vulneral                          # menú (Linux, macOS y WSL)
vulneral.cmd                        # menú en Windows
./vulneral php=8.1.2 nginx=1.24.0   # revisar versiones que escribas
./vulneral proyecto ~/mi-proyecto   # librerías de un proyecto
./vulneral todo                     # todo lo instalado
./vulneral semanal                  # revisión sin preguntas
```

Primero aparece el nombre y después el menú:

1. **Revisar lo instalado.** Pregunta qué fuentes consultar, cuántos días guardar los informes y si puede revisar. Cubre PHP, Python, Node.js, nginx, Apache, OpenSSL, Git, Docker, Java (9 o superior), .NET, npm, pip, kubectl, AWS CLI y VS Code.
2. **Revisar un proyecto.** Lee `package-lock.json` y las líneas con `==` de `requirements*.txt`, sin ejecutar nada del proyecto. Envía nombres y versiones de las librerías a OSV.
3. **Ver todo lo instalado.** Ver la tabla de arriba. En Ubuntu y Debian envía nombres y versiones de los paquetes a OSV.
4. **Revisión semanal.** Crea una tarea (lunes a las 10:00) que revisa sola y avisa solo de fallas nuevas. Se desactiva desde el mismo menú.

Las consultas y las tareas solo se hacen si las eliges. **Nunca instala ni ejecuta lo descargado.** Los informes se guardan en `~/.vulneral` (0 días = no guardar y borrar los anteriores); las descargas, en `~/Downloads/vulneral`.

## Fuentes

| Fuente | Para qué |
|---|---|
| NVD (NIST) | Qué versiones están afectadas, incluidas las fallas recientes aún sin analizar |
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
- La revisión semanal se salta si el equipo está apagado; en WSL necesita WSL abierto y `cron` activo.
- macOS aún no está probado en un equipo real.

## Pruebas

```bash
python -m pytest -q     # requiere pytest
```
