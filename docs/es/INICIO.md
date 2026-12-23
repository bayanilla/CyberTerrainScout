# Instalación y primera prueba

[English](../GETTING_STARTED.md) · [Portada en español](../../README.es.md)

Para conocer la herramienta sin instalarla, abre un [informe de muestra](../../example_output/executive_summary.md) (inglés). Para probarla, empieza con datos sintéticos.

## Instalación desde el código fuente

Descarga o clona [el repositorio](https://github.com/bayanilla/CyberTerrainScout) y abre una terminal en la carpeta.

**Docker Compose.** Instala Docker con Compose. Crea una carpeta dedicada a la evidencia y copia `.env.example` a `.env`: en PowerShell, `Copy-Item .env.example .env`; en macOS o Linux, `cp .env.example .env`. En `.env`, apunta `CTS_DATA` y `CTS_BROWSE` a esa carpeta. De lo contrario, el explorador de archivos puede tener acceso a tu carpeta personal. Si usas una ruta de unidad de Windows, configura `CTS_BROWSE_AT=/host`.

```sh
docker compose up -d --build
```

Abre <http://127.0.0.1:8765/>. La imagen incluye Zeek para las capturas. La primera compilación puede descargar la imagen base y dependencias. Para detenerla, usa `docker compose down`. Para actualizar desde el código, revisa los cambios y ejecuta nuevamente la compilación; no uses las instrucciones de descarga de una imagen publicada con el archivo Compose del código fuente.

**Python.** Con Python 3.10 o posterior y un entorno virtual activo:

```sh
python -m pip install -r requirements.txt
python -m cts serve
```

Abre <http://127.0.0.1:8080/>. Para usar capturas, instala Zeek y ponlo en PATH o configura `CTS_ZEEK`. La instalación de dependencias puede requerir internet. Si no arranca, consulta la [guía de solución de problemas](../TROUBLESHOOTING.md) (inglés).

## Primera prueba con datos sintéticos

Si usas Docker, copia `samples/scan_and_telemetry` a la carpeta dedicada a evidencia. Si usas Python, puedes seleccionar esa carpeta del repositorio directamente. Abre **Analyze files**, elige la carpeta y ejecuta el análisis. Revisa el informe técnico, el Explorador y la [guía de interpretación](RESULTADOS.md). Los nombres de botones corresponden a la interfaz en inglés.

## Elige un flujo de trabajo

Usa **Analyze files** para generar un informe sin abrir un caso. Usa **New investigation** para mantener juntos la evidencia, las notas, la cronología y el informe. Puedes añadir evidencia y volver a analizar el caso. Consulta cómo [revisar y fijar evidencia](../EXPLORER.md) o [comparar informes de distintos sitios](../COMPARE.md), en inglés.

## Antes de usar evidencia real

- **Acceso:** mantén la página en la dirección local. No tiene inicio de sesión y la sección **Team** no autentica a los analistas. Usa una carpeta de evidencia dedicada de solo lectura, restringe el acceso a los resultados y no expongas esta configuración de evaluación como servicio compartido.
- **Almacenamiento:** los informes y demás resultados quedan en disco y la aplicación no los cifra. Define quién puede acceder y cuándo se eliminan. Consulta el [ciclo de vida de la evidencia](../../ARCHITECTURE.md#evidence-integrity-and-data-lifecycle) (inglés).
- **Conexiones externas:** analizar evidencia no contacta a los equipos que aparecen en ella. Algunas funciones opcionales sí se conectan afuera. `CTS_OFFLINE=1` solo desactiva las vistas previas de artículos. En un entorno aislado, deja Radar y la IA alojada sin configurar, usa el asistente local integrado y aplica las restricciones de salida del entorno. Consulta la [tabla de conexiones](../../METHODS.md#privacy-and-outbound-network-use) (inglés).

## Instalación empaquetada o sin internet

Cada versión en [GitHub Releases](https://github.com/bayanilla/CyberTerrainScout/releases) incluye una imagen lista para usar, `ghcr.io/bayanilla/cyberterrainscout:<versión>`, y, para redes sin internet, la imagen guardada como archivo por arquitectura con `compose.yaml`, `env.example`, `LOAD.txt`, SBOM y `SHA256SUMS`. Usa el `compose.yaml` de la versión (`docker compose pull` y luego `docker compose up -d`), no el del código fuente. Antes de usar una imagen o un archivo, verifica su versión, plataforma y sumas de comprobación. Para una evaluación en una red aislada, usa los archivos de la versión o prepara un paquete desde el código en una máquina conectada, siguiendo la [guía de arquitectura](../../ARCHITECTURE.md#air-gapped-networks-and-enclaves) (inglés). Valídalo sin internet antes de usar evidencia real.
