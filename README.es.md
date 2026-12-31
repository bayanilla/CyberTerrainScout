# Cyber Terrain Scout

[English](README.md)

**Prioriza vulnerabilidades con el tráfico que tus sensores sí registraron.**

Cyber Terrain Scout es una herramienta local para analistas de seguridad y responsables de sistemas. Usa los registros de red que ya tienes y, si lo incluyes, un informe de Nessus. Reúne la evidencia para mostrar a qué servicios vulnerables llegó el tráfico, de dónde vino y qué conviene investigar primero. No escanea ni se comunica con los equipos que aparecen en tus datos.

**Ejemplo:** Dos servidores tienen la misma vulnerabilidad, pero tus sensores solo registraron tráfico que llegó al servicio afectado en uno de ellos. Empieza por ese servidor y verifica si tus sensores cubrían el otro. Una conexión no demuestra que alguien explotó la vulnerabilidad.

## Mira un ejemplo sin instalar nada

Los datos del ejemplo son sintéticos. Puedes ver las capturas o descargar el repositorio y abrir los archivos HTML en el navegador. La vista de archivos de GitHub no ejecuta el Explorador interactivo.

- [Resumen ejecutivo de muestra](example_output/executive_summary.md) (inglés): prioridades y contexto para los responsables de los sistemas.
- [Informe técnico de muestra](example_output/technical_report.md) (inglés): observaciones y brechas de cobertura.
- [Captura del Explorador](screenshots/explorer_current_overview.jpg) y [Explorador de muestra](example_output/explorer.html): equipos, cronología y evidencia.

[![Vista general del Explorador con la red de muestra en 3D](screenshots/explorer_current_overview.jpg)](screenshots/explorer_current_overview.jpg)

**Explorador:** revisa los equipos y sus conexiones.

[![Cronología del Explorador en la vista plana: franja de actividad, filas por equipo y tabla de eventos, con la muestra ARTEX](screenshots/explorer_timeline_flat.jpg)](screenshots/explorer_timeline_flat.jpg)

**Cronología:** lee un incidente en orden. Una franja de actividad cubre todo el periodo; arrastra sobre ella para acercarte a un tramo. Debajo, cada equipo o dirección externa tiene su fila, con los que aparecen en alertas o búsquedas de indicadores primero, en el orden en que se involucraron. Su tráfico se ve como barras y sus eventos como marcadores. Las alertas de los registros de eventos de Windows leídas de la salida de Hayabusa también aparecen como marcadores en la fila de su equipo. La tabla de eventos bajo el gráfico sigue el tramo mostrado y los filtros, se ordena, se exporta a CSV y permite fijar eventos a un caso. El túnel 3D sigue disponible como alternativa.

**Códigos de país:** cuando los registros de Palo Alto incluyen el país de origen y de destino que asignó el firewall, cada dirección externa muestra su código de país de dos letras en el mapa y en las listas de equipos, y el nombre completo aparece en sus detalles. No se consulta nada en internet.

[![Vista Escáneres del Explorador: mapa de calor mundial de direcciones de origen por país, el resumen ordenado de peor a mejor y el inicio de las conexiones de una dirección](screenshots/explorer_scanners.jpg)](screenshots/explorer_scanners.jpg)

**Escáneres:** el informe de escáneres agresivos lista cada dirección externa que tocó más de 50 equipos, tanto si sus conexiones se permitieron como si se bloquearon. Un mapa de calor mundial sombrea cada país según cuántas de esas direcciones vinieron de él, y al hacer clic en un país se filtra la lista. El resumen pone primero las peores, con país, equipos tocados, puertos probados, conexiones permitidas y bloqueadas, y primera y última vez vista. Haz clic en una dirección para ver sus conexiones en orden (hora, destino y puerto, acción, bytes enviados y recibidos). Puedes ordenarlas por hora, equipo o acción, o mostrar solo las permitidas o solo las bloqueadas. Haz clic en uno de tus equipos para abrirlo en el Explorador. El límite se puede cambiar en la página y ambas tablas se exportan a CSV. La captura usa la muestra de telemetría con escáneres inventados añadidos.

**Coincidencias con indicadores:** cada análisis se compara con la lista de indicadores propia de Scout (direcciones IP, dominios y hashes de archivos tomados de informes públicos de amenazas) y con cualquier lista de indicadores que añadas. Las coincidencias aparecen en los informes y en el Explorador con la lista de la que vienen y sus fuentes. Una coincidencia es una pista que revisar, no una prueba de compromiso. Puedes omitir la lista incluida en Opciones; consulta [Indicator list](METHODS.md#indicator-list).

[![Resumen ejecutivo con prioridades y acciones recomendadas](screenshots/executive_dark.png)](screenshots/executive_dark.png)

**Resumen ejecutivo:** identifica qué conviene revisar primero.

## Haz una evaluación local

1. [Instala desde el código fuente](docs/es/INICIO.md#instalación-desde-el-código-fuente) y prueba primero con datos sintéticos.
2. Abre el informe técnico o el Explorador para revisar la evidencia detrás de las prioridades.
3. [Interpreta los resultados](docs/es/RESULTADOS.md) antes de actuar o sacar conclusiones de la ausencia de datos.

Las versiones empaquetadas están en [GitHub Releases](https://github.com/bayanilla/CyberTerrainScout/releases): una imagen lista para usar (`ghcr.io/bayanilla/cyberterrainscout`) y, para redes sin internet, archivos de imagen con sumas de comprobación y SBOM. La [guía de inicio](docs/es/INICIO.md#instalación-empaquetada-o-sin-internet) explica ambas opciones.

> **Para evaluación local.** La página de carga no tiene inicio de sesión y puede leer los archivos que el proceso tiene permiso de abrir. Los nombres de analistas no son cuentas autenticadas. No expongas la página como servicio compartido. Consulta [qué revisar antes de usar evidencia real](docs/es/INICIO.md#antes-de-usar-evidencia-real).

## Entradas, resultados y guías

La herramienta admite formatos específicos de Zeek, firewalls, IDS, AWS, Microsoft Defender for Endpoint, Linux, alertas de registros de eventos de Windows leídas de la [salida de Hayabusa](docs/WINDOWS_LOGS.md) (inglés), Nessus, capturas procesadas sin conexión con Zeek y ciertos archivos ZIP/TAR. Consulta la [referencia de métodos y formatos](METHODS.md#inputs-and-normalization) (inglés). Si solo cargas telemetría, no se determina el estado de vulnerabilidad. Si la herramienta infiere la estructura de un registro, revisa ese mapeo antes de basarte en él.

Cada análisis genera un resumen ejecutivo, un informe técnico, el Explorador en HTML y resultados en CSV y JSON. Las copias normalizadas dependen de la configuración.

- **Guías en español:** [Instalación y primera prueba](docs/es/INICIO.md) · [Interpretación de resultados](docs/es/RESULTADOS.md).
- **Referencias técnicas en inglés:** [Arquitectura](ARCHITECTURE.md) · [Métodos](METHODS.md) · [Explorador](docs/EXPLORER.md) · [Comparación](docs/COMPARE.md) · [Solución de problemas](docs/TROUBLESHOOTING.md) · [País y red de las direcciones (IPinfo Lite)](docs/IPINFO.md).
- **Para desarrolladores (inglés):** [Desarrollo](DEVELOPMENT.md) · [API local](API.md) · [Motor](docs/ENGINE.md) · [Cambios](CHANGELOG.md).

## Licencia

Cyber Terrain Scout usa la [licencia PolyForm Noncommercial 1.0.0](LICENSE). Si lo vas a evaluar para una empresa o piensas darle un uso comercial, confirma el permiso con el responsable del proyecto antes de proceder. Este resumen no cambia los términos de la licencia. Consulta también los [avisos de terceros](THIRD_PARTY_NOTICES.md).

Datos de direcciones IP por cortesía de [IPinfo](https://ipinfo.io). La base de datos IPinfo Lite incluida usa la licencia [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es), no PolyForm. Scout nunca descarga actualizaciones a menos que las actives; consulta la [guía de IPinfo Lite](docs/IPINFO.md) (inglés).
