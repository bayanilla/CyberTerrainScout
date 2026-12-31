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

[![Página de búsqueda: una búsqueda de envíos en la muestra ARTEX, con los 1,42 GB enviados desde portal01 arriba](screenshots/search_page.jpg)](screenshots/search_page.jpg)

**Búsqueda:** cada análisis tiene una página de búsqueda (Results · Explorer · Search), y el Explorador tiene un botón Search después de Scanners que empieza con el equipo que tienes abierto. Escribe búsquedas con una sintaxis de tuberías inspirada en el lenguaje de búsqueda de Splunk: filtros con comodines, `!=`, `AND OR NOT` y rangos de direcciones, y luego `stats`, `table`, `sort`, `head`, `top`, `rare`, `where`, `rename` y `dedup`. `index=` elige los datos: `flows` (todos los registros de tráfico), `alerts`, `findings`, `zeek` (registros DNS, HTTP, TLS y otros de Zeek con sus propios campos), `zeek_conn` (todos los campos de conexión de Zeek, como `conn_state`, `duration` y `uid`) y `paloalto` (todas las columnas de las exportaciones CSV de Palo Alto, como `rule` y `source_user`). La pestaña SQL muestra la consulta DuckDB que se ejecutó, y los resultados se exportan a CSV. La búsqueda lee los archivos guardados del análisis en tu equipo, así que necesita Scout en marcha; un `explorer.html` abierto desde una carpeta no puede buscar.

```
index=flows src_ip=10.* dst_ip!=10.* | stats sum(bytes_out) as bytes_out count by src_ip dst_ip | sort -bytes_out | head 5
index=flows src_ip=10.0.0.0/8 (dst_port=22 OR dst_port=5985) | stats count by src_ip dst_ip dst_port
index=alerts | stats count values(signature) as signatures by dst_ip | sort -count
index=zeek stream=http | top limit=10 user_agent
index=zeek_conn (conn_state=S0 OR conn_state=REJ) | stats count dc(dst_ip) as hosts by src_ip | sort -count
index=paloalto type=THREAT | table _time src_ip dst_ip rule threat_content_name severity
```

La primera encuentra los mayores envíos desde tus equipos `10.x` hacia direcciones externas, la segunda SSH y WinRM entre equipos internos, y la quinta conexiones rechazadas o sin respuesta. Hay más en la [guía de búsqueda](docs/SEARCH.md) (inglés). Los campos completos de Palo Alto y de conexiones de Zeek se guardan al leer los registros, así que vuelve a analizar los análisis anteriores para buscarlos; `flows`, `alerts`, `findings` y `zeek` funcionan en análisis anteriores que guardaron sus copias normalizadas. La búsqueda ya está en `main` y llegará a la imagen Docker con la próxima versión.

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

**Lista de indicadores:** Scout no incluye una lista de indicadores, porque una herramienta sin conexión no puede mantenerla al día y las direcciones antiguas se reasignan. Usa la tuya: elígela en **Indicator list** en las opciones al analizar archivos (o `--ioc-csv ARCHIVO`). Scout revisa el análisis contra ella y muestra las coincidencias en los informes y en el Explorador. Una coincidencia significa que los datos tocaron algo de tu lista, no que un equipo esté comprometido.

**Redes internas:** Scout considera tuyos los rangos privados habituales (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` y otros). Si tus propias máquinas tienen direcciones públicas, como las IP elásticas de AWS en los registros del firewall, añádelas en **Internal networks** en las opciones (o `--internal-net`, una vez por rango); si no, cuentan como direcciones externas y pueden aparecer como escáneres. Lo que escribas sustituye a los valores por defecto, así que incluye también tus rangos privados, por ejemplo `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 203.0.113.10, 203.0.113.11`. Puedes pegar una lista separada por comas o espacios. Los registros de flujo de VPC de AWS suelen mostrar la dirección privada de la máquina, que ya cuenta como interna.

- **Guías en español:** [Instalación y primera prueba](docs/es/INICIO.md) · [Interpretación de resultados](docs/es/RESULTADOS.md).
- **Referencias técnicas en inglés:** [Arquitectura](ARCHITECTURE.md) · [Métodos](METHODS.md) · [Explorador](docs/EXPLORER.md) · [Comparación](docs/COMPARE.md) · [Búsqueda](docs/SEARCH.md) · [Solución de problemas](docs/TROUBLESHOOTING.md) · [País y red de las direcciones (IPinfo Lite)](docs/IPINFO.md).
- **Para desarrolladores (inglés):** [Desarrollo](DEVELOPMENT.md) · [API local](API.md) · [Motor](docs/ENGINE.md) · [Cambios](CHANGELOG.md).

## Licencia

Cyber Terrain Scout usa la [licencia PolyForm Noncommercial 1.0.0](LICENSE). Si lo vas a evaluar para una empresa o piensas darle un uso comercial, confirma el permiso con el responsable del proyecto antes de proceder. Este resumen no cambia los términos de la licencia. Consulta también los [avisos de terceros](THIRD_PARTY_NOTICES.md).

Datos de direcciones IP por cortesía de [IPinfo](https://ipinfo.io). La base de datos IPinfo Lite incluida usa la licencia [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/deed.es), no PolyForm. Scout nunca descarga actualizaciones a menos que las actives; consulta la [guía de IPinfo Lite](docs/IPINFO.md) (inglés).
