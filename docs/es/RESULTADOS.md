# Cómo interpretar los resultados

[English](../READING_RESULTS.md) · [Portada en español](../../README.es.md)

Usa el resumen para decidir por dónde empezar y el informe técnico o el Explorador para comprobar por qué. Una prioridad orienta la revisión; no es un veredicto.

| Si el informe muestra… | Qué puedes decir | Qué verificar |
| --- | --- | --- |
| Una vulnerabilidad y una conexión que llegó al servicio afectado | El sensor registró tráfico que alcanzó ese servicio. | Revisa origen, dirección, servicio y hora. No equivale a explotación. |
| Una alerta no bloqueada y actividad posterior relacionada | Hay un indicio compatible con una posible explotación. | Corrobora con registros de aplicaciones, autenticación o del equipo antes de confirmar un compromiso. |
| Un bloqueo, un reinicio de conexión o un intento que no terminó | Se observó un intento o un resultado registrado, no una conexión completada. | Revisa el registro original y si otro sensor observó algo distinto. |
| No aparece tráfico relevante o falta el escaneo | No se observó en los registros revisados, o no se conoce el estado de vulnerabilidad. | Comprueba fechas, alcance del escaneo y cobertura de los sensores. No digas que el equipo está fuera de peligro. |
| Un formato inferido o un indicador encontrado solo como texto | Es una interpretación provisional o una coincidencia de texto. | Verifica el mapeo y el registro original antes de tratarlo como una sesión observada. |

**Ejemplo:** «Nessus reportó el mismo hallazgo en ambos servidores. El sensor registró tráfico que llegó al servicio afectado del servidor A. No se observó tráfico equivalente en el servidor B. Conviene revisar A primero y confirmar la cobertura de B».

Al compartir un hallazgo, conserva la fuente, el rango de fechas y las limitaciones de cobertura. Para más detalle, consulta las [categorías de evidencia](../../METHODS.md#evidence-categories) y [los límites de lo que la herramienta puede establecer](../../METHODS.md#what-cyber-terrain-scout-cannot-establish), en inglés.
