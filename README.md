# IncidentHub

[![CI](https://github.com/carlosatencia27/incidenthub/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/incidenthub/actions/workflows/ci.yml)

**Gestión de incidentes de seguridad con evidencia que se puede comprobar.** Recibe las alertas de
[SentinelSOC](https://github.com/carlosatencia27/sentinelsoc), las une en incidentes, guarda la evidencia con cadena de
custodia, arma la línea de tiempo y escribe el informe. Empresa ficticia (Acme Andina) y datos sintéticos.

![Panel de IncidentHub](docs/panel.png)

## El problema

SentinelSOC detecta un ataque, pero después hay que responder preguntas que una alerta no contesta:

- ¿estas 7 alertas son un ataque o varios?
- ¿quién hizo qué, y a qué hora se contuvo?
- ¿alguien cambió la evidencia después de guardarla? ¿Se puede demostrar?
- ¿hay que reportarlo a la SIC, y hasta cuándo?

## Qué hace

1. **Une alertas en incidentes** por IP, usuario o equipo dentro de 24 horas. El resultado no depende del orden de
   llegada: si una alerta conecta dos incidentes que nadie ha tocado, se unen.
2. **Cadena de custodia en tres capas**, cada una contra un atacante distinto:

   | Capa | Detecta a quien… |
   |---|---|
   | Hash encadenado y SHA-256 de cada archivo | cambia archivos o filas |
   | Sello HMAC con una llave del servidor | administra la base de datos y recalcula los hashes |
   | Anclas externas, en otro volumen | robó la llave y reescribió toda la cadena |

3. **Línea de tiempo** que junta lo que hizo el atacante (agrupa 40 contraseñas fallidas en una línea) y lo que hizo el
   equipo.
4. **Informe automático** en Markdown y HTML: afectados, técnicas MITRE ATT&CK, tiempos, evidencias, verificación de la
   custodia y recomendaciones. Si se marca que hubo datos personales, calcula la fecha límite para reportar a la SIC (15
   días hábiles, con festivos de Colombia). El informe también queda como evidencia.
5. **Reglas de cierre**: no se cierra sin causa raíz ni con la cadena de custodia rota.

## Arquitectura

```
 SentinelSOC ──alerta (token de ingesta)──▶ API (FastAPI) ──▶ Postgres   incidentes, cadena de custodia
                                              │    │   └────▶ volumen evidence   archivos, por su SHA-256
 Analistas ──▶ web (nginx + React) ──/api/*───┘    └────────▶ volumen anchors    anclas externas
               127.0.0.1:8088
```

- `src/incidenthub/`: custodia (`custody.py`), correlación (`correlate.py`), línea de tiempo (`timeline.py`), informe
  (`report.py`), API (`api.py`) y laboratorio (`lab.py`).
- `lab/sentinelsoc_alerts.json`: 7 alertas **generadas de verdad por SentinelSOC** con su laboratorio, sin editar.
- `frontend/`: panel en React + TypeScript.

## Probarlo

Requisitos: Docker Desktop.

```bash
docker compose up --build -d --wait db api web   # base de datos, API y panel
docker compose run --build --rm lab              # un incidente completo y 16 alteraciones de la evidencia
```

Abre <http://localhost:8088>. Para hacer cambios, entra con un token de analista:

```bash
docker compose exec api cat /run/lab-secrets/analysts
```

Prueba a alterar algo tú mismo y pulsa **Verificar ahora** en el panel:

```bash
docker compose exec db psql -U incidenthub -d incidenthub -c "update custody set actor='camila' where seq=25"
```

Para apagar y borrar todo: `docker compose down -v`. Sin Docker:

```bash
pip install -e ".[server,dev]"
incidenthub metrics
pytest -q
```

### Conectarlo a SentinelSOC en marcha

Con SentinelSOC encendido en el puerto 8083 y un IncidentHub sin datos (Docker Desktop):

```bash
docker compose run --rm lab incidenthub pull-sentinelsoc --sentinelsoc http://host.docker.internal:8083 --hub http://api:8000
```

Se puede repetir: una alerta que ya se recibió no se duplica.

## Resultados

Laboratorio con Postgres y volúmenes de Docker reales. Las alteraciones se hacen **sin pasar por la API**, como las
haría alguien de adentro.

| Qué se midió | Resultado |
|---|---|
| Alteraciones detectadas | 16 de 16, todas por el motivo correcto |
| Falsas alarmas en 25 pasos legítimos | 0 |
| Pares de alertas bien agrupados (7 alertas, 2 ataques) | 21 de 21 |
| Controles de acceso y de estado | 7 de 7 |
| 30 notas simultáneas | cadena íntegra, sin falsas alarmas |
| **Límite conocido:** cortar lo escrito después de la última ancla | **no se detecta** |

Además:

- **Orden de llegada**: las 5.040 formas de ordenar las 7 alertas dan los mismos 2 incidentes.
- **En vivo**: las 7 alertas leídas de un SentinelSOC encendido dan los mismos 2 incidentes.
- **Pruebas de mutación**: se rompió el código de 10 formas (quitar el sello, las anclas, el escape del informe, el
  registro de descargas…) y las pruebas detectaron las 10.
- **CI**: pruebas en Python 3.11–3.13, panel, laboratorio completo en Docker, un cambio hecho a mano en Postgres y
  escaneo de seguridad.

Las 16 alteraciones y las 7 alertas las definí yo: demuestran que cada control funciona, no que se detecte cualquier
ataque posible.

## Limitaciones

- Las anclas están en otro volumen del **mismo servidor**. En producción irían a almacenamiento WORM o a un sello de
  tiempo de un tercero.
- La cadena prueba que nada cambió desde que se registró, no que fuera cierto al registrarlo.
- Dos ataques distintos al mismo equipo en menos de 24 horas quedarían en un solo incidente.
- El panel se puede leer sin iniciar sesión (solo escucha en `127.0.0.1`).
- No sustituye los requisitos legales de una cadena de custodia judicial. Los festivos y el plazo de la SIC hay que
  confirmarlos antes de usarlos en un caso real.

Más en [docs/threat-model.md](docs/threat-model.md) y [SECURITY.md](SECURITY.md).

## Licencia

MIT

---

**Created By: Carlos Atencia**
