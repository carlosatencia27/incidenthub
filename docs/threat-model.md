# Modelo de amenazas (STRIDE) · IncidentHub

**Qué se protege:** que lo que dice el expediente de un incidente sea lo que de verdad pasó, y que se pueda demostrar.
Empresa ficticia (Acme Andina) y datos sintéticos.

**Activos:** los archivos de evidencia, la cadena de custodia, la llave que la sella, las anclas externas y los tokens.

## Quién podría atacar y con qué lo detecta cada capa

| Atacante | Qué puede tocar | Qué lo delata |
|---|---|---|
| Alguien con acceso a los archivos | volumen `evidence` | el SHA-256 registrado al recolectar |
| Administrador de la base de datos | Postgres | hash encadenado y sello HMAC (no tiene la llave) |
| Alguien que además robó la llave | Postgres + llave | las anclas, que están en otro volumen |
| Alguien con **todo**: base de datos, llave y anclas | todo | **nada en este proyecto** (ver límites) |

## STRIDE

| # | Amenaza | Control | Prueba |
|---|---|---|---|
| S1 | Hacerse pasar por un analista | token por persona; el nombre sale del token | `test_every_change_needs_an_analyst` |
| S2 | Usar el token de SentinelSOC para cambiar incidentes | tokens separados por función | laboratorio, controles |
| T1 | Cambiar, borrar o reemplazar una evidencia | hash en la cadena, comparado con el archivo y con la fila | laboratorio (5 casos) |
| T2 | Editar, borrar, insertar o reordenar entradas de la cadena | hash encadenado + HMAC | laboratorio (6 casos) |
| T3 | Cortar el final o rehacer toda la cadena con la llave robada | anclas externas | laboratorio (3 casos) |
| T4 | Cambiar el custodio o el estado directamente en la base de datos | se recalculan desde la cadena y se comparan | laboratorio (2 casos) |
| T5 | Dos escrituras a la vez que bifurquen la cadena | candado de Postgres por transacción | `scripts/concurrency_check.py` |
| R1 | "Yo no descargué esa evidencia" | cada descarga y cada entrega queda registrada | `test_download_is_exact_logged_and_safe` |
| I1 | Descargar evidencia sin permiso | token obligatorio; sin él, 401 | CI `compose` |
| I2 | Rutas como `../../secreto` en nombres o hashes | los archivos se guardan por hash validado; el nombre se limpia | `test_store_is_content_addressed_and_blocks_paths` |
| D1 | Subir archivos enormes | 3 MB por archivo, 5 MB por petición en nginx | `test_input_validation` |
| E1 | Un registro con código (`<script>`) que se ejecuta al abrir el informe | todo se escapa; evidencias solo como descarga | `test_report_escapes_attacker_controlled_text` |
| E2 | Cerrar un incidente para tapar una alteración | no se cierra si la verificación falla | `test_cannot_close_with_altered_evidence` |

## Límites y riesgos aceptados

- **Lo escrito después de la última ancla se puede cortar sin que se note.** El laboratorio lo comprueba en cada corrida
  y lo muestra. Se crea un ancla con cada informe, con cada cierre y al llamar `POST /api/anchors`; en producción se
  haría cada pocos minutos.
- **Las anclas están en otro volumen, pero en el mismo servidor.** Quien controle el servidor completo puede cambiarlo
  todo. En producción irían a almacenamiento WORM (p. ej. S3 Object Lock) o a un sello de tiempo RFC 3161 de un tercero.
- **La cadena prueba que nada cambió desde que se registró**, no que la evidencia fuera cierta al subirla.
- **Dos ataques distintos al mismo equipo en menos de 24 horas quedarían en el mismo incidente**, y un analista tendría
  que separarlos a mano (el proyecto no tiene esa función).
- **La verificación relee todas las evidencias** cada vez que se abre el panel. Está bien para un laboratorio; con miles
  de archivos habría que hacerla por partes.
- **Validez legal**: es una demostración técnica. Una cadena de custodia judicial en Colombia tiene requisitos propios
  (Ley 906 de 2004 y manuales de la Fiscalía) que este proyecto no cubre.
