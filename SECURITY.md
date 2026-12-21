# Seguridad

## Reportar una vulnerabilidad

Es un proyecto de portafolio. Usa "Report a vulnerability" (GitHub Security Advisories) en este repositorio, o abre un
*issue* sin detalles explotables y pide un canal privado.

## Qué hace el proyecto para cuidarse a sí mismo

- **Sin secretos en el repositorio.** Los tokens y la llave que sella la cadena se generan al iniciar
  (`init_secrets.py`) en un volumen de Docker. Sin la llave, la API no arranca.
- **Identidad por token**: quién hizo cada cosa sale del token (comparado con `hmac.compare_digest`), nunca del cuerpo de
  la petición. El token de SentinelSOC solo sirve para enviar alertas.
- **Los registros son datos del atacante**: se quitan los caracteres de control y todo se escapa en los informes. Las
  evidencias se entregan siempre como descarga (`application/octet-stream`, `attachment`, `nosniff`).
- **Una evidencia alterada no se entrega** y un incidente con la cadena rota no se puede cerrar.
- **Contenedores sin root** (usuario 10001), panel con CSP estricta y publicado solo en `127.0.0.1`.
- **CI** con Gitleaks, Semgrep y Trivy, y acciones fijadas por SHA.

## Limitaciones conocidas

- El panel se puede **leer** sin iniciar sesión (solo escucha en `127.0.0.1`). Cambiar algo o descargar evidencia exige
  token. En una empresa real iría detrás de SSO, también para leer.
- Ver `docs/threat-model.md` para los demás riesgos aceptados.
