# Security Scanner Web

Aplicación web para analizar repositorios de GitHub o archivos ZIP y producir un reporte de seguridad en español.

El backend usa FastAPI, Semgrep, ClamAV, VirusTotal, OpenAI, Hybrid Analysis opcional y una caché SQLite de CVEs. El frontend usa Next.js 15, TypeScript y Tailwind CSS.

## API keys durante la ejecución

1. **OpenAI:** crea una API key en <https://github.com/dan1471/FREE-openai-api-keys>.
2. **VirusTotal:** crea una cuenta en <https://www.virustotal.com/gui/join-us> y genera una API key en el perfil.
3. **NVD:** opcional; solicita una key en <https://nvd.nist.gov/developers/request-an-api-key>.
4. **Hybrid Analysis:** opcional; solicita una API key en <https://www.hybrid-analysis.com/apikeys>. El nivel gratuito puede tener acceso restringido.

Al abrir la aplicación, introduce las claves de OpenAI y VirusTotal en el formulario. Las claves opcionales activan esas integraciones. **No se escriben en `.env`, SQLite, el navegador ni logs; el backend las conserva solo en memoria**. Se borran durante el cierre normal del servidor (incluido Ctrl+C); tras reiniciar, tendrás que volver a introducirlas. OpenAI usa el modelo `gpt-4o-mini` por defecto.

Copia `.env.example` a `.env` solo para la configuración no secreta del despliegue:

```bash
cp .env.example .env
```

## Ejecutar con Docker Compose

```bash
docker compose up --build
```

- Frontend: <http://localhost:3000>
- Backend: <http://localhost:8000>
- Documentación API: <http://localhost:8000/docs>
- ClamAV clamd: puerto TCP <http://localhost:3310> (interno para el backend)

## Uso paso a paso

1. **Arranca la aplicación** con `docker compose up --build` y abre <http://localhost:3000>.
2. **Configura las integraciones** en el formulario de la portada. OpenAI y VirusTotal son necesarias para el flujo completo; Hybrid Analysis y NVD se pueden dejar vacías. Las claves no se guardan en la aplicación: se conservan en memoria hasta detener/reiniciar el backend.
3. **Proporciona el código** pegando la URL de un repositorio público de GitHub o seleccionando un ZIP. No se ejecuta el código analizado. El repositorio se clona sin submódulos recursivos; la extracción de ZIP rechaza rutas que escapen del directorio temporal.
4. **Inicia el análisis** con el botón «Analizar». La página de resultados consulta el estado y muestra la fase y el progreso. Las comprobaciones antivirus locales y VirusTotal se inician concurrentemente; después se ejecuta Semgrep y se solicita el razonamiento a OpenAI.
5. **Consulta y descarga el reporte** en la página de resultados. Incluye el veredicto, resumen en español, hallazgos con archivo/línea/severidad/recomendación, errores de integraciones, el flujo Mermaid y los resultados de sandbox cuando se haya usado. El botón permite descargarlo como JSON.
6. **Detén la aplicación** con `Ctrl+C` en la terminal de `docker compose up` (o ejecuta `docker compose down`). Las claves de API se limpian de la memoria al cerrar FastAPI; habrá que introducirlas de nuevo después del siguiente arranque.

## Para qué sirve cada herramienta

| Herramienta | Función en el análisis |
|---|---|
| **ClamAV** | Escanea localmente los archivos (hasta 100 por ejecución); un positivo se registra como crítico. No requiere una API key aparte. |
| **VirusTotal** | Consulta por SHA-256 la reputación multi-antivirus de binarios y scripts ejecutables. No sube el archivo; un hash que no existe en VirusTotal queda como desconocido. La API gratuita limita las consultas a 4 por minuto. |
| **Semgrep** | Analiza estáticamente el código con reglas OWASP, CWE y reglas personalizadas de Windows para accesos a memoria de procesos, persistencia, registro, elevación y otros patrones sospechosos. |
| **OpenAI** | Revisa el código fuente y los resultados previos, aporta un resumen y hallazgos contextualizados en español, y genera el diagrama de flujo. Usa `gpt-4o-mini` por defecto. |
| **NVD** | Alimenta la caché SQLite local con CVEs y sus metadatos. El contexto relevante se añade a la consulta de OpenAI. Sin API key puede seguir usando la cuota pública, más limitada. |
| **Hybrid Analysis** | Sandbox opcional que solo se intenta si otra fase detecta algo crítico. Puede enviar archivos a un servicio externo y estos podrían ser públicos; úsalo solo con contenido que tengas permiso de compartir. |
| **Microsoft Learn** | El actualizador descarga documentación de seguridad y APIs de Windows, la guarda localmente y la usa como contexto para OpenAI. |
| **Mermaid** | Renderiza visualmente el flujo de ejecución devuelto por el analizador de OpenAI en el reporte. |

## Flujo interno de trabajo

```text
URL GitHub o ZIP
  -> validación y extracción segura en directorio temporal
  -> ClamAV + VirusTotal en paralelo
  -> análisis estático Semgrep
  -> análisis de contexto OpenAI (código + hallazgos + CVEs/docs Windows)
  -> Hybrid Analysis solo cuando hay severidad crítica y está configurado
  -> consolidación del veredicto y reporte JSON en español
  -> limpieza de archivos temporales al cabo de aproximadamente una hora
```

Los CVEs se actualizan con el scheduler diario y la documentación de Windows como máximo cada siete días. Un fallo de integración se muestra como error de fase y no debería ocultar el resultado de las demás comprobaciones. El historial y los reportes se guardan en SQLite; **las claves de API no**.

## Ejemplos de API

Analizar una URL:

```bash
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"repo_url":"https://github.com/usuario/repositorio"}'
```

Analizar un ZIP:

```bash
curl -X POST http://localhost:8000/api/scan \
  -F "file=@proyecto.zip"
```

Consultar el estado y el reporte:

```bash
curl http://localhost:8000/api/scan/JOB_ID/status
curl http://localhost:8000/api/scan/JOB_ID/report
```

## Privacidad y funcionamiento

- Los repositorios se clonan sin submódulos recursivos.
- Los ZIP se extraen con protección contra rutas de recorrido.
- Hybrid Analysis recibe los archivos sospechosos únicamente si existe una clave y se detecta una severidad crítica. Puede conservar contenido públicamente.
- El endpoint de configuración acepta las claves una sola vez por proceso; para cambiarlas, reinicia el backend.
- Si el frontend está en otro dominio, configura `FRONTEND_ORIGINS` con el origen HTTPS correspondiente, separado por comas.
- Los directorios temporales se eliminan aproximadamente una hora después del análisis.
- El scheduler interno actualiza CVEs y documentación Windows cada día.
