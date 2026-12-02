# Security Scanner Web

Aplicación web para analizar repositorios de GitHub o archivos ZIP y producir un reporte de seguridad en español.

El backend usa FastAPI, Semgrep, ClamAV, VirusTotal, Groq Cloud (nivel gratuito sujeto a límites) y una caché SQLite de CVEs. El frontend usa Next.js 15, TypeScript y Tailwind CSS.

## API keys durante la ejecución

1. **Groq:** crea una API key en <[console.groq.com/keys](https://console.groq.com/keys)>. El nivel gratuito tiene límites de solicitudes/tokens que pueden cambiar.
2. **VirusTotal:** crea una cuenta en <https://www.virustotal.com/gui/join-us> y genera una API key en el perfil.
3. **NVD:** opcional; solicita una key en <https://nvd.nist.gov/developers/request-an-api-key>.

Al abrir la aplicación, introduce las claves de Groq y VirusTotal en el formulario. NVD es opcional; sus consultas públicas funcionan sin clave, aunque con límites más estrictos. **Las claves no se escriben en `.env`, SQLite ni logs; el backend las conserva solo en memoria**. Se borran durante el cierre normal del servidor; tras reiniciar, tendrás que volver a introducirlas. El modelo Groq predeterminado es `openai/gpt-oss-120b` (servido por Groq, no por OpenAI) y puede cambiarse con `GROQ_MODEL`.

Copia `.env.example` a `.env` solo para la configuración no secreta del despliegue:

```bash
cp .env.example .env
```

## Ejecutar con Docker Compose

```bash
docker compose up --build -d
```

- Frontend: <http://localhost:3000>
- Backend: <http://localhost:8000>
- Documentación API: <http://localhost:8000/docs>
- ClamAV clamd: puerto TCP <http://localhost:3310> (interno para el backend)

## Uso paso a paso

1. **Arranca la aplicación** con `docker compose up --build -d` y abre <http://localhost:3000>.
2. **Configura y verifica las integraciones** en el formulario de la portada. Groq y VirusTotal son necesarias; NVD es opcional. Se hace una generación mínima gratuita de Groq y una consulta a VirusTotal; las claves se guardan en memoria solo si las comprobaciones necesarias pasan. El nivel gratuito de Groq y VirusTotal está sujeto a límites del proveedor. Si un servicio falla, la interfaz lo identifica y no permite continuar al ZIP o repositorio hasta corregirlo.
3. **Proporciona el código** pegando la URL de un repositorio público de GitHub o seleccionando un ZIP. El código nunca se ejecuta localmente. El repositorio se clona sin submódulos recursivos; la extracción de ZIP rechaza rutas que escapen del directorio temporal.
4. **Inicia el análisis** con el botón «Analizar». La página de resultados consulta el estado cada tres segundos, marca las fases paralelas ClamAV/VirusTotal y actualiza el porcentaje mientras procesan archivos. Después avanza por Semgrep y Groq; si hay hallazgos críticos, busca resultados de sandbox existentes en VirusTotal.
5. **Consulta y descarga el reporte** en la página de resultados. Incluye el veredicto, resumen en español, hallazgos con archivo/línea/severidad/recomendación, errores de integraciones, el flujo Mermaid y los resultados de sandbox cuando se haya usado. El botón permite descargarlo como JSON.
6. **Detén la aplicación** con `Ctrl+C` en la terminal de `docker compose up` (o ejecuta `docker compose down`). Las claves de API se limpian de la memoria al cerrar FastAPI; habrá que introducirlas de nuevo después del siguiente arranque.

**Se recomienda docker compose down para parar la aplicación y liberar los recursos de Docker.** El contenedor de ClamAV se reinicia automáticamente si falla; el resto de servicios no se reinician.

## Para qué sirve cada herramienta

| Herramienta | Función en el análisis |
|---|---|
| **ClamAV** | Escanea localmente los archivos (hasta 100 por ejecución); un positivo se registra como crítico. No requiere una API key aparte. |
| **VirusTotal** | Consulta por SHA-256 la reputación multi-antivirus y resultados de sandbox existentes. La API pública tiene límites de uso. La subida de archivos es opcional, requiere consentimiento expreso por análisis y puede hacer que el archivo se comparta públicamente. |
| **Semgrep** | Analiza estáticamente el código con reglas OWASP, CWE y reglas personalizadas de Windows para accesos a memoria de procesos, persistencia, registro, elevación y otros patrones sospechosos. |
| **Groq Cloud** | Revisa hasta 6.000 caracteres del código fuente y hasta 8 hallazgos locales, redacta el resumen en español y genera el flujo Mermaid. Ofrece un nivel gratuito sujeto a límites; el código enviado se procesa en el servicio remoto. |
| **NVD** | Alimenta la caché SQLite local con CVEs y sus metadatos. El contexto relevante se añade a la consulta de Groq. La API pública funciona sin clave con límites más estrictos. |
| **VirusTotal Sandbox** | Alternativa a Hybrid Analysis para análisis de comportamiento. Por defecto solo reutiliza veredictos existentes. Si el usuario marca la casilla de consentimiento, puede enviar como máximo un archivo sospechoso de hasta 32 MiB para análisis; VirusTotal podría conservarlo y compartirlo. Si no hay consentimiento, no se suben archivos ni se simula análisis dinámico. |
| **Microsoft Learn** | El actualizador descarga documentación de seguridad y APIs de Windows, la guarda localmente y la usa como contexto para Groq. |
| **Mermaid** | Renderiza visualmente el flujo de ejecución devuelto por el analizador Groq en el reporte. |

## Flujo interno de trabajo

```text
URL GitHub o ZIP
  -> validación y extracción segura en directorio temporal
  -> ClamAV + VirusTotal en paralelo
  -> análisis estático Semgrep
  -> análisis de contexto Groq (código + hallazgos + CVEs/docs Windows)
  -> VirusTotal Sandbox: informe existente o, con consentimiento explícito, subida de un archivo sospechoso
  -> consolidación del veredicto y reporte JSON en español
  -> limpieza de archivos temporales al cabo de aproximadamente una hora
```

![Captura del progreso del análisis por fases](docs/analysis-progress.png)

Los CVEs se actualizan con el scheduler diario y la documentación de Windows como máximo cada siete días. Un fallo de integración se muestra como error de fase y no debería ocultar el resultado de las demás comprobaciones. El historial y los reportes se guardan en SQLite; **las claves de API no**.

La navegación incluye acceso al inicio/API desde resultados, botones para volver a la configuración, continuar a la selección de proyecto y saltar al informe cuando esté listo. Compose espera a que ClamAV responda antes de iniciar el backend para evitar fallos de conexión durante su inicialización.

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
- Groq recibe hasta 6.000 caracteres de código fuente por análisis.
- VirusTotal recibe hashes para búsquedas. Solo recibe el contenido de un archivo si se marca la casilla opcional de consentimiento para análisis de sandbox; las subidas pueden ser públicas.
- El endpoint de configuración acepta las claves una sola vez por proceso; para cambiarlas, reinicia el backend.
- Si el frontend está en otro dominio, configura `FRONTEND_ORIGINS` con el origen HTTPS correspondiente, separado por comas.
- Los directorios temporales se eliminan aproximadamente una hora después del análisis.
- El scheduler interno actualiza CVEs y documentación Windows cada día.
