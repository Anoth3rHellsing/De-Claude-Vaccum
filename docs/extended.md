# Extended local evidence · Evidencia local ampliada

[Download / Descargar](https://github.com/Anoth3rHellsing/De-Claude-Vaccum/releases/tag/v1.4.0) · [English](#english) · [Español](#español) · [Technical notes / Notas técnicas](#technical-notes--notas-técnicas)

## English

**Start in a terminal in the download folder.** Use the executable for your CPU and verify its SHA-256 against the release manifest. The examples below assume Windows x64 or an Apple silicon Mac. No administrator rights, Python, Go or separate database software are needed to run a release. If you need to preserve a device for litigation, consult counsel or a forensic examiner before running any program. Live collection can leave operating system artifacts.

```powershell
Get-FileHash .\DeClaudeVaccum-Scan-windows-amd64.exe
.\DeClaudeVaccum-Scan-windows-amd64.exe -deep -lang both -out .\private-reports
```

```bash
shasum -a 256 DeClaudeVaccum-Scan-darwin-arm64
chmod +x DeClaudeVaccum-Scan-darwin-arm64
./DeClaudeVaccum-Scan-darwin-arm64 -deep -lang en -out ./private-reports
```

- Without `-deep` the executable checks application files and file metadata. Use `-lang both` for a basic scan. No arguments opens the [local GUI](gui.md) with optional removal controls.
- `-deep` reads supported Claude Desktop cache metadata, selected application logs and settings, local storage, Claude Code telemetry files and local indicators. The program can encounter sensitive data in memory. It does not open chat histories as a data source, execute detected files, upload reports, start Claude, change logging, block traffic or clean up. No active probes.
- Add `-observe 180` for three minutes of local process and TCP observations, `-browsers` to include supported Chromium caches or `-repos "D:\Projects"` for specific configuration names at that directory and its direct nonhidden project children. These options require `-deep`. They can be combined. Use only on systems and profiles you may inspect.
- `-lang en` or `-lang es` selects one language. Default `both` generates two Markdown reports from the same snapshot. Choose a private, unsynced output folder. The terminal displays its path.
- Exit 0 means LIMITED scope, 3 means INCOMPLETE with a saved report, 1 means output failed and 2 means invalid options. Read the gaps, including unsupported or inaccessible caches. Windows log availability is reported separately. Zero matches never exclude historical transmission.

### Interpreting a report

A cache key with a matching HTTP 200 GIF response provides stronger evidence of a historical exchange than a script reference. The field flags indicate nonempty values, not what the values meant or whose information they described. Cached pages can have generic titles. Service attribution is based on host and resource patterns. No proof of data retention, chat message disclosure, user identity, damage or legal eligibility follows from these counts.

A Glistening Summit deadline is scheduling evidence. Even a fractional deadline consistent with rescheduling is not a send timestamp. Both device-check flows can mention device_check_token. An installed Umber Finch file, an attempted check, an explicit failure and a successful report are distinct. This scanner does not assert successful device reporting. Telemetry queues, Sentry files and Datadog log lines do not establish receipt. TCP/DNS observations cannot determine encrypted contents or rule out future, short-lived or UDP/QUIC traffic.

## Español

**Abre una terminal en la carpeta de descarga.** Elige tu arquitectura y compara la huella SHA-256 con el manifiesto publicado. Los ejemplos superiores sirven para Windows x64 o Mac con chip de Apple. No necesitas permisos de administrador ni instalar Python, Go o SQLite. Si debes conservar el equipo para un litigio, consulta antes con tu abogado o perito. La ejecución de cualquier programa puede dejar rastros del sistema operativo.

```powershell
.\DeClaudeVaccum-Scan-windows-amd64.exe -deep -observe 180 -lang es -out .\informes-privados
```

- En consola, con `-lang both` sin `-deep`, se examinan archivos de aplicación y metadatos. El destino por defecto es scan-report dentro del perfil. Sin argumentos se abre la [interfaz local](gui.md) con controles opcionales de desinstalación.
- `-deep` revisa metadatos de caché de Claude, almacenamiento local, registros y ajustes seleccionados, telemetría de Claude Code e indicadores locales. Puede procesar datos sensibles en memoria. No usa historiales de conversación como fuente, ejecuta archivos detectados, inicia Claude, envía informes, activa auditoría, borra archivos ni bloquea conexiones.
- Añade `-observe 180` para tres minutos de observación pasiva, `-browsers` para cachés compatibles de Chromium o `-repos "D:\Proyectos"` para configuraciones concretas de esa carpeta y sus proyectos hijos directos no ocultos. Se pueden combinar y requieren `-deep`. Úsalo solo donde tengas autorización.
- `-lang both` genera ambos informes a partir de las mismas observaciones. `-lang es` o `-lang en` elige uno. Guarda los resultados en una carpeta privada sin sincronización. La terminal indica la ruta.
- Código 0 significa alcance LIMITED, 3 indica INCOMPLETE con informe guardado, 1 indica fallo de escritura y 2 indica opciones incorrectas. Revisa las limitaciones de acceso y formato. La disponibilidad de registros de Windows se muestra aparte. Cero coincidencias no descarta envíos anteriores.

### Cómo interpretar el informe

Una clave de caché con respuesta GIF HTTP 200 aporta más evidencia de intercambio histórico que una referencia al script. Las columnas de campos indican valores no vacíos. No identifican al titular ni determinan el contenido. Los títulos pueden ser genéricos. La atribución se basa en dominios y patrones de recursos. Estas cifras no acreditan conservación de datos, exposición de mensajes, identidad, daños ni derecho a una reclamación.

Una fecha de Glistening Summit indica programación. Incluso una fracción compatible con una reprogramación no indica cuándo se envió un informe. Ambas rutinas pueden mencionar device_check_token. Se distinguen archivo instalado, intento, fallo expreso y entrega. La herramienta no afirma una entrega exitosa de informes del dispositivo. Colas de telemetría, archivos de Sentry y menciones a Datadog no acreditan recepción. TCP y DNS no revelan contenido cifrado ni descartan tráfico breve, futuro o UDP/QUIC.

## Technical notes / Notas técnicas

| Output / Archivo | Contents / Contenido |
|---|---|
| report-en.md, report-es.md | Localized assessment / Evaluación en cada idioma |
| evidence.json | Machine-readable counts, gaps, software hashes and observation metadata / Recuentos, limitaciones, huellas y metadatos |
| timeline.csv | Deep or offline blockfile mode. Deduplicated candidate image requests, UTC times, HTTP metadata, route category and field presence / Modo ampliado o blockfile independiente. Solicitudes candidatas sin duplicados, horas UTC, estado, categoría y presencia de campos |
| source-hashes.txt | Deep or offline blockfile mode. SHA-256 of selected sources under generic labels / Modo ampliado o blockfile independiente. Huellas de fuentes seleccionadas con etiquetas genéricas |
| SHA256SUMS | Checksums for generated files. Does not hash itself / Huellas de los resultados, excluido el propio manifiesto |

**Privacy / Privacidad.** Timeline and JSON omit raw URLs, title values, account IDs, addresses, absolute paths, prompts and log text. Timestamps, application versions, source fingerprints and usage counts can still be sensitive. No automatic submission. Never attach a real report or cache to a public issue. / No se exportan URL completas, valores de títulos, identificadores, direcciones, rutas absolutas, mensajes ni texto de registros. Los tiempos, versiones, huellas y recuentos pueden ser sensibles. No adjuntes informes o cachés reales a incidencias públicas.

**Cache / Caché.** See [cache.go](../scanner/cache.go). The scanner validates SQLite WAL header and rolling checksums and salts, stops at stale salts and replays through the last commit in RAM. SQLite opens only the in-memory image. It selects cache_key, last_used, head and body_end from non-doomed resources. No response body query. Supports Chromium Simple keys and response metadata, with no last-use date or body length there. [Chromium blockfile](blockfile.md) index versions 2.0, 2.1 and 3.0 are supported, including offline analysis using -blockfile PATH. / Se validan sumas, sales y transacciones WAL en memoria. SQLite solo abre la imagen en RAM. Se consultan claves y metadatos, sin consultar cuerpos de respuesta. El formato Simple puede carecer de fechas y tamaños. Se admiten índices [blockfile](blockfile.md) 2.0, 2.1 y 3.0 y el análisis independiente mediante -blockfile RUTA.

- Limits / Límites: 640 MiB per database, 128 MiB WAL, 64 MiB per LevelDB table or log, 32 MiB per selected app log. A large cache may require more than 1 GiB of RAM. Concurrent activity may yield gaps or inconsistent times. / La actividad concurrente puede causar omisiones o diferencias temporales.
- Windows: LocalAppData/Claude-Data and package-family children, LocalAppData/Claude, Roaming/Claude and the Claude-specific LocalCache branches of Claude_* and AnthropicPBC.Claude_* packages. No blanket count of unrelated MSIX subfolders. macOS: ~/Library/Application Support/{Claude,Claude-Data} and ~/Library/Logs/Claude. Partitions included. Optional browser sources / Navegadores opcionales: conventional Default and Profile folders for Chrome, Edge, Brave and Chromium.
- Sift: HTTPS /images/ candidates on s-cdn.anthropic.com or Sift/Hexagon hosts. Generic third-party browser beacons require a Claude page address. Exact URL deduplication preserves the first record. Field names t, u, ui, uu correspond to title, address and identifier-related fields under the project's interpretation. / Se conserva el primer registro por URL exacta. Se cuentan campos sin exportar sus valores. HTTP Date and last use are distinct / Fecha HTTP y último uso son datos distintos.
- [LevelDB](../scanner/level.go): checksummed SST blocks, Snappy and write batches. Historical non-deleted entries may be stale, repeated or superseded. No reconstruction of the latest logical database. / Pueden aparecer versiones antiguas o repetidas. No se reconstruye el estado lógico vigente.
- [Checks](../scanner/checks.go): selected log and network state markers, failed Claude Code event lines, skill loaders, extension folders, startup and SSH markers, hook references and MCP indicators. Windows also inspects conventional Python directories, registry, tasks, firewall and log availability and up to 1,000 selected Defender events from the preceding 31 days. No shell history, credential stores, complete malware scan or mobile device coverage. / Indicadores parciales de registros, red, telemetría, extensiones, habilidades, inicio, SSH, hooks y MCP. Windows añade rutas Python habituales, registro, tareas, firewall, disponibilidad de registros y hasta 1.000 eventos seleccionados de Defender de los últimos 31 días. No se inspeccionan historiales de terminal, almacenes de credenciales ni móviles.
- [Windows sampling](../scanner/windows-checks.ps1): 1–900 s, roughly 5 s intervals, established non-loopback TCP, process names and cached DNS only. DNS/IP matches span all processes and shared IPs. macOS uses lsof and pgrep without DNS mapping and can count loopback. / Muestreo de 1–900 s, aproximadamente cada 5 s. En Windows se excluye el bucle local y se consulta la caché DNS. Las coincidencias de IP incluyen procesos ajenos. macOS usa lsof y pgrep sin atribución DNS y puede contar tráfico local.

### Build and test / Compilar y probar

Use Go 1.27.5 and PowerShell on Windows, from the project root. The initial download uses the Go module registry and checksums pinned in [go.sum](../scanner/go.sum). Build and test afterwards with the local cache. / Desde la raíz, con Go 1.27.5 y PowerShell en Windows. La descarga inicial usa el registro de módulos de Go y huellas fijadas. La compilación posterior usa la caché local.

```powershell
Push-Location scanner
go mod download
go mod verify
go test -count=1 -cover ./...
go vet ./...
Pop-Location
pwsh -NoProfile -File tests/windows.ps1
pwsh -NoProfile -File packaging/build.ps1
```

Use an empty dist directory. Build targets are Windows and macOS on amd64 and arm64, with cgo disabled. Only Windows x64 was run locally. Binaries are not publisher-signed or Apple-notarized. / Usa dist vacío. Se genera para Windows y macOS x64 y ARM64 sin cgo. Solo se ejecutó Windows x64. Sin certificado de editor ni notarización de Apple.

[Third-party notices / Licencias](../THIRD_PARTY_NOTICES.txt) · [Private custody log and US evidence references / Registro privado y referencias de EE. UU.](evidence.md#private-log-template--plantilla-privada) · [Synthetic tests / Pruebas sintéticas](../scanner/deep_test.go) · [Blockfile](../scanner/blockfile_test.go)

Preserve the original directory and separately record the SHA-256 of SHA256SUMS. Verify each copied file. Share privately with qualified counsel only after review. / Conserva la carpeta original, registra aparte la huella SHA-256 de SHA256SUMS y verifica cada copia. Comparte de forma privada con asesoría jurídica cualificada tras revisar el contenido.
