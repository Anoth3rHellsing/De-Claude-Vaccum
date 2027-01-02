# Evidence guide · Guía de evidencia

**[v1.2.0 extended checks / Comprobaciones ampliadas](extended.md)**

The basic-mode notes below describe v1.1.0 and later without -deep. For current dependencies, building and extended collection use the linked guide. / Estas instrucciones describen el modo básico desde v1.1.0 sin -deep. Para dependencias actuales, compilación y recogida ampliada consulta la nueva guía.

[English](#english) · [Español](#español) · [Source / Código](../scanner) · [Releases](https://github.com/Anoth3rHellsing/De-Claude-Vaccum/releases)

## English

### Collect a local report

1. If a legal hold or forensic investigation applies, ask counsel or the examiner before running software. Running any program can create OS artifacts. This is a live observation, not a forensic image.
2. Download the scanner and SHA256SUMS from the same release. Select windows-amd64 for Intel/AMD Windows, windows-arm64 for Windows on Arm, darwin-arm64 for Apple silicon or darwin-amd64 for Intel Macs. Check the digest before execution. These files have no publisher certificate or Apple notarization. Respect OS and organizational policies.
3. Use a normal terminal as the relevant user. No administrator access needed. Use a private local folder outside cloud sync and source control. Do not run cleanup, titles, blocking or uninstall commands as part of collection.

```powershell
Get-FileHash .\DeClaudeVaccum-Scan-windows-amd64.exe -Algorithm SHA256
.\DeClaudeVaccum-Scan-windows-amd64.exe -lang both -out .\private-reports
```

```bash
shasum -a 256 DeClaudeVaccum-Scan-darwin-arm64
chmod +x DeClaudeVaccum-Scan-darwin-arm64
./DeClaudeVaccum-Scan-darwin-arm64 -lang en -out ./private-reports
```

Compare the printed hash to the exact filename in the release manifest. Use `-lang en`, `-lang es` or `-lang both` (default). Each run creates a unique directory under `-out` or the user's scan-report folder. The clock is the local system clock rendered in UTC. The Markdown translations describe the same observation recorded in evidence.json. SHA256SUMS covers the JSON and selected reports. Exit 0 = LIMITED (documented scope only), 3 = INCOMPLETE (check omissions or missing installation), 1 = output failure, 2 = invalid flags. Do not infer a clean device from an exit code.

### What the evidence means

- A named embedded entry with valid bounds or a loose file identifies packaged bytes. If an embedded SHA-256 is supplied it must match. File names and internal integrity checks cannot authenticate the publisher or prove execution. A version match is contextual. A missing match is inconclusive.
- String counts include indexes, configuration and inactive code. They cannot establish a request to Sift, a title disclosure or the use of Glistening Summit. State names may remain after a permission request or disappear. No personal plan or server decision is inferred.
- Scope is the current user and conventional installation paths. No cache bodies, prompts, title decoding, credentials, account settings, browser history or network capture. Counts include files in Cache directories. No upload or remediation. The separate legacy scripts have broader access, including pip, cache content and settings. Do not attach their raw logs to a public issue.
- Incomplete scans may reflect unreadable files, changing files, symlinks, unsupported archives, missing app.asar or a failed AppX query. Optional paths or ion-dist.asar may be absent. A report cannot detect every installation. See [implementation](#implementation--implementación).

### Private record for US counsel

Preserve the scanner, release URL, version, release checksums, original output and a separate collection log. Record the SHA-256 of the report manifest separately at collection. Store an unedited copy with restricted access. Verify copies before transfers. Work on a duplicate for redaction and record changes. Do not publish identifiers, account details, titles or raw files. If considering a US class action, share only through a secure channel agreed with a qualified attorney. The tool cannot decide class membership, admissibility, causation or damages. A hash alone does not certify custody. No claim is filed or sent.

## Español

### Cómo crear un informe local

1. Si hay una orden de conservación o investigación forense, consulta antes con tu abogado o perito. Ejecutar un programa puede dejar rastros en el sistema. Este registro describe el equipo en uso y no sustituye una imagen forense.
2. Descarga el ejecutable y SHA256SUMS de la misma versión. Elige windows-amd64 para Windows Intel/AMD, windows-arm64 para Windows ARM, darwin-arm64 para Mac con chip de Apple o darwin-amd64 para Mac Intel. Compara el SHA-256 del archivo con la línea correspondiente antes de ejecutarlo. Los archivos carecen de certificado de editor y de notarización de Apple. Respeta las políticas del equipo.
3. Ejecuta los comandos de arriba como usuario normal, en una carpeta local privada fuera de la sincronización y del repositorio. Cambia el nombre del archivo según la plataforma. Para obtener solo español usa `-lang es`. No ejecutes limpieza, extracción de títulos, bloqueo ni desinstalación durante la recogida.

```powershell
.\DeClaudeVaccum-Scan-windows-amd64.exe -lang es -out .\informes-privados
```

Con `-lang both` (predeterminado) se generan dos informes Markdown a partir del mismo registro evidence.json. Cada análisis crea una carpeta distinta bajo `-out` o scan-report en el perfil. La hora procede del reloj del equipo y se expresa en UTC. SHA256SUMS cubre los informes y el JSON. Código 0 = LIMITED (solo el alcance documentado), 3 = INCOMPLETE (faltan comprobaciones o instalación), 1 = error de escritura, 2 = argumentos incorrectos. Ningún código certifica un equipo limpio.

### Interpretación y custodia

- Una entrada válida del archivo ASAR o un archivo externo indica presencia. Si hay huella SHA-256 interna, se compara con los bytes. La coincidencia no autentica al editor ni acredita ejecución. La versión aporta contexto.
- Los contadores pueden incluir índices y código inactivo. No prueban envío de títulos a Sift ni uso de Glistening Summit. Los archivos de estado pueden desaparecer o reflejar una consulta de permiso. No se identifica el plan ni la decisión del servidor.
- Solo se revisan ubicaciones habituales del usuario actual. Se cuentan archivos en Cache sin leer su contenido. No se extraen títulos, credenciales, conversaciones, historial de navegador ni ajustes privados. No hay captura de red, subida ni remediación. Los scripts clásicos tienen mayor acceso y pueden consultar pip, cachés y ajustes. No publiques sus registros.
- Enlaces, archivos ilegibles o cambiantes, formatos incompatibles, falta de app.asar o fallo de AppX pueden limitar el análisis. Las rutas opcionales y el archivo ion-dist.asar pueden faltar. No se cubren todas las instalaciones.
- Guarda el ejecutable, URL, versión, huellas de descarga, carpeta original y registro de custodia por separado. Anota aparte la huella SHA-256 del manifiesto del informe cuando lo recojas. Conserva una copia original con acceso restringido. Verifica cada transferencia y documenta cada edición de las copias censuradas. Si consideras una demanda colectiva en EE. UU., acuerda un canal privado con un abogado habilitado. El informe no determina pertenencia al grupo, admisibilidad, causalidad ni daños. No presenta ni envía reclamaciones.

## Private log template / Plantilla privada

Keep outside GitHub / Mantener fuera de GitHub.

| Field / Campo | Record privately / Completar en privado |
|---|---|
| Collector and device alias / Responsable y alias del equipo | |
| Start, end, UTC offset, clock accuracy / Inicio, fin, zona y precisión | |
| Tool, tag, commit, binary SHA-256 / Herramienta, etiqueta, commit, huella | |
| Command, source, scope, exit code / Comando, origen, alcance y código | |
| Manifest SHA-256 and storage / Huella del manifiesto y almacenamiento | |
| Observations and gaps / Observaciones y limitaciones | |
| Each transfer, time, sender, recipient, purpose, hash / Cada traslado, hora, origen, destino, motivo y huella | |
| Copies and redactions / Copias y censuras | |

From inside a report directory / Desde la carpeta de un informe:

```powershell
Get-FileHash .\SHA256SUMS
foreach ($line in Get-Content .\SHA256SUMS) {
  $hash, $file = $line -split '  ', 2
  if ($file -notin 'report-en.md','report-es.md','evidence.json','timeline.csv','source-hashes.txt') { throw 'Unexpected name' }
  if ((Get-FileHash -LiteralPath $file -ErrorAction Stop).Hash -ne $hash) { throw $file }
}
```

```bash
shasum -a 256 SHA256SUMS
shasum -a 256 -c SHA256SUMS
```

## Implementation / Implementación

- Windows: Windows PowerShell with `-NoProfile -NonInteractive` queries Get-AppxPackage. MSIX InstallLocation → app/resources or resources. LocalAppData → AnthropicClaude/resources and Programs/Claude/resources. ProgramFiles → Claude/resources. Profile metadata → Roaming/Claude, Local/Claude, Local/Claude-Data, Local/Packages/{AnthropicPBC.Claude_*,Claude_*}. Both package prefixes include nested partitions. Since v1.2.0 only the Claude-specific LocalCache branches of these packages count toward metadata totals. / Se normaliza solo el cuarto componente cero de MSIX. Se conservan las versiones original y normalizada.
- macOS: /Applications and ~/Applications → Claude.app/Contents/Resources. ~/Library/Application Support/{Claude,Claude-Data}. Version unknown outside MSIX / Versión desconocida fuera de MSIX.
- ASAR: 512 MiB per file, 32 MiB index, 128 levels. Reads app.asar and ion-dist.asar, checks loose and unpacked resources/umber-finch.bin and parses the app.asar index. No decryption. / Límites por archivo, índice y profundidad. Solo lectura estática, sin descifrado.
- v1.1.0 replaces the v1.0.0 release launcher with a dedicated Go collector. The older full scripts remain separate. / El ejecutable nuevo se centra en evidencia de privacidad. No incluye el escaneo clásico de malware ni modifica hosts.
- v1.1.0 only / Solo v1.1.0. Go 1.27.5, PowerShell, MIT, standard library only / solo biblioteca estándar. `pwsh -NoProfile -File tests/windows.ps1` then / después `pwsh -NoProfile -File packaging/build.ps1`. Use an empty dist directory / usar dist vacío. The build runs Go tests and vet, disables cgo and module downloads, strips paths and VCS metadata and builds four targets. / La compilación ejecuta pruebas y vet, sin cgo ni descargas. Compare SHA256SUMS. Windows amd64 was run locally. Other targets were cross-compiled only / Solo se ejecutó Windows x64. Las demás plataformas se compilaron de forma cruzada.
- Regression coverage / Pruebas: affected and fixed MSIX versions, both resource layouts and package families, nested cache, synthetic packed and loose files, missing resources, corrupt offsets and hash, bilingual output, privacy and overwrite refusal. Contribute synthetic cases only / Aporta solo ejemplos sintéticos.

## References / Referencias

[Anthropic — desktop test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) · [Anthropic — Sift](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider) · [US Federal Rule of Evidence 901](https://www.law.cornell.edu/rules/fre/rule_901) · [Rule 902, including 13–14](https://www.law.cornell.edu/rules/fre/rule_902). General references only / Referencias generales, sin asesoría jurídica.
