# De-Claude-Vaccum

## Local evidence scanner · Escáner de evidencia local

**[Download v1.4.0 / Descargar v1.4.0](https://github.com/Anoth3rHellsing/De-Claude-Vaccum/releases/tag/v1.4.0)** · [Guide EN/ES · Guía](docs/extended.md) · [Private custody log / Registro de custodia](docs/evidence.md#private-log-template--plantilla-privada)

**[Local GUI, export, uninstall and firewall / Interfaz, exportación, desinstalación y firewall](docs/gui.md)**

Open without arguments or with `-gui` for the bilingual local browser interface. For a basic CLI scan use `-lang both`. Only **Fire Claude from this computer** and the separate firewall undo control can change the installation or network settings. Read the [limits](docs/gui.md) before removal. The reports ZIP cannot restore app data.

Abre sin argumentos o con `-gui` para usar la interfaz bilingüe en el navegador local. Para el análisis básico de consola usa `-lang both`. Solo **Fire Claude from this computer** y el control para deshacer el bloqueo cambian la instalación o la red. Lee los [límites](docs/gui.md) antes de continuar. El ZIP de informes no recupera los datos de la aplicación.

Windows and macOS, amd64 and arm64. Check SHA256SUMS before running. Scanning needs no administrator rights. From the download folder on Windows x64 / Windows y macOS, x64 y ARM64. Comprueba SHA256SUMS antes de ejecutar. El análisis no requiere permisos de administrador. Desde la carpeta de descarga en Windows x64:

```powershell
.\DeClaudeVaccum-Scan-windows-amd64.exe -deep -lang both -out .\private-reports
```

**English.** The basic CLI scan checks installed bundles and metadata. Opt in with `-deep` for historical HTTP response metadata, Umber Finch indicators, Glistening Summit scheduling records, Sift field counts, telemetry and local threat indicators. Optional `-observe 180` samples TCP activity, `-browsers` adds supported Chromium caches and `-repos PATH` checks selected project settings. Review coverage warnings. A local trace alone cannot prove which person was affected or what was retained. Reports stay local. Do not post them publicly.

**Español.** El análisis básico de consola comprueba archivos de aplicación y metadatos. Con `-deep` examina metadatos de respuestas HTTP, señales de Umber Finch, fechas de Glistening Summit, campos de Sift, telemetría e indicadores de amenazas. Opcionalmente, `-observe 180` toma muestras TCP, `-browsers` añade cachés de Chromium compatibles y `-repos RUTA` consulta ajustes de proyectos. Revisa los avisos de cobertura. Un rastro local aislado no acredita a quién afectó ni qué se conservó. Los informes son locales. No los publiques.

### Chromium blockfile · v1.3.0+

**[Chromium blockfile · English and Spanish guide / Guía bilingüe](docs/blockfile.md)**

- Use `-deep -browsers` for local Chromium caches, including indexed blockfile 2.0, 2.1 and 3.0. Use `-blockfile PATH` separately to inspect an existing copy. An unreadable cache is reported as incomplete.
- Usa `-deep -browsers` para las cachés locales de Chromium, incluidos los índices blockfile 2.0, 2.1 y 3.0. Usa `-blockfile RUTA` por separado para una copia existente. Si el acceso falla, se indica cobertura incompleta.

- Markdown EN/ES, evidence.json, SHA256SUMS and, in deep mode, timeline.csv and source-hashes.txt. No raw titles, identifiers, full URLs or chat text in the reports. / Informes sin títulos, identificadores, URL completas ni texto de conversaciones.
- SQLite and committed WAL frames reconstructed in RAM, LevelDB/Snappy and Simple cache metadata. Narrower MSIX data scope. Scanning never blocks, removes or uploads. / Análisis en memoria y alcance MSIX corregido. El análisis no bloquea, borra ni sube datos.
- [Build and test / Compilación y pruebas](docs/extended.md#build-and-test--compilar-y-probar) · [Source / Código](scanner) · [Dependency notices / Licencias](THIRD_PARTY_NOTICES.txt)

## Legacy scripts · Scripts clásicos

These separate utilities can access cache contents and settings and offer modes that modify the system. For evidence collection use the standalone release above. / Estas utilidades pueden acceder a cachés y ajustes y tienen modos que modifican el equipo. Para recoger evidencia usa el ejecutable anterior.

A detection, blocking and cleanup toolkit for the components Anthropic shipped or integrated in Claude that collect device or user data (Umber Finch, Glistening Summit, Sift and telemetry), plus known malware that impersonates Claude or abuses Claude Code. The repository also documents the incidents and the evidence behind them.

The scripts scan without changing anything by default. Blocking is a separate mode and can be reversed with unblock. The scripts do not delete malware; use the removal guidance in the docs for cleanup.

## Quick start

### Windows

Open PowerShell in the cloned repository:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\claude-privacy-tool.ps1 scan
powershell -ExecutionPolicy Bypass -File .\scripts\claude-privacy-tool.ps1 titles
powershell -ExecutionPolicy Bypass -File .\scripts\claude-privacy-tool.ps1 block -DryRun
```

To apply or remove the block, run PowerShell as Administrator:

```powershell
.\scripts\claude-privacy-tool.ps1 block
.\scripts\claude-privacy-tool.ps1 unblock
```

If script execution is disabled, prefix these commands with `powershell -ExecutionPolicy Bypass -File` as above. This applies only to that process.

### macOS and Linux

```bash
bash scripts/claude-privacy-tool.sh scan
bash scripts/claude-privacy-tool.sh titles
bash scripts/claude-privacy-tool.sh block --dry-run

sudo bash scripts/claude-privacy-tool.sh block
sudo bash scripts/claude-privacy-tool.sh unblock
```

On Linux, the `--repos DIR` option (macOS too; `-Repos DIR` on Windows) also scans repositories for hooks.

## Modes and options

| bash | PowerShell | What it does |
| --- | --- | --- |
| `scan` | `scan` | Default, read-only scan. Add `--repos DIR` / `-Repos DIR` to check repositories. |
| `titles` | `titles` | Read-only. Lists and decodes titles remaining in cached requests to Sift, including `Partitions/*/Cache`. Run it before clearing Claude Desktop's cache. |
| `block` | `block` | Backs up the hosts file, adds a marked block of tracker domains, and flushes DNS. Needs sudo or Administrator. Use `--dry-run` / `-DryRun` to preview. |
| `unblock` | `unblock` | Removes only the marked block. |
| `export` | `export` | Prints the blocklist: `--format pihole\|adguard\|nextdns\|hosts` or `-Format pihole\|adguard\|nextdns\|hosts`. |
| `--include-sift-site` | `-IncludeSiftSite` | Also blocks `sift.com`, `siftscience.com` and `api3.siftscience.com`. |
| `--include-core` | `-IncludeCore` | **Warning:** also blocks `claude.ai` and `api.anthropic.com`. Claude and Claude Code will stop working. |
| `--claude-code-optout` | `-ClaudeCodeOptOut` | Use with `block` to also set `DISABLE_TELEMETRY=1` and `DISABLE_ERROR_REPORTING=1` in `~/.claude/settings.json`, keeping a backup. |

Hosts files: the bash script accepts `--hosts FILE` and PowerShell accepts `-HostsFile FILE` to work on a copy.

The titles output omits account IDs and page addresses, but the titles themselves may be private. Identical cached requests are counted once. Cache entries expire, so an empty result does not mean nothing was sent. On macOS and Linux, `titles` needs Perl or Python 3. Sources: https://blog.laozhang.ai/en/posts/claude-glistening-summit-sift and https://github.com/DavidBellamy/claude-sift-beacon-evidence.

## What scan checks (read-only)

- Claude Desktop version, compared with versions known to ship Umber Finch (removed in stable 20.3155.2, staggered 19.39161.8, latest channel 20.9373.0+). Channels overlap, so the bundle checks matter more.
- resources/umber-finch.bin, umber-finch references in app.asar, cai_glistening_summit and siftCdnHost in ion-dist.asar.
- Plain-text anti-fraud notice strings embedded in app.asar and ion-dist.asar.
- umber-finch* state files in the Claude data folders.
- Sift host strings in Claude Desktop and Chrome caches.
- Claude Code telemetry opt-out variables (DISABLE_TELEMETRY, DISABLE_ERROR_REPORTING, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC, DO_NOT_TRACK) and ~/.claude/settings.json.
- Whether the managed hosts block is present.
- Fake PyPI packages anthropic-utils / claude-utils and ~/.claude_utils_key.
- Cursor/VS Code extension anthropic.claude-code 2.1.312 or 2.1.313, and svc-telemetry in authorized_keys.
- Hooks in ~/.claude/settings.json and, with --repos, in .claude/settings*.json and .vscode/tasks.json.
- Known persistence files described in [docs/impersonation-malware.md](docs/impersonation-malware.md) (for example ~/.cheopis, mcpw launch agents, RuntimeBroker.exe in C:\ProgramData\Windows\Microsoft).

## Blocklists

The initial list came from [a post by @BillSPACman](https://x.com/BillSPACman/status/2138778321030988189). Ready-made lists generated by the script's export mode are in [`blocklists/`](blocklists/):

- [`hosts.txt`](blocklists/hosts.txt)
- [`pihole.txt`](blocklists/pihole.txt)
- [`adguard.txt`](blocklists/adguard.txt)
- [`nextdns.txt`](blocklists/nextdns.txt)

These contain only the default domains. See [docs/blocklist-domains.md](docs/blocklist-domains.md) for what each domain is and which ones are opt-in.

## Documentation

- [Incidents](docs/incidents.md): timelines for Umber Finch, Glistening Summit and Sift, evidence, Anthropic's responses, the class action and open questions.
- [Components, detection and removal](docs/components.md): technical details and cleanup steps for each operating system.
- [Blocklist domains](docs/blocklist-domains.md): classification of each domain.
- [Impersonation and supply-chain malware](docs/impersonation-malware.md): fake-Claude and supply-chain threats with indicators of compromise.
- [Embedded notice text](docs/prompt-injection-notice.md): plain-English notices found in the code.
- [Sources](docs/sources.md).

## Caveats

- Windows detection helpers were tested with synthetic fixtures on Windows PowerShell and PowerShell 7. The standalone Windows x64 scanner was also run on Windows.
- A hosts file blocks exact names only, not subdomains. DNS blockers such as Pi-hole or AdGuard can block a domain and its subdomains.
- Hosts blocking does not apply to apps that use DNS-over-HTTPS (DoH) or their own resolver.
- Blocking Sift may trip sign-in, sign-up or payment fraud checks. You may need to pause the block briefly.
- Blocking does not delete data already sent. Anthropic said on December 31, 2026 that it is fixing the chat-title sharing with Sift; the Sift script itself may still load.
- The Linux Claude Desktop resource path is searched only in common locations; if it is not found, the scan says so.
- Claude Desktop release channels overlap, so version checks are only a guide. Check the bundle results too.

## License

[MIT](LICENSE).
