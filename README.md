# De-Claude-Vaccum

## Read-only reports · Informes de solo lectura

**[Download v1.1.0 / Descargar v1.1.0](https://github.com/Anoth3rHellsing/De-Claude-Vaccum/releases/tag/v1.1.0)** · [Evidence, builds and US custody guide / Evidencia, compilación y custodia en EE. UU.](docs/evidence.md)

Windows and macOS, Intel/AMD x64 and ARM64. The standalone scanner writes English and Spanish Markdown reports, JSON and SHA-256 checksums locally. It checks installed bundles and profile metadata without reading cache contents or changing Claude. Use -lang en, -lang es or -lang both. Keep reports private. Presence alone does not show execution or disclosure.

Windows y macOS, x64 y ARM64. El ejecutable genera en local informes Markdown en español e inglés, JSON y huellas SHA-256. Revisa los archivos instalados y metadatos del perfil sin leer contenidos de caché ni cambiar Claude. Mantén los informes en privado. La presencia de un componente no acredita ejecución ni envío.

### v1.1.0

- Normalize MSIX version suffixes, find resources via InstallLocation and detect embedded Umber Finch inside app.asar.
- Recognize both AnthropicPBC.Claude_* and Claude_* data directories, including partition caches.
- New native collector with bounded archive inspection and explicit incomplete results. No automated cleanup or upload. [Regression tests](scanner/scan_test.go) · [Windows tests](tests/windows.ps1).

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
