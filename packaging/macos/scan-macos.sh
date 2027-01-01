#!/usr/bin/env bash
# Conductor de escaneo completo para macOS (tambien sirve para probar en Linux).
# No modifica scripts/claude-privacy-tool.sh.
# Flujo: 1) detectar archivos  2) documentarlos  3) invocar el escaneo original
#         4) eliminar solo si el script original lo contempla (el modo scan no borra).

set -u

TOOLKIT_SCRIPT="${1:-}"
REPORT_ROOT="${2:-}"

if [ -z "$TOOLKIT_SCRIPT" ]; then
  HERE="$(cd "$(dirname "$0")" && pwd)"
  if [ -f "$HERE/claude-privacy-tool.sh" ]; then
    TOOLKIT_SCRIPT="$HERE/claude-privacy-tool.sh"
  elif [ -f "$HERE/../../scripts/claude-privacy-tool.sh" ]; then
    TOOLKIT_SCRIPT="$HERE/../../scripts/claude-privacy-tool.sh"
  fi
fi

if [ -z "$TOOLKIT_SCRIPT" ] || [ ! -f "$TOOLKIT_SCRIPT" ]; then
  echo "No se encontro el script original claude-privacy-tool.sh" >&2
  exit 1
fi

STAMP="$(date '+%Y%m%d-%H%M%S')"
if [ -z "$REPORT_ROOT" ]; then
  REPORT_ROOT="$HOME/scan-report"
fi
REPORT_DIR="$REPORT_ROOT/$STAMP"
mkdir -p "$REPORT_DIR"

REPORT_MD="$REPORT_DIR/reporte.md"
REPORT_TXT="$REPORT_DIR/reporte.txt"
FINDINGS_TSV="$REPORT_DIR/hallazgos.tsv"
SCAN_LOG="$REPORT_DIR/escaneo-original.txt"

OS="$(uname -s)"
HOSTNAME_NOW="$(hostname 2>/dev/null || echo unknown)"
USER_NOW="$(id -un 2>/dev/null || echo unknown)"

: > "$FINDINGS_TSV"
printf 'ruta\tnombre\ttipo\trazon\n' >> "$FINDINGS_TSV"

file_type() {
  local p="$1"
  if [ -d "$p" ]; then
    echo "directorio"
  elif [ -f "$p" ]; then
    echo "archivo"
  elif [ -L "$p" ]; then
    echo "enlace"
  elif [ -e "$p" ]; then
    echo "otro"
  else
    echo "ausente"
  fi
}

record_finding() {
  local path="$1"
  local reason="$2"
  local name type
  name="$(basename "$path")"
  type="$(file_type "$path")"
  if awk -F '\t' -v p="$path" 'NR>1 && $1==p { found=1 } END { exit found?0:1 }' "$FINDINGS_TSV"; then
    return
  fi
  printf '%s\t%s\t%s\t%s\n' "$path" "$name" "$type" "$reason" >> "$FINDINGS_TSV"
}

search_names() {
  local root="$1"
  shift
  [ -d "$root" ] || return 0
  local expr=()
  local name
  for name in "$@"; do
    if [ "${#expr[@]}" -gt 0 ]; then expr+=(-o); fi
    expr+=(-name "$name" -o -name "$name*")
  done
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    record_finding "$hit" "Coincidencia de nombre de indicador conocido: $(basename "$hit")"
  done < <(find "$root" \( "${expr[@]}" \) 2>/dev/null)
}

echo "De-Claude-Vaccum: escaneo completo"
echo "1/4 Detectando archivos e indicadores (solo lectura)..."

# Indicadores de archivo que el script original tambien revisa, mas una busqueda amplia.
SEARCH_ROOTS=()
[ -d "$HOME" ] && SEARCH_ROOTS+=("$HOME")
[ -d /Applications ] && SEARCH_ROOTS+=("/Applications")
[ -d /Library ] && SEARCH_ROOTS+=("/Library")
[ -d /Users ] && SEARCH_ROOTS+=("/Users")
[ -d /opt ] && SEARCH_ROOTS+=("/opt")
[ -d /usr/local ] && SEARCH_ROOTS+=("/usr/local")
[ -d /usr/lib ] && SEARCH_ROOTS+=("/usr/lib")
[ -d /tmp ] && SEARCH_ROOTS+=("/tmp")
[ -d /private/tmp ] && SEARCH_ROOTS+=("/private/tmp")

# Rutas fijas del script original
FIXED_PATHS=(
  "$HOME/.claude_utils_key|Artefacto del stealer claude-utils (~/.claude_utils_key)"
  "$HOME/.cheopis|Indicador de persistencia ~/.cheopis"
  "$HOME/.config/gh-token-monitor|Indicador gh-token-monitor"
  "$HOME/.local/bin/gh-token-monitor.sh|Indicador gh-token-monitor.sh"
  "$HOME/.config/.smt|Indicador ~/.config/.smt"
  "$HOME/.config/.smtk|Indicador ~/.config/.smtk"
  "$HOME/.ssh/authorized_keys|Revisar authorized_keys por entrada svc-telemetry"
  "$HOME/.claude/settings.json|Configuracion de Claude Code; revisar hooks"
  "$HOME/.claude/settings.local.json|Configuracion local de Claude Code; revisar hooks"
  "/tmp/inventory.txt|Indicador Nx s1ngularity (/tmp/inventory.txt)"
)

if [ "$OS" = "Darwin" ]; then
  FIXED_PATHS+=(
    "$HOME/Library/LaunchAgents/com.apple.systemservices.launcher.plist|LaunchAgent sospechoso (RPG Stealer / persistencia)"
    "$HOME/Library/LaunchAgents/Chrome.Updater.plist|LaunchAgent Chrome.Updater sospechoso"
    "$HOME/Library/LaunchAgents/com.apple.sysmond.plist|LaunchAgent com.apple.sysmond sospechoso"
    "$HOME/Library/Application Support/Chrome.Updater|Carpeta Chrome.Updater sospechosa"
    "/Applications/Claude.app/Contents/Resources/umber-finch.bin|resources/umber-finch.bin en Claude Desktop"
    "$HOME/Applications/Claude.app/Contents/Resources/umber-finch.bin|resources/umber-finch.bin en Claude Desktop (usuario)"
  )
fi

for entry in "${FIXED_PATHS[@]}"; do
  path="${entry%%|*}"
  reason="${entry#*|}"
  if [ -e "$path" ]; then
    if [ "$path" = "$HOME/.ssh/authorized_keys" ]; then
      if grep -q "svc-telemetry" "$path" 2>/dev/null; then
        record_finding "$path" "Entrada svc-telemetry en authorized_keys (indicador de puerta trasera de la extension)"
      fi
    elif [ "$path" = "$HOME/.claude/settings.json" ] || [ "$path" = "$HOME/.claude/settings.local.json" ]; then
      if grep -q -e '"hooks"' -e 'setup\.js' -e 'SessionStart' "$path" 2>/dev/null; then
        record_finding "$path" "$reason"
      fi
    else
      record_finding "$path" "$reason"
    fi
  fi
done

# umber-finch state files in Claude data dirs
DATA_DIRS=()
if [ "$OS" = "Darwin" ]; then
  DATA_DIRS+=("$HOME/Library/Application Support/Claude" "$HOME/Library/Application Support/Claude-3p")
else
  DATA_DIRS+=("$HOME/.config/Claude" "$HOME/.config/Claude-3p")
fi
for d in "${DATA_DIRS[@]}"; do
  [ -d "$d" ] || continue
  for f in "$d"/umber-finch*; do
    [ -e "$f" ] || continue
    record_finding "$f" "Archivo de estado umber-finch en carpeta de datos de Claude"
  done
done

# Extensiones 2.1.312 / 2.1.313
for ext in "$HOME/.cursor/extensions" "$HOME/.vscode/extensions" "$HOME/.vscode-server/extensions" "$HOME/.windsurf/extensions"; do
  [ -d "$ext" ] || continue
  for e in "$ext"/anthropic.claude-code-2.1.312* "$ext"/anthropic.claude-code-2.1.313*; do
    [ -e "$e" ] || continue
    record_finding "$e" "Extension anthropic.claude-code 2.1.312/2.1.313 alterada"
  done
done

# LaunchAgents / autostart mcpw
if [ "$OS" = "Darwin" ]; then
  for la in "$HOME/Library/LaunchAgents"/com.mcpw.*.plist; do
    [ -e "$la" ] && record_finding "$la" "LaunchAgent mcpw (Wallet Context Protocol falso)"
  done
else
  for au in "$HOME/.config/autostart"/mcpw-*.desktop; do
    [ -e "$au" ] && record_finding "$au" "Autostart mcpw (Wallet Context Protocol falso)"
  done
fi

# Busqueda amplia por nombre en el computador
IOC_NAMES=(
  "umber-finch.bin"
  ".claude_utils_key"
  ".cheopis"
  "gh-token-monitor.sh"
  "dxgibudget.exe"
  "icmhost.exe"
  "msedgeview.dll"
  "smt.cmd"
)

for root in "${SEARCH_ROOTS[@]}"; do
  search_names "$root" "${IOC_NAMES[@]}"
done

# Repositorios: settings con hooks, busqueda mas profunda que el maxdepth 4 del script original
if [ -d "$HOME" ]; then
  while IFS= read -r s; do
    [ -n "$s" ] || continue
    if grep -q -e '"hooks"' -e 'setup\.js' -e 'SessionStart' "$s" 2>/dev/null; then
      record_finding "$s" "Archivo de configuracion con hooks, setup.js o SessionStart"
    fi
  done < <(find "$HOME" \( -path '*/.claude/settings.json' -o -path '*/.claude/settings.local.json' -o -path '*/.vscode/tasks.json' \) 2>/dev/null)
fi

echo "2/4 Documentando hallazgos en $REPORT_DIR ..."

FINDING_COUNT="$(awk 'NR>1 {c++} END {print c+0}' "$FINDINGS_TSV")"

{
  echo "# Reporte de escaneo De-Claude-Vaccum"
  echo
  echo "- Fecha y hora: $(date '+%Y-%m-%d %H:%M:%S %Z')"
  echo "- Equipo: $HOSTNAME_NOW"
  echo "- Usuario: $USER_NOW"
  echo "- Sistema: $OS"
  echo "- Script original: $TOOLKIT_SCRIPT"
  echo "- Hallazgos documentados: $FINDING_COUNT"
  echo
  echo "## Orden del flujo"
  echo
  echo "1. Deteccion de archivos e indicadores (solo lectura)."
  echo "2. Documentacion de cada hallazgo en este reporte (ruta, nombre, tipo y razon)."
  echo "3. Invocacion del escaneo original \`claude-privacy-tool.sh scan\`."
  echo "4. Eliminacion: el script original en modo scan no borra archivos. No se elimino ningun hallazgo."
  echo
  echo "## Archivos e indicadores documentados antes de cualquier borrado"
  echo
  if [ "$FINDING_COUNT" -eq 0 ]; then
    echo "No se encontraron archivos coincidentes en esta pasada de documentacion."
  else
    echo "| Ruta | Nombre | Tipo | Razon de coincidencia |"
    echo "| --- | --- | --- | --- |"
    awk -F '\t' 'NR>1 {
      gsub(/\|/, "\\|", $1); gsub(/\|/, "\\|", $2); gsub(/\|/, "\\|", $3); gsub(/\|/, "\\|", $4);
      printf "| %s | %s | %s | %s |\n", $1, $2, $3, $4
    }' "$FINDINGS_TSV"
  fi
  echo
  echo "## Nota sobre eliminacion"
  echo
  echo "Este ejecutable solo lanza el escaneo completo. El toolkit original indica que el modo scan no cambia nada y que los scripts no eliminan malware. Por eso, despues de documentar, no se borro ningun archivo."
} > "$REPORT_MD"

{
  echo "Reporte de escaneo De-Claude-Vaccum"
  echo "Fecha: $(date '+%Y-%m-%d %H:%M:%S %Z')"
  echo "Equipo: $HOSTNAME_NOW"
  echo "Usuario: $USER_NOW"
  echo "Sistema: $OS"
  echo "Hallazgos: $FINDING_COUNT"
  echo
  echo "Archivos documentados ANTES de cualquier borrado:"
  echo
  if [ "$FINDING_COUNT" -eq 0 ]; then
    echo "(ningun archivo coincidente)"
  else
    awk -F '\t' 'NR>1 { printf "- ruta: %s\n  nombre: %s\n  tipo: %s\n  razon: %s\n\n", $1, $2, $3, $4 }' "$FINDINGS_TSV"
  fi
  echo "Eliminacion: el script original en modo scan no borra archivos. No se elimino nada."
} > "$REPORT_TXT"

echo "3/4 Ejecutando el escaneo original (solo lectura)..."
REPOS_DIR="$HOME"
if [ ! -d "$REPOS_DIR" ]; then
  REPOS_DIR="/"
fi

set +e
bash "$TOOLKIT_SCRIPT" scan --repos "$REPOS_DIR" | tee "$SCAN_LOG"
SCAN_STATUS=${PIPESTATUS[0]}
set -e

{
  echo
  echo "## Salida del escaneo original"
  echo
  echo '```'
  cat "$SCAN_LOG"
  echo '```'
  echo
  echo "Codigo de salida del escaneo original: $SCAN_STATUS"
} >> "$REPORT_MD"

{
  echo
  echo "===== Salida del escaneo original ====="
  cat "$SCAN_LOG"
  echo
  echo "Codigo de salida del escaneo original: $SCAN_STATUS"
} >> "$REPORT_TXT"

echo "4/4 Eliminacion"
echo "El script original no contempla borrado en modo scan. No se elimino ningun archivo."
echo
echo "Reporte guardado en:"
echo "  $REPORT_MD"
echo "  $REPORT_TXT"
echo "  $FINDINGS_TSV"

if [ -t 0 ]; then
  echo
  printf 'Pulse Enter para cerrar...'
  read -r _ || true
fi

exit "$SCAN_STATUS"
