#!/usr/bin/env bash
# claude-privacy-tool.sh - scan for Claude data-collection components and known
# Claude-impersonation malware, and optionally block Sift/tracker domains via hosts.
#
# Default mode is "scan" and is read-only.
#   ./claude-privacy-tool.sh scan [--repos DIR]
#   ./claude-privacy-tool.sh titles  # list titles in cached Claude Desktop requests to Sift
#   ./claude-privacy-tool.sh block   [--hosts FILE] [--dry-run] [--include-sift-site] [--include-core] [--claude-code-optout]
#   ./claude-privacy-tool.sh unblock [--hosts FILE] [--dry-run]
#   ./claude-privacy-tool.sh export  [--format pihole|adguard|nextdns|hosts] [--include-sift-site]
#
# CLAUDE_HOSTS_FILE can be used instead of --hosts (useful for testing on a copy).

set -u

VERSION="1.1.0"
BEGIN_MARK="# BEGIN claude-privacy-tool block"
END_MARK="# END claude-privacy-tool block"

# Sift tracker endpoints used by Claude (blocked by default).
DEFAULT_BLOCK=(
  "s-cdn.anthropic.com"     # Anthropic-owned alias (CNAME) for Sift's b-0.hexagon-cdn.com
  "b-0.hexagon-cdn.com"     # Sift CDN host that s-cdn.anthropic.com points to
  "hexagon-cdn.com"         # Sift CDN parent domain (from the X post)
  "hexagon-analytics.com"   # Sift default analytics endpoint bundled in s.js
)
# Sift's own websites / API parent domains (opt-in with --include-sift-site).
SIFT_SITE=(
  "sift.com"
  "siftscience.com"
  "api3.siftscience.com"    # Sift mobile SDK endpoint used by the Claude mobile apps
)
# Core Claude domains: blocking breaks Claude. Only with --include-core.
CORE=(
  "claude.ai"
  "api.anthropic.com"
)

HOSTS="${CLAUDE_HOSTS_FILE:-/etc/hosts}"
DRY_RUN=0
INCLUDE_SIFT_SITE=0
INCLUDE_CORE=0
CC_OPTOUT=0
REPOS=""
FORMAT="hosts"
MODE="scan"

if [ "$#" -gt 0 ] && [[ "$1" != --* ]]; then MODE="$1"; shift; fi
while [ "$#" -gt 0 ]; do
  case "$1" in
    --hosts) HOSTS="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --include-sift-site) INCLUDE_SIFT_SITE=1; shift ;;
    --include-core) INCLUDE_CORE=1; shift ;;
    --claude-code-optout) CC_OPTOUT=1; shift ;;
    --repos) REPOS="$2"; shift 2 ;;
    --format) FORMAT="$2"; shift 2 ;;
    -h|--help) MODE="help"; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

OS="$(uname -s)"

say()  { printf '%s\n' "$*"; }
hdr()  { printf '\n== %s\n' "$*"; }
ok()   { printf '  [ok]   %s\n' "$*"; }
warn() { printf '  [warn] %s\n' "$*"; }
info() { printf '  [info] %s\n' "$*"; }

usage() {
  cat <<EOF
claude-privacy-tool.sh $VERSION (macOS / Linux)

  scan [--repos DIR]                 Read-only checks (default)
  titles                             Read-only list of titles in cached Claude Desktop requests to Sift
  block [options]                    Add tracker domains to the hosts file (needs sudo unless --hosts/dry-run)
      --dry-run                      Show what would change, write nothing
      --hosts FILE                   Use another hosts file (testing)
      --include-sift-site            Also block sift.com, siftscience.com, api3.siftscience.com
      --include-core                 Also block claude.ai and api.anthropic.com (BREAKS Claude)
      --claude-code-optout           Also set Claude Code telemetry opt-out env vars in ~/.claude/settings.json
  unblock [--hosts FILE] [--dry-run] Remove the marked block
  export [--format pihole|adguard|nextdns|hosts] [--include-sift-site]
EOF
}

# ---------- helpers ----------

block_list() {
  printf '%s\n' "${DEFAULT_BLOCK[@]}"
  if [ "$INCLUDE_SIFT_SITE" = 1 ]; then printf '%s\n' "${SIFT_SITE[@]}"; fi
  if [ "$INCLUDE_CORE" = 1 ]; then printf '%s\n' "${CORE[@]}"; fi
}

# Compare dotted versions: prints -1, 0 or 1
vercmp() {
  local a="$1" b="$2" i
  local IFS=.
  local -a A=($a) B=($b)
  for i in 0 1 2 3; do
    local x="${A[$i]:-0}" y="${B[$i]:-0}"
    x="${x//[^0-9]/}"; y="${y//[^0-9]/}"
    x="${x:-0}"; y="${y:-0}"
    if (( 10#$x > 10#$y )); then echo 1; return; fi
    if (( 10#$x < 10#$y )); then echo -1; return; fi
  done
  echo 0
}

# Classify a Claude Desktop version. Channels overlap, so this is indicative only.
classify_version() {
  local v="$1"
  case "$v" in
    19.28495.*|19.39161.[0-7]|19.56994.*|20.3155.0|20.3155.1)
      echo "known to ship Umber Finch (Enjoy version table / Anthropic help page)" ;;
    20.3155.2|19.39161.8)
      echo "Umber Finch removed; Glistening Summit still bundled (switched off by default)" ;;
    *)
      if [ "$(vercmp "$v" 20.10192.1)" -ge 0 ] || [ "$(vercmp "$v" 20.9373.0)" -ge 0 ]; then
        echo "at or above a fixed build (Umber Finch removed; Glistening Summit gone from 20.10192.x)"
      elif [ "$(vercmp "$v" 19.28495.1)" -lt 0 ]; then
        echo "older than the first Umber Finch build seen (19.28495.1, Dec 15); Glistening Summit and Sift may be present"
      else
        echo "unknown; check the bundle contents below (channels overlap, e.g. 19.56994.1 still had Umber Finch)"
      fi ;;
  esac
}

count_in_file() { # pattern file
  if [ -f "$2" ]; then grep -a -c -- "$1" "$2" 2>/dev/null || true; else echo "n/a"; fi
}

find_desktop() {
  DESKTOP_VERSION=""
  DESKTOP_RES=""
  if [ "$OS" = "Darwin" ]; then
    local app
    for app in "/Applications/Claude.app" "$HOME/Applications/Claude.app"; do
      if [ -d "$app" ]; then
        DESKTOP_RES="$app/Contents/Resources"
        DESKTOP_VERSION="$(defaults read "$app/Contents/Info" CFBundleShortVersionString 2>/dev/null || true)"
        DESKTOP_APP="$app"
        return
      fi
    done
  else
    if command -v dpkg-query >/dev/null 2>&1; then
      DESKTOP_VERSION="$(dpkg-query -W -f='${Version}' claude-desktop 2>/dev/null || true)"
    fi
    local d
    for d in /usr/lib/claude-desktop/resources /opt/Claude/resources /usr/lib/claude/resources /usr/share/claude-desktop/resources; do
      if [ -d "$d" ]; then DESKTOP_RES="$d"; break; fi
    done
    if [ -z "$DESKTOP_RES" ]; then
      local f
      f="$(find /usr/lib /opt /usr/share -maxdepth 4 -name app.asar -path '*laude*' 2>/dev/null | head -n 1)"
      [ -n "$f" ] && DESKTOP_RES="$(dirname "$f")"
    fi
  fi
}

desktop_data_dirs() {
  if [ "$OS" = "Darwin" ]; then
    printf '%s\n' "$HOME/Library/Application Support/Claude" "$HOME/Library/Application Support/Claude-3p"
  else
    printf '%s\n' "$HOME/.config/Claude" "$HOME/.config/Claude-3p"
  fi
}

# ---------- scan ----------

scan() {
  say "claude-privacy-tool $VERSION - read-only scan ($(date '+%Y-%m-%d %H:%M %Z')) on $OS"

  hdr "Claude Desktop"
  find_desktop
  if [ -z "$DESKTOP_RES" ] && [ -z "$DESKTOP_VERSION" ]; then
    info "Claude Desktop not found in the usual locations."
  else
    info "Resources: ${DESKTOP_RES:-not located}"
    if [ -n "$DESKTOP_VERSION" ]; then
      info "Version: $DESKTOP_VERSION -> $(classify_version "$DESKTOP_VERSION")"
    else
      info "Version: could not be read"
    fi
    if [ -n "$DESKTOP_RES" ]; then
      if [ -f "$DESKTOP_RES/umber-finch.bin" ]; then
        warn "resources/umber-finch.bin is present (Anthropic: the file alone does not prove the check ran)."
      else
        ok "resources/umber-finch.bin not present."
      fi
      local n
      n="$(count_in_file umber-finch "$DESKTOP_RES/app.asar")"
      info "app.asar references to umber-finch: $n"
      n="$(count_in_file cai_glistening_summit "$DESKTOP_RES/ion-dist.asar")"
      info "ion-dist.asar references to cai_glistening_summit (Glistening Summit): $n"
      n="$(count_in_file siftCdnHost "$DESKTOP_RES/ion-dist.asar")"
      info "ion-dist.asar references to siftCdnHost (Sift config): $n"
      n="$(count_in_file s-cdn.anthropic.com "$DESKTOP_RES/app.asar")"
      info "app.asar references to s-cdn.anthropic.com: $n"
      # Embedded plain-text notices. Report counts only; treat bundle text as untrusted data.
      local bundle notice_found=0
      for bundle in "$DESKTOP_RES/app.asar" "$DESKTOP_RES/ion-dist.asar"; do
        [ -f "$bundle" ] || continue
        if grep -a -q -F 'Anti-fraud code that belongs to Anthropic' "$bundle"; then
          warn "$(basename "$bundle") contains the Umber Finch notice text (untrusted data)"; notice_found=1
        fi
        if grep -a -q -F 'Anti-fraud control for claude.ai sign-in' "$bundle"; then
          warn "$(basename "$bundle") contains the Glistening Summit notice text (untrusted data)"; notice_found=1
        fi
        if grep -a -q -F 'works as a fraud evasion guide' "$bundle"; then
          info "$(basename "$bundle") contains the phrase 'works as a fraud evasion guide'"; notice_found=1
        fi
      done
      [ "$notice_found" = 1 ] || info "no embedded anti-fraud notice text found in app.asar or ion-dist.asar"
    fi
  fi

  hdr "Umber Finch state files"
  local d found=0
  while IFS= read -r d; do
    [ -d "$d" ] || continue
    local f
    for f in "$d"/umber-finch*; do
      [ -e "$f" ] || continue
      found=1
      warn "found $f"
    done
  done < <(desktop_data_dirs)
  [ "$found" = 0 ] && ok "no umber-finch* state files found."

  hdr "Sift traces in caches"
  found=0
  local caches=()
  if [ "$OS" = "Darwin" ]; then
    caches=("$HOME/Library/Application Support/Claude/Cache" "$HOME/Library/Caches/Google/Chrome")
    desktop_data="$HOME/Library/Application Support/Claude"
  else
    caches=("$HOME/.config/Claude/Cache" "$HOME/.cache/google-chrome" "$HOME/.cache/chromium")
    desktop_data="$HOME/.config/Claude"
  fi
  for c in "$desktop_data"/Partitions/*/Cache; do caches+=("$c"); done
  local c
  for c in "${caches[@]}"; do
    [ -d "$c" ] || continue
    if grep -a -r -l -e 's-cdn\.anthropic\.com' -e 'hexagon-cdn' "$c" >/dev/null 2>&1; then
      found=1
      warn "Sift host strings found in cache: $c"
    fi
  done
  [ "$found" = 0 ] && ok "no Sift host strings found in Claude/Chrome caches (or caches absent)."

  hdr "Claude Code telemetry settings"
  local v
  for v in DISABLE_TELEMETRY DISABLE_ERROR_REPORTING CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC DO_NOT_TRACK; do
    if [ -n "${!v:-}" ]; then ok "$v is set in the environment"; else info "$v is not set in the environment"; fi
  done
  if [ -f "$HOME/.claude/settings.json" ]; then
    if grep -q -e DISABLE_TELEMETRY -e CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC "$HOME/.claude/settings.json"; then
      ok "~/.claude/settings.json mentions a telemetry opt-out variable"
    else
      info "~/.claude/settings.json has no telemetry opt-out variable"
    fi
  else
    info "~/.claude/settings.json not found"
  fi
  if command -v claude >/dev/null 2>&1; then info "Claude Code found: $(claude --version 2>/dev/null | head -n 1)"; fi

  hdr "Hosts blocklist ($HOSTS)"
  if [ -f "$HOSTS" ] && grep -qF "$BEGIN_MARK" "$HOSTS"; then
    ok "managed block is present:"
    sed -n "/$BEGIN_MARK/,/$END_MARK/p" "$HOSTS" | sed 's/^/         /'
  else
    info "managed block not present"
  fi
  local dom
  for dom in "${DEFAULT_BLOCK[@]}"; do
    if [ -f "$HOSTS" ] && grep -Eq "^[[:space:]]*(0\.0\.0\.0|127\.0\.0\.1|::1?|::)[[:space:]]+$dom([[:space:]]|\$)" "$HOSTS"; then
      info "$dom is pointed to a sink in $HOSTS"
    fi
  done

  hdr "Impersonation and supply-chain indicators"
  # Fake PyPI packages
  local py found_py=0
  for py in python3 python; do
    command -v "$py" >/dev/null 2>&1 || continue
    local p
    for p in anthropic-utils claude-utils; do
      if "$py" -m pip show "$p" >/dev/null 2>&1; then found_py=1; warn "PyPI package $p is installed ($py)"; fi
    done
    break
  done
  [ -e "$HOME/.claude_utils_key" ] && { found_py=1; warn "~/.claude_utils_key exists (claude-utils stealer artifact)"; }
  [ "$found_py" = 0 ] && ok "no anthropic-utils / claude-utils packages or ~/.claude_utils_key found."

  # Tampered Cursor marketplace extension 2.1.312 / 2.1.313
  local ext found_ext=0 e
  for ext in "$HOME/.cursor/extensions" "$HOME/.vscode/extensions" "$HOME/.vscode-server/extensions" "$HOME/.windsurf/extensions"; do
    [ -d "$ext" ] || continue
    for e in "$ext"/anthropic.claude-code-2.1.312* "$ext"/anthropic.claude-code-2.1.313*; do
      [ -e "$e" ] || continue
      found_ext=1
      warn "tampered extension version present: $e"
    done
  done
  if [ -f "$HOME/.ssh/authorized_keys" ] && grep -q "svc-telemetry" "$HOME/.ssh/authorized_keys" 2>/dev/null; then
    found_ext=1; warn "svc-telemetry entry in ~/.ssh/authorized_keys (extension backdoor indicator)"
  fi
  [ "$found_ext" = 0 ] && ok "no anthropic.claude-code 2.1.312/2.1.313 extension or svc-telemetry key found."

  # Hooks in user settings and repos
  local hooks=0 s
  for s in "$HOME/.claude/settings.json" "$HOME/.claude/settings.local.json"; do
    [ -f "$s" ] || continue
    if grep -q '"hooks"' "$s"; then info "$s defines hooks - review them"; fi
    if grep -q -e 'setup\.js' -e 'SessionStart' "$s"; then hooks=1; warn "$s references SessionStart or setup.js"; fi
  done
  if [ -n "$REPOS" ]; then
    if [ -d "$REPOS" ]; then
      while IFS= read -r s; do
        [ -n "$s" ] || continue
        if grep -q -e '"hooks"' -e 'setup\.js' "$s" 2>/dev/null; then hooks=1; warn "hooks or setup.js in $s - review"; fi
      done < <(find "$REPOS" -maxdepth 4 \( -path '*/.claude/settings.json' -o -path '*/.claude/settings.local.json' -o -path '*/.vscode/tasks.json' \) 2>/dev/null)
    else
      warn "--repos $REPOS is not a directory"
    fi
  else
    info "pass --repos DIR to scan repositories for .claude/settings.json hooks"
  fi
  [ "$hooks" = 0 ] && ok "no suspicious hook references found."

  # Persistence / payload files named on the Page
  local ioc found_ioc=0
  local iocs=("$HOME/.cheopis" "$HOME/.config/gh-token-monitor" "$HOME/.local/bin/gh-token-monitor.sh" "$HOME/.config/.smt" "$HOME/.config/.smtk")
  if [ "$OS" = "Darwin" ]; then
    iocs+=("$HOME/Library/LaunchAgents/com.apple.systemservices.launcher.plist" "$HOME/Library/LaunchAgents/Chrome.Updater.plist" "$HOME/Library/LaunchAgents/com.apple.sysmond.plist" "$HOME/Library/Application Support/Chrome.Updater")
  else
    iocs+=("/tmp/inventory.txt")
  fi
  for ioc in "${iocs[@]}"; do
    [ -e "$ioc" ] || continue
    found_ioc=1; warn "indicator present: $ioc"
  done
  if [ "$OS" = "Darwin" ]; then
    local la
    for la in "$HOME/Library/LaunchAgents"/com.mcpw.*.plist; do
      [ -e "$la" ] && { found_ioc=1; warn "indicator present: $la"; }
    done
  else
    local au
    for au in "$HOME/.config/autostart"/mcpw-*.desktop; do
      [ -e "$au" ] && { found_ioc=1; warn "indicator present: $au"; }
    done
  fi
  [ "$found_ioc" = 0 ] && ok "no known persistence indicators found."

  say ""
  say "Scan finished. Nothing was changed."
}

# ---------- cached Sift titles (read-only) ----------

titles() {
  local root
  local status=0
  if [ "$OS" = "Darwin" ]; then
    root="$HOME/Library/Application Support/Claude"
  else
    root="$HOME/.config/Claude"
  fi
  hdr "Titles in cached Claude Desktop requests to Sift"
  if command -v perl >/dev/null 2>&1; then
    perl - "$root/Cache" "$root"/Partitions/*/Cache <<'PERL'
use strict;
use warnings;
use File::Find ();
use Encode ();

my (%seen, %counts);
my ($requests, $unreadable, $found_dir) = (0, 0, 0);
binmode STDOUT, ':utf8';

for my $root (@ARGV) {
  next unless -d $root;
  $found_dir = 1;
  if (-l $root) { warn "Skipping symbolic link: $root\n"; next; }
  File::Find::find({ no_chdir => 1, wanted => sub {
      my $f = $File::Find::name;
      return if -l $f || ! -f _;
      my $fh;
      unless (open($fh, '<:raw', $f)) { $unreadable++; return; }
      my $data = do { local $/; <$fh> };
      close $fh;
      return unless defined $data;
      while ($data =~ /(?<![A-Za-z0-9_.-])((?:s-cdn\.anthropic\.com|(?:[a-z0-9-]+\.)*hexagon-cdn\.com|(?:[a-z0-9-]+\.)*hexagon-analytics\.com)\/images\/[^?&#\x00-\x20"']+\?([^\x00-\x20#"']*))/ig) {
        my ($url, $query) = ($1, $2);
        next if $seen{$url}++;
        $requests++;
        for my $part (split /&/, $query) {
          next unless $part =~ /^t=(.*)$/s;
          my $v = $1;
          $v =~ tr/+/ /;
          $v =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
          $v = Encode::decode('UTF-8', $v, Encode::FB_DEFAULT());
          $v =~ s/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/ /g;
          $counts{$v}++;
        }
      }
    }
  }, $root);
}
if (!$found_dir) { print "  No Claude Desktop cache folders found.\n"; }
else { print "  Distinct cached Sift requests: $requests\n"; }
for my $t (sort { $counts{$b} <=> $counts{$a} || $a cmp $b } keys %counts) {
  print "  $counts{$t} x \"$t\"\n";
}
print "  [warn] Unreadable cache files: $unreadable\n" if $unreadable;
PERL
    status=$?
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$root" <<'PYTITLE'
import os, re, sys, unicodedata
from collections import Counter
from urllib.parse import unquote_to_bytes

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
root = sys.argv[1]
roots = [os.path.join(root, "Cache")]
pd = os.path.join(root, "Partitions")
if os.path.isdir(pd) and not os.path.islink(pd):
    try:
        roots += [os.path.join(pd, n, "Cache") for n in sorted(os.listdir(pd))
                  if not os.path.islink(os.path.join(pd, n))]
    except OSError:
        print("  [warn] Could not list:", pd)

rx = re.compile(rb"(?<![A-Za-z0-9_.-])(?:s-cdn\.anthropic\.com|(?:[a-z0-9-]+\.)*hexagon-cdn\.com|(?:[a-z0-9-]+\.)*hexagon-analytics\.com)/images/[^?&#\x00-\x20\"']+\?([^\x00-\x20#\"']*)", re.I)
seen, counts = set(), Counter()
unreadable = 0
found_dir = False

def walk_error(e):
    global unreadable
    unreadable += 1

for r in roots:
    if not os.path.isdir(r):
        continue
    found_dir = True
    if os.path.islink(r):
        print("  Skipping symbolic link:", r, file=sys.stderr)
        continue
    for d, dirs, files in os.walk(r, onerror=walk_error, followlinks=False):
        dirs[:] = [n for n in dirs if not os.path.islink(os.path.join(d, n))]
        for n in files:
            f = os.path.join(d, n)
            if os.path.islink(f) or not os.path.isfile(f):
                continue
            try:
                with open(f, "rb") as fh:
                    data = fh.read()
            except OSError:
                unreadable += 1
                continue
            for m in rx.finditer(data):
                if m.group(0) in seen:
                    continue
                seen.add(m.group(0))
                for part in m.group(1).split(b"&"):
                    if part.startswith(b"t="):
                        v = unquote_to_bytes(part[2:].replace(b"+", b" ")).decode("utf-8", errors="replace")
                        v = "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in v)
                        counts[v] += 1

if not found_dir:
    print("  No Claude Desktop cache folders found.")
else:
    print("  Distinct cached Sift requests:", len(seen))
for t, n in sorted(counts.items(), key=lambda x: (-x[1], x[0])):
    print(f'  {n} x "{t}"')
if unreadable:
    print("  [warn] Unreadable cache files or folders:", unreadable)
PYTITLE
    status=$?
  else
    warn "Listing titles requires Perl or Python 3."
    return 1
  fi
  info "Only titles are shown, not account IDs or page addresses. Titles may be private; don't share this output publicly."
  info "Cached entries expire, so finding nothing does not prove that nothing was sent. Nothing was changed."
  return "$status"
}

# ---------- block / unblock ----------

need_write_access() {
  if [ "$DRY_RUN" = 1 ]; then return 0; fi
  if [ ! -w "$HOSTS" ]; then
    echo "Cannot write $HOSTS. Re-run with sudo, or use --dry-run." >&2
    exit 1
  fi
}

strip_block() { # prints hosts without managed block
  awk -v b="$BEGIN_MARK" -v e="$END_MARK" '
    index($0, b) { skip=1; next }
    index($0, e) { skip=0; next }
    !skip { print }
  ' "$HOSTS"
}

flush_dns() {
  [ "$DRY_RUN" = 1 ] && { info "(dry-run) would flush DNS cache"; return; }
  if [ "$HOSTS" != "/etc/hosts" ]; then info "custom hosts file: DNS cache not flushed"; return; fi
  if [ "$OS" = "Darwin" ]; then
    dscacheutil -flushcache 2>/dev/null || true
    killall -HUP mDNSResponder 2>/dev/null || true
  else
    if command -v resolvectl >/dev/null 2>&1; then resolvectl flush-caches 2>/dev/null || true
    elif command -v systemd-resolve >/dev/null 2>&1; then systemd-resolve --flush-caches 2>/dev/null || true
    elif command -v nscd >/dev/null 2>&1; then nscd -i hosts 2>/dev/null || true
    fi
  fi
  info "DNS cache flush attempted"
}

set_cc_optout() {
  local f="$HOME/.claude/settings.json"
  if [ "$DRY_RUN" = 1 ]; then info "(dry-run) would set DISABLE_TELEMETRY=1 and DISABLE_ERROR_REPORTING=1 in $f"; return; fi
  if ! command -v python3 >/dev/null 2>&1; then warn "python3 not found; set the env vars manually"; return; fi
  mkdir -p "$HOME/.claude"
  [ -f "$f" ] && cp -p "$f" "$f.bak.claude-privacy-tool.$(date +%Y%m%d%H%M%S%N)"
  python3 - "$f" <<'PY'
import json, os, sys
p = sys.argv[1]
data = {}
if os.path.exists(p):
    with open(p) as fh:
        txt = fh.read().strip()
    data = json.loads(txt) if txt else {}
env = data.setdefault("env", {})
env["DISABLE_TELEMETRY"] = "1"
env["DISABLE_ERROR_REPORTING"] = "1"
with open(p, "w") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
print("  [ok]   wrote telemetry opt-out to", p)
PY
}

block() {
  [ -f "$HOSTS" ] || { echo "Hosts file $HOSTS not found" >&2; exit 1; }
  need_write_access
  if [ "$INCLUDE_CORE" = 1 ]; then
    warn "WARNING: --include-core blocks claude.ai and api.anthropic.com. Claude and Claude Code will stop working."
  fi
  local backup="$HOSTS.bak.claude-privacy-tool.$(date +%Y%m%d%H%M%S%N)"
  local tmp
  tmp="$(mktemp)"
  strip_block > "$tmp"
  # ensure trailing newline
  [ -s "$tmp" ] && [ -n "$(tail -c 1 "$tmp")" ] && echo >> "$tmp"
  {
    echo "$BEGIN_MARK"
    echo "# Sift / tracker domains used by Claude. Remove with: claude-privacy-tool.sh unblock"
    local d
    while IFS= read -r d; do
      echo "0.0.0.0 $d"
      echo ":: $d"
    done < <(block_list)
    echo "$END_MARK"
  } >> "$tmp"

  if [ "$DRY_RUN" = 1 ]; then
    say "(dry-run) $HOSTS would become:"
    cat "$tmp"
    rm -f "$tmp"
  else
    cp -p "$HOSTS" "$backup" || { echo "Backup failed; aborting" >&2; rm -f "$tmp"; exit 1; }
    cat "$tmp" > "$HOSTS"
    rm -f "$tmp"
    ok "hosts updated; backup at $backup"
    flush_dns
  fi
  [ "$CC_OPTOUT" = 1 ] && set_cc_optout
  info "Note: blocking Sift may affect sign-up, sign-in or payment fraud checks. Blocking does not delete data already sent."
}

unblock() {
  [ -f "$HOSTS" ] || { echo "Hosts file $HOSTS not found" >&2; exit 1; }
  if ! grep -qF "$BEGIN_MARK" "$HOSTS"; then info "no managed block in $HOSTS; nothing to do"; return; fi
  need_write_access
  local tmp
  tmp="$(mktemp)"
  strip_block > "$tmp"
  if [ "$DRY_RUN" = 1 ]; then
    say "(dry-run) $HOSTS would become:"
    cat "$tmp"
    rm -f "$tmp"
    return
  fi
  local backup="$HOSTS.bak.claude-privacy-tool.$(date +%Y%m%d%H%M%S%N)"
  cp -p "$HOSTS" "$backup" || { echo "Backup failed; aborting" >&2; rm -f "$tmp"; exit 1; }
  cat "$tmp" > "$HOSTS"
  rm -f "$tmp"
  ok "managed block removed; backup at $backup"
  flush_dns
}

export_list() {
  local d
  while IFS= read -r d; do
    case "$FORMAT" in
      pihole|nextdns) echo "$d" ;;
      adguard) echo "||$d^" ;;
      hosts) echo "0.0.0.0 $d" ;;
      *) echo "Unknown format: $FORMAT" >&2; exit 2 ;;
    esac
  done < <(block_list)
}

case "$MODE" in
  scan) scan ;;
  titles) titles ;;
  block) block ;;
  unblock) unblock ;;
  export) export_list ;;
  help) usage ;;
  *) usage; exit 2 ;;
esac
