#!/usr/bin/env bash
# Construye los ejecutables de escaneo. No modifica los scripts originales del toolkit.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LAUNCHER="$ROOT/packaging/launcher"
PAYLOAD="$LAUNCHER/payload"
DIST="$ROOT/dist"

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "Falta la herramienta: $1" >&2; exit 1; }
}

need go
need bash

mkdir -p "$DIST/windows" "$DIST/macos" "$PAYLOAD"

# Windows payload
rm -rf "$PAYLOAD"
mkdir -p "$PAYLOAD"
cp "$ROOT/packaging/windows/scan-windows.ps1" "$PAYLOAD/scan-windows.ps1"
cp "$ROOT/scripts/claude-privacy-tool.ps1" "$PAYLOAD/claude-privacy-tool.ps1"

echo "Compilando Windows amd64..."
(
  cd "$LAUNCHER"
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$DIST/windows/DeClaudeVaccum-Scan.exe" .
)

# macOS payloads
rm -rf "$PAYLOAD"
mkdir -p "$PAYLOAD"
cp "$ROOT/packaging/macos/scan-macos.sh" "$PAYLOAD/scan-macos.sh"
cp "$ROOT/scripts/claude-privacy-tool.sh" "$PAYLOAD/claude-privacy-tool.sh"
chmod +x "$PAYLOAD/scan-macos.sh" "$PAYLOAD/claude-privacy-tool.sh"

echo "Compilando macOS arm64..."
(
  cd "$LAUNCHER"
  GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$DIST/macos/DeClaudeVaccum-Scan-arm64" .
)

echo "Compilando macOS amd64..."
(
  cd "$LAUNCHER"
  GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$DIST/macos/DeClaudeVaccum-Scan-amd64" .
)

# Binario universal si python3 esta disponible
python3 - "$DIST/macos/DeClaudeVaccum-Scan-arm64" "$DIST/macos/DeClaudeVaccum-Scan-amd64" "$DIST/macos/DeClaudeVaccum-Scan" <<'PY'
import struct, sys, os

def read_macho(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = struct.unpack_from(">I", data, 0)[0]
    # Accept little-endian Mach-O 64-bit
    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le not in (0xFEEDFACF, 0xCFFAEDFE) and magic not in (0xFEEDFACF, 0xCFFAEDFE):
        raise SystemExit(f"{path} no parece Mach-O 64-bit")
    # CPU type at offset 4
    endian = "<" if magic_le in (0xFEEDFACF, 0xCFFAEDFE) else ">"
    cputype = struct.unpack_from(endian + "I", data, 4)[0]
    return data, cputype

arm_path, intel_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
arm, arm_cpu = read_macho(arm_path)
intel, intel_cpu = read_macho(intel_path)

# FAT_MAGIC, nfat_arch=2, then two fat_arch records (20 bytes each), then aligned slices
# Use 2^14 alignment (16384), common for modern Mach-O
align = 14
align_size = 1 << align

def align_up(n, a):
    return (n + a - 1) & ~(a - 1)

header_size = 8 + 20 * 2
arm_off = align_up(header_size, align_size)
intel_off = align_up(arm_off + len(arm), align_size)

def fat_arch(cputype, cpusubtype, offset, size, align):
    return struct.pack(">IIIII", cputype, cpusubtype, offset, size, align)

# CPU_TYPE_ARM64 = 0x0100000C, CPU_TYPE_X86_64 = 0x01000007
out = bytearray()
out += struct.pack(">II", 0xCAFEBABE, 2)
out += fat_arch(0x0100000C, 0, arm_off, len(arm), align)
out += fat_arch(0x01000007, 3, intel_off, len(intel), align)
out += b"\x00" * (arm_off - len(out))
out += arm
out += b"\x00" * (intel_off - len(out))
out += intel

with open(out_path, "wb") as f:
    f.write(out)
os.chmod(out_path, 0o755)
print(f"Binario universal escrito en {out_path} ({len(out)} bytes)")
PY

chmod +x "$DIST/macos/DeClaudeVaccum-Scan" "$DIST/macos/DeClaudeVaccum-Scan-arm64" "$DIST/macos/DeClaudeVaccum-Scan-amd64"

echo
echo "Artefactos:"
ls -lh "$DIST/windows" "$DIST/macos"
file "$DIST/windows/DeClaudeVaccum-Scan.exe" "$DIST/macos/DeClaudeVaccum-Scan" "$DIST/macos/DeClaudeVaccum-Scan-arm64" "$DIST/macos/DeClaudeVaccum-Scan-amd64"
