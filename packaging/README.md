# Ejecutables de escaneo completo

Estos artefactos no modifican `scripts/claude-privacy-tool.sh` ni `scripts/claude-privacy-tool.ps1`.

## Que hace cada ejecutable

Al abrirse, el ejecutable:

1. Detecta archivos e indicadores conocidos (solo lectura).
2. Escribe un reporte en `~/scan-report/<fecha-hora>/` con ruta, nombre, tipo y razon de coincidencia.
3. Invoca el script original en modo `scan` (escaneo completo de solo lectura, con busqueda de repositorios en el directorio personal).
4. Solo despues de documentar, consideraria una eliminacion. El modo `scan` del toolkit original no borra archivos, asi que no se elimina nada.

## Archivos

- Windows: `dist/windows/DeClaudeVaccum-Scan.exe`
- macOS (universal arm64 + Intel): `dist/macos/DeClaudeVaccum-Scan`

## Como se construyeron

- Capa conductora nueva: `packaging/windows/scan-windows.ps1` y `packaging/macos/scan-macos.sh`.
- Empaquetado: lanzador Go que incrusta el conductor y el script original, los extrae a una carpeta temporal y ejecuta el escaneo.
- Windows: `GOOS=windows GOARCH=amd64`.
- macOS: compilacion cruzada `GOOS=darwin` para arm64 y amd64, unidas en un binario universal.

PS2EXE clasico no puede generar el `.exe` en Linux. PS2EXE.Core si puede, pero el `.exe` autocontenido de prueba peso unos 124 MB, por encima del limite de 100 MB de GitHub. Por eso el `.exe` publicado usa el lanzador Go y el PowerShell incluido en Windows.

`shc` en este entorno Linux produce un ELF de Linux, no un Mach-O de macOS. El binario de Mac se cruzo-compilo desde Linux.

## Uso

Windows: doble clic en `DeClaudeVaccum-Scan.exe`.

macOS: en Terminal, `chmod +x DeClaudeVaccum-Scan && ./DeClaudeVaccum-Scan`. Si se abre desde Finder, el lanzador intenta abrir Terminal. Gatekeeper puede pedir permiso porque el binario no esta firmado ni notarizado.

El reporte queda en:

- Windows: `%USERPROFILE%\scan-report\<fecha-hora>\`
- macOS: `$HOME/scan-report/<fecha-hora>/`
