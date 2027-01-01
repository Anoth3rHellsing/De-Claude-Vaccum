package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// payload is filled at build time with the conductor and the original toolkit script.
//
//go:embed payload/*
var payload embed.FS

func main() {
	code := run()
	os.Exit(code)
}

func run() int {
	if runtime.GOOS == "darwin" && !stdinIsTerminal() {
		if relaunchInTerminal() {
			return 0
		}
	}

	tmp, err := os.MkdirTemp("", "declaude-scan-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "No se pudo crear carpeta temporal: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmp)

	if err := extractPayload(tmp); err != nil {
		fmt.Fprintf(os.Stderr, "No se pudieron extraer los scripts empaquetados: %v\n", err)
		return 1
	}

	reportRoot := defaultReportRoot()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		conductor := filepath.Join(tmp, "scan-windows.ps1")
		toolkit := filepath.Join(tmp, "claude-privacy-tool.ps1")
		cmd = exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", conductor, "-ToolkitScript", toolkit, "-ReportRoot", reportRoot)
	default:
		conductor := filepath.Join(tmp, "scan-macos.sh")
		toolkit := filepath.Join(tmp, "claude-privacy-tool.sh")
		_ = os.Chmod(conductor, 0755)
		_ = os.Chmod(toolkit, 0755)
		cmd = exec.Command("bash", conductor, toolkit, reportRoot)
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	cmd.Dir = tmp
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "Fallo al ejecutar el escaneo: %v\n", err)
		return 1
	}
	return 0
}

func extractPayload(dest string) error {
	return fs.WalkDir(payload, "payload", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := payload.ReadFile(path)
		if err != nil {
			return err
		}
		name := filepath.Base(path)
		out := filepath.Join(dest, name)
		mode := fs.FileMode(0644)
		if filepath.Ext(name) == ".sh" {
			mode = 0755
		}
		return os.WriteFile(out, data, mode)
	})
}

func defaultReportRoot() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "scan-report"
	}
	return filepath.Join(home, "scan-report")
}

func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func relaunchInTerminal() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	exe, _ = filepath.Abs(exe)
	script := fmt.Sprintf(`tell application "Terminal"
activate
do script "chmod +x %s; %s; echo; echo Pulse Enter para cerrar; read"
end tell`, shellQuote(exe), shellQuote(exe))
	cmd := exec.Command("osascript", "-e", script)
	return cmd.Run() == nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}
