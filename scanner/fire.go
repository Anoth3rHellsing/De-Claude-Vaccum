package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const endpoints = "s-cdn.anthropic.com b-0.hexagon-cdn.com hexagon-cdn.com hexagon-analytics.com api3.siftscience.com cdn.sift.com api.anthropic.com claude.ai www.claude.ai claude.com anthropic.com"
const claudePFN = "AnthropicPBC.Claude_fnn82j28hfe8t"
const packageQuery = `Get-AppxPackage -Name AnthropicPBC.Claude | Where-Object PackageFamilyName -eq '` + claudePFN + `'`
const wingetID = "Anthropic.ClaudeCode"
const wingetExe = `$app=Get-AppxPackage -Name Microsoft.DesktopAppInstaller | Where-Object PackageFamilyName -eq 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe'
$cli=Join-Path $app.InstallLocation 'winget.exe'
if(!(Test-Path -LiteralPath $cli)){throw 'WinGet unavailable'}
`
const legacyCheck = `$u=Join-Path $env:LOCALAPPDATA 'AnthropicClaude\Update.exe'
$s=Get-AuthenticodeSignature -LiteralPath $u
if($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch '(?:^|, )O="?Anthropic(?: PBC|,? Inc\.?)?"?(?:,|$)'){throw 'Publisher'}
`

func ps(script string) (string, error) {
	p := filepath.Join(os.Getenv("SystemRoot"), "System32/WindowsPowerShell/v1.0/powershell.exe")
	if runtime.GOOS != "windows" || !filepath.IsAbs(p) {
		return "", invalid
	}
	b, e := exec.Command(p, "-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);`+script).Output()
	return strings.TrimSpace(string(b)), e
}
func downloads(home string) string {
	if runtime.GOOS == "windows" {
		p, e := ps(`[Environment]::ExpandEnvironmentVariables((Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders').'{374DE290-123F-4565-9164-39C4925E467B}')`)
		if e == nil && filepath.IsAbs(p) && !strings.HasPrefix(p, `\\`) {
			return p
		}
		return ""
	}
	return filepath.Join(home, "Downloads")
}

type target struct {
	Kind, Path string
	info       os.FileInfo
}
type plan struct {
	Items                []target
	Warnings             []string
	Token                string
	Backup, Block, Purge bool
	expires              time.Time
}

func (p *plan) add(base string, names ...string) {
	if !filepath.IsAbs(base) {
		return
	}
	for _, name := range names {
		path := filepath.Join(base, name)
		st, e := os.Lstat(path)
		if os.IsNotExist(e) {
			continue
		}
		nativeLink := false
		if e == nil && name == ".local/bin/claude" && st.Mode()&os.ModeSymlink != 0 {
			real, e := filepath.EvalSymlinks(path)
			nativeLink = e == nil && strings.HasPrefix(real, filepath.Join(base, ".local/share/claude/versions")+string(os.PathSeparator)) && direct(filepath.Dir(path))
		}
		if e != nil || (!nativeLink && (!direct(path) || !(st.IsDir() || st.Mode().IsRegular()))) {
			p.Warnings = append(p.Warnings, path)
			continue
		}
		p.Items = append(p.Items, target{"Quarantine", path, st})
	}
}
func inventory(home string, backup, block bool) (plan, error) {
	p := plan{Backup: backup, Block: block, Token: rand.Text(), expires: time.Now().Add(5 * time.Minute)}
	p.add(home, ".claude", ".claude.json", ".claude.json.backup", ".claude.json.bak", ".claude.json.tmp", ".local/bin/claude", ".local/bin/claude.exe", ".local/share/claude", ".cache/claude", ".local/state/claude")
	if runtime.GOOS == "windows" {
		local, roam := os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")
		p.add(local, "Claude", "Claude-Data", "Claude-3p", "Claude Duet", "Claude Code")
		p.add(roam, "Claude", "Claude-3p", "Claude Duet", "Claude Code")
		npm := filepath.Join(roam, "npm")
		if _, e := os.Stat(filepath.Join(npm, "node_modules/@anthropic-ai/claude-code/package.json")); e == nil {
			p.add(npm, "node_modules/@anthropic-ai/claude-code", "claude", "claude.cmd", "claude.ps1")
		}
		pkg, e := ps(`@(` + packageQuery + `).Count`)
		if e != nil {
			return p, errors.New("MSIX inventory failed / Error de inventario MSIX")
		}
		if pkg != "0" {
			p.Items = append(p.Items, target{"Uninstall", claudePFN, nil})
		}
		u := filepath.Join(local, "AnthropicClaude/Update.exe")
		if _, e := os.Stat(u); e == nil {
			if _, e := ps(legacyCheck); e == nil && direct(u) {
				st, _ := os.Lstat(u)
				p.Items = append(p.Items, target{"Uninstall", u, st})
			} else {
				p.Warnings = append(p.Warnings, u)
			}
		}
		if _, e := os.Lstat(filepath.Join(local, "Microsoft/WinGet/Links/claude.exe")); e == nil {
			if _, e := ps(wingetExe + `$found=@(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object PSChildName -eq 'Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe');if($found.Count -ne 1){exit 1}`); e == nil {
				p.Items = append(p.Items, target{"Uninstall", wingetID, nil})
			} else {
				p.Warnings = append(p.Warnings, wingetID)
			}
		}
		for _, path := range []string{filepath.Join(local, "Programs/Claude"), filepath.Join(os.Getenv("ProgramFiles"), "Claude"), filepath.Join(local, "Programs/Claude Duet"), filepath.Join(os.Getenv("ProgramFiles"), "Claude Duet")} {
			if _, e := os.Lstat(path); e == nil {
				p.Warnings = append(p.Warnings, path)
			}
		}
	} else if runtime.GOOS == "darwin" {
		p.add("/Applications", "Claude.app", "Claude Duet.app", "Claude Code.app")
		p.add(home, "Applications/Claude.app", "Applications/Claude Duet.app", "Applications/Claude Code.app", "Library/Application Support/Claude", "Library/Application Support/Claude-Data", "Library/Application Support/Claude Duet", "Library/Logs/Claude", "Library/Caches/com.anthropic.claudefordesktop", "Library/Preferences/com.anthropic.claudefordesktop.plist")
	} else {
		return p, invalid
	}
	return p, nil
}

func unchanged(a, b plan) bool {
	if len(a.Items) != len(b.Items) {
		return false
	}
	for i, t := range a.Items {
		u := b.Items[i]
		if t.Path != u.Path || t.Kind != u.Kind || (t.info == nil) != (u.info == nil) || t.info != nil && !os.SameFile(t.info, u.info) {
			return false
		}
	}
	return true
}
func closed() bool {
	if runtime.GOOS == "windows" {
		n, e := ps(`@(Get-Process | Where-Object ProcessName -in 'Claude','Claude Desktop','Claude Duet','Claude Code','claude-code').Count`)
		return e == nil && n == "0"
	}
	e := exec.Command("/usr/bin/pgrep", "-ix", "Claude|Claude Duet|Claude Code|claude-code").Run()
	var x *exec.ExitError
	return errors.As(e, &x) && x.ExitCode() == 1
}
func confirm(undo, purge bool) bool {
	msg := "Uninstall listed Claude apps and quarantine local data? / Desinstalar apps indicadas y aislar datos locales?"
	if purge {
		msg = "Permanently DELETE listed local files including sessions, settings and history, and uninstall apps? This cannot be undone. / BORRAR definitivamente archivos indicados, sesiones, ajustes e historial y desinstalar apps? Es irreversible."
	}
	if undo {
		msg = "Remove DCV firewall rules? / Quitar reglas DCV del firewall?"
	}
	if runtime.GOOS == "windows" {
		_, e := ps(`Add-Type -AssemblyName PresentationFramework; if([System.Windows.MessageBox]::Show('` + msg + `','De-Claude-Vaccum','YesNo','Warning','No') -ne 'Yes'){exit 1}`)
		return e == nil
	}
	return exec.Command("/usr/bin/osascript", "-e", `display dialog "`+msg+`" buttons {"Cancel","OK"} default button "Cancel" cancel button "Cancel" with icon caution`).Run() == nil
}

func quarantine(home string, items []target) (string, error) {
	dir, e := os.MkdirTemp(home, "DCV-Recovery-")
	if e != nil {
		return "", e
	}
	var index strings.Builder
	for i, t := range items {
		if t.Kind == "Quarantine" {
			fmt.Fprintf(&index, "%03d\t%s\n", i, t.Path)
		}
	}
	if e = os.WriteFile(filepath.Join(dir, "restore.tsv"), []byte(index.String()), 0600); e != nil {
		return dir, e
	}
	for i, t := range items {
		if t.Kind != "Quarantine" {
			continue
		}
		st, e := os.Lstat(t.Path)
		if e != nil || !os.SameFile(st, t.info) || !direct(filepath.Dir(t.Path)) {
			return dir, corrupt
		}
		if e = os.Rename(t.Path, filepath.Join(dir, fmt.Sprintf("%03d", i))); e != nil {
			return dir, e
		}
	}
	return dir, nil
}

func removeApps(items []target) error {
	for _, t := range items {
		if t.Kind != "Uninstall" {
			continue
		}
		var e error
		if t.Path == wingetID {
			_, e = ps(wingetExe + `& $cli uninstall --id Anthropic.ClaudeCode --exact --source winget --disable-interactivity --silent; if($LASTEXITCODE){exit 1}`)
		} else if t.Path == claudePFN {
			_, e = ps(`$p=@(` + packageQuery + `); if($p.Count -ne 1){throw 'Package changed'};$p | Remove-AppxPackage; if(@(` + packageQuery + `).Count){throw 'Still installed'}`)
		} else {
			_, e = ps(legacyCheck + `$p=Start-Process -FilePath $u -ArgumentList '--uninstall','-s' -Wait -PassThru; if($p.ExitCode){exit 1}`)
		}
		if e != nil {
			return fmt.Errorf("Uninstall failed / Fallo de desinstalación · %s", t.Path)
		}
	}
	return nil
}

// Delete only numbered items moved by this operation, through a rooted handle.
// A partial failure retains the recovery index. Never traverse a link target.
func purgeItems(dir string, items []target) error {
	if !direct(dir) || !strings.HasPrefix(filepath.Base(dir), "DCV-Recovery-") {
		return invalid
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer r.Close()
	for i, t := range items {
		if t.Kind != "Quarantine" {
			continue
		}
		n := fmt.Sprintf("%03d", i)
		st, e := r.Lstat(n)
		if e != nil || !os.SameFile(st, t.info) {
			return corrupt
		}
		if e = r.RemoveAll(n); e != nil {
			return e
		}
	}
	if e = r.Remove("restore.tsv"); e != nil {
		return e
	}
	if e = r.Close(); e != nil {
		return e
	}
	return os.Remove(dir)
}
