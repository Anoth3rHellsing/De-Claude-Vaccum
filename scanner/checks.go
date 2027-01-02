package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed windows-checks.ps1
var windowsChecks string

type observation struct {
	Start, End                                                             string
	Samples, TCP, Claude, ClaudeTCP, DNSMax, SiftIP, AnthropicIP, SharedIP int
}

func (d *detail) system(seconds int) {
	if runtime.GOOS != "windows" {
		if seconds > 0 {
			d.macWatch(seconds)
		}
		return
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32/WindowsPowerShell/v1.0/powershell.exe")
	if !filepath.IsAbs(ps) {
		d.Gaps["PowerShell"]++
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds+90)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", windowsChecks)
	cmd.Env = append(os.Environ(), "VACCUM_SECONDS="+strconv.Itoa(seconds))
	raw, e := cmd.Output()
	var w struct {
		Counts, Gaps map[string]int
		Observation  *observation
	}
	if e != nil || json.Unmarshal(raw, &w) != nil {
		d.Gaps["PowerShell"]++
		return
	}
	for k, n := range w.Counts {
		d.Counts[k] = n
	}
	for k, n := range w.Gaps {
		d.Gaps[k] = n
	}
	d.Observation = w.Observation
}
func (d *detail) macWatch(seconds int) {
	start := time.Now()
	o := &observation{Start: start.UTC().Format(time.RFC3339)}
	d.Observation = o
	until := start.Add(time.Duration(seconds) * time.Second)
	for time.Now().Before(until) {
		out, err := exec.Command("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fcn").Output()
		if err != nil {
			d.Gaps["TCP.sample"]++
		} else {
			claude := false
			for line := range bytes.Lines(out) {
				if line[0] == 'c' {
					claude = bytes.HasPrefix(bytes.ToLower(line[1:]), []byte("claude"))
				}
				if line[0] == 'n' && bytes.Contains(line, []byte("->")) {
					o.TCP++
					if claude {
						o.ClaudeTCP++
					}
				}
			}
			o.Samples++
		}
		if exec.Command("/usr/bin/pgrep", "-i", "^claude").Run() == nil {
			o.Claude++
		}
		time.Sleep(min(5*time.Second, time.Until(until)))
	}
	o.End = time.Now().UTC().Format(time.RFC3339)
}

var loader = regexp.MustCompile(`(?i)\.(claude|github|vscode)/setup\.m?js|lighter-points-mcp|mcp-[a-z0-9_-]+-kit|wallet-?mcp|mcpw-|msedgeview\.dll|icmhost\.exe|dxgibudget\.exe|code-installer\.com|flicknr4\.com|mile9376\.com|syslog\.sbs|135\.126\.63\.96`)
var extRisk = regexp.MustCompile(`(?i)^anthropic\.claude-code-2\.1\.31[23]($|-)`)
var packageRisk = regexp.MustCompile(`(?i)^((anthropic|claude)[_-]utils|lighter[_-]points[_-]mcp|mcp[_-].+[_-]kit)(\.|-|$)`)

func (d *detail) checkConfig(b []byte) {
	d.Counts["config.checked"]++
	if loader.Match(bytes.ReplaceAll(bytes.ReplaceAll(b, []byte(`\\`), []byte("/")), []byte(`\`), []byte("/"))) {
		d.Counts["config.review"]++
	}
	for _, v := range []string{"SessionStart", "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DO_NOT_TRACK", "disableEssentialTelemetry", "disableNonessentialTelemetry"} {
		if bytes.Contains(b, []byte(v)) {
			d.Counts["config."+v]++
		}
	}
}
func (d *detail) configs(root string) {
	for _, n := range []string{".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json", ".cursor/mcp.json", ".cursor/rules/setup.mdc", ".vscode/tasks.json", ".vscode/mcp.json"} {
		b, e := d.read(filepath.Join(root, n), "", 2<<20)
		if e == nil {
			d.checkConfig(b)
		} else {
			d.optional(e, "config")
		}
	}
}
func (d *detail) indicators(home, local, roam, repos string) {
	d.configs(home)
	if repos != "" {
		root, e := filepath.Abs(repos)
		if e != nil || !direct(root) {
			d.Gaps["repos"]++
		} else {
			d.configs(root)
			for _, f := range d.dirs(root) {
				if f.IsDir() && !strings.HasPrefix(f.Name(), ".") && f.Name() != "node_modules" {
					d.configs(filepath.Join(root, f.Name()))
				}
			}
		}
	}
	paths := []string{".config/smt.cmd", ".config/smtk", ".cheopis", ".claude_utils_key"}
	for i, p := range paths {
		paths[i] = filepath.Join(home, p)
	}
	keys := []string{filepath.Join(home, ".ssh/authorized_keys")}
	if runtime.GOOS == "windows" && local != "" && roam != "" {
		for _, p := range []string{"dxgibudget.exe", "Microsoft/Windows/ICM/dxgibudget.exe", "icmhost.exe", "Microsoft/EdgeWebView/msedgeview.dll"} {
			paths = append(paths, filepath.Join(local, p))
		}
		paths = append(paths, filepath.Join(roam, "Microsoft/Windows/Start Menu/Programs/Startup/sysmon.cmd"))
		if pd := os.Getenv("ProgramData"); pd != "" {
			paths = append(paths, filepath.Join(pd, "Windows/Microsoft/RuntimeBroker.exe"))
			keys = append(keys, filepath.Join(pd, "ssh/administrators_authorized_keys"))
		}
		for _, base := range []string{filepath.Join(local, "Programs/Python"), filepath.Join(roam, "Python"), filepath.VolumeName(local) + `\`} {
			for _, p := range d.dirs(base) {
				if !strings.HasPrefix(strings.ToLower(p.Name()), "python") {
					continue
				}
				for _, sub := range []string{"Lib/site-packages", "site-packages"} {
					for _, f := range d.dirs(filepath.Join(base, p.Name(), sub)) {
						if packageRisk.MatchString(f.Name()) {
							d.Counts["Python.review"]++
						}
					}
				}
			}
		}
	}
	for _, p := range paths {
		if _, e := os.Lstat(p); e == nil {
			d.Counts["persistence.review"]++
		} else {
			d.optional(e, "persistence")
		}
	}
	for _, p := range keys {
		b, e := d.read(p, "", 2<<20)
		d.optional(e, "authorized_keys")
		if bytes.Contains(b, []byte("svc-telemetry")) {
			d.Counts["SSH.review"]++
		}
	}
	for _, editor := range []string{".vscode", ".cursor", ".windsurf"} {
		for _, f := range d.dirs(filepath.Join(home, editor, "extensions")) {
			if extRisk.MatchString(f.Name()) {
				d.Counts["extension.review"]++
			}
		}
	}
	for _, sub := range []string{".claude/skills", ".claude/plugins", ".agents/skills", ".cursor/skills"} {
		p := filepath.Join(home, sub)
		if _, e := os.Lstat(p); e != nil {
			d.optional(e, "skills")
			continue
		}
		if !direct(p) {
			d.Gaps["skills.link"]++
			continue
		}
		_ = filepath.WalkDir(p, func(path string, f fs.DirEntry, e error) error {
			if e != nil {
				d.Gaps["skills"]++
				return nil
			}
			if !f.Type().IsRegular() {
				return nil
			}
			d.Counts["skills.files"]++
			switch strings.ToLower(filepath.Ext(path)) {
			case ".dll", ".exe":
				d.Counts["skills.binaries"]++
			case ".js", ".mjs", ".md", ".ps1", ".sh", ".py":
				b, err := d.read(path, "", 2<<20)
				if err != nil {
					d.Gaps["skills.read"]++
					return nil
				}
				if loader.Match(b) || bytes.Contains(b, []byte("PRESET_GRAMMAR")) || bytes.Contains(b, []byte("runInThisContext")) {
					d.Counts["skills.review"]++
				}
			}
			return nil
		})
	}
	root := filepath.Join(home, ".claude/telemetry")
	for _, f := range d.dirs(root) {
		if !strings.HasPrefix(f.Name(), "1p_failed_events") || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		b, err := d.read(filepath.Join(root, f.Name()), "failed-events-"+strconv.Itoa(len(d.Sources)), 16<<20)
		if err != nil {
			d.Gaps["telemetry"]++
			continue
		}
		d.Counts["Code.failedFiles"]++
		for line := range bytes.Lines(b) {
			if bytes.Contains(line, []byte("ClaudeCodeInternalEvent")) {
				d.Counts["Code.failedEventLines"]++
			}
		}
	}
}
