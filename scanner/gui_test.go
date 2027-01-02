package main

import (
	"archive/zip"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testDir(t *testing.T) string {
	t.Helper()
	path, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return path
}
func TestReportExport(t *testing.T) {
	root, downloads := testDir(t), testDir(t)
	for _, id := range []string{"20261231T121314Z-99", "20270101T121314Z-11"} {
		dir := filepath.Join(root, id)
		if os.Mkdir(dir, 0700) != nil || save(result{Tool: release, Extended: newDetail()}, dir, "both") != nil {
			t.Fatal("fixture")
		}
		os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("private"), 0600)
	}
	ids, e := history(root)
	if e != nil || len(ids) != 2 || !strings.HasPrefix(ids[0], "2027") {
		t.Fatal(ids, e)
	}
	name, e := exportRuns(root, downloads, ids)
	if e != nil {
		t.Fatal(e)
	}
	z, e := zip.OpenReader(name)
	if e != nil {
		t.Fatal(e)
	}
	if len(z.File) != 12 {
		t.Fatal("archive membership")
	}
	for _, f := range z.File {
		if strings.Contains(f.Name, "secret") {
			t.Fatal("unlisted")
		}
	}
	z.Close()
	os.WriteFile(filepath.Join(root, ids[0], "report-en.md"), []byte("altered"), 0600)
	if _, e = exportRuns(root, downloads, ids); e == nil {
		t.Fatal("corruption accepted")
	}
	if _, e = exportRuns(root, downloads, []string{"../other"}); e == nil {
		t.Fatal("traversal")
	}
	files, _ := os.ReadDir(downloads)
	if len(files) != 1 {
		t.Fatal("partial export left behind")
	}
}
func TestQuarantine(t *testing.T) {
	home := testDir(t)
	for _, n := range []string{".claude", "Claude projects", "scan-report"} {
		if e := os.Mkdir(filepath.Join(home, n), 0700); e != nil {
			t.Fatal(e)
		}
	}
	var p plan
	p.add(home, ".claude", ".claude.json")
	if len(p.Items) != 1 {
		t.Fatal(p.Items)
	}
	dir, e := quarantine(home, p.Items)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{filepath.Join(dir, "000"), filepath.Join(dir, "restore.tsv"), filepath.Join(home, "Claude projects"), filepath.Join(home, "scan-report")} {
		if _, e = os.Stat(n); e != nil {
			t.Fatal(e)
		}
	}
	os.Mkdir(filepath.Join(home, ".claude"), 0700)
	var changed plan
	changed.add(home, ".claude")
	if e := purgeItems(dir, p.Items); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatal("quarantine not removed")
	}
	if _, e := os.Stat(filepath.Join(home, ".claude")); e != nil {
		t.Fatal("replacement removed")
	}
	if unchanged(p, changed) {
		t.Fatal("replaced")
	}
	if _, e = quarantine(home, p.Items); e == nil {
		t.Fatal("replaced target moved")
	}
}
func TestSingleUse(t *testing.T) {
	p := plan{Token: "demo", Backup: true, expires: time.Now().Add(time.Minute)}
	q := request{Token: "demo", Confirm: "FIRE CLAUDE", Backup: true}
	g := panel{pending: p}
	if _, e := g.consume(q); e != nil {
		t.Fatal(e)
	}
	if _, e := g.consume(q); e == nil {
		t.Fatal("replay")
	}
	for _, bad := range []request{{Token: "demo", Confirm: q.Confirm, Backup: true, Purge: true}, {}, {Token: "demo", Confirm: q.Confirm}, {Token: "demo", Backup: true}, {Token: "demo", Backup: true, Block: true, Confirm: q.Confirm}} {
		g.pending = p
		if _, e := g.consume(bad); e == nil {
			t.Fatal("missing confirmation or changed options")
		}
	}
	p.expires = time.Now().Add(-time.Second)
	g.pending = p
	if _, e := g.consume(q); e == nil {
		t.Fatal("expired")
	}
}
func TestLoopbackAuth(t *testing.T) {
	g := panel{host: "127.0.0.1:7777", key: "secret", root: testDir(t), idle: time.AfterFunc(time.Hour, func() {})}
	defer g.idle.Stop()
	for _, bad := range []string{"Origin", "Host", "X-DCV", "Content-Type", ""} {
		r := httptest.NewRequest("POST", "http://"+g.host+"/api", strings.NewReader(`{"Action":"list"}`))
		r.Header.Set("Origin", "http://"+g.host)
		r.Header.Set("X-DCV", g.key)
		r.Header.Set("Content-Type", "application/json")
		if bad == "Host" {
			r.Host = "attacker.invalid"
		} else if bad != "" {
			r.Header.Del(bad)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if (bad == "") != (w.Code == 200) {
			t.Fatal(bad, w.Code)
		}
	}
}
func TestFirewallSimulation(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows PowerShell")
	}
	// Exercise only stubs. Never request elevation or call a firewall cmdlet.
	for _, undo := range []bool{false, true} {
		source := strings.Replace(rules(undo), `Import-Module ($PSHOME+'\Modules\NetSecurity\NetSecurity.psd1')`, "", 1)
		if strings.Contains(source, "Import-Module") {
			t.Fatal("unexpected module")
		}
		const mocks = `
 $PSModuleAutoLoadingPreference='None'
 $script:total=0
 function Get-NetFirewallRule($Name,$PolicyStore,$ErrorAction){if($PolicyStore -or $undo){@{DisplayName='De-Claude-Vaccum / '+$hostName}}}
 function Get-NetFirewallDynamicKeywordAddress($Id,$ErrorAction){if($undo){@{Keyword=$hostName}}}
 function New-NetFirewallDynamicKeywordAddress($Id,$Keyword,$AutoResolve){if(![guid]::Parse($Id) -or !$AutoResolve){throw 'invalid'}}
 function New-NetFirewallRule($Name,$DisplayName,$Direction,$Action,$Profile,$RemoteDynamicKeywordAddresses,$Enabled){if($Action -ne 'Block' -or $Direction -ne 'Outbound' -or !$RemoteDynamicKeywordAddresses){throw 'unsafe'};$script:total++}
 function Remove-NetFirewallRule($Name){$script:total++}
 function Remove-NetFirewallDynamicKeywordAddress($Id){}
 `
		code := "$undo=$false\n"
		if undo {
			code = "$undo=$true\n"
		}
		script := strings.Replace(source, " | Out-Null", "", 1)
		if _, e := ps(code + mocks + script + "\nif($script:total -ne 11){throw 'count'}"); e != nil {
			t.Fatal(e)
		}
		for _, body := range []string{rules(undo), elevation(undo), legacyCheck, wingetExe} {
			if _, e := ps("[void][scriptblock]::Create('" + strings.ReplaceAll(body, "'", "''") + "')"); e != nil {
				t.Fatal(e)
			}
		}
	}
}
