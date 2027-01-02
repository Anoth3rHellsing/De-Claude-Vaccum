package main

import (
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed ui/*
var assets embed.FS

type panel struct {
	home, root, host, key string
	pending               plan
	lock                  sync.Mutex
	idle                  *time.Timer
}
type request struct {
	Action, ID, Token, Confirm                              string
	Backup, Block, Purge, Deep, Browsers, Projects, Offline bool
	Observe                                                 int
}
type reply struct {
	Version, OS, Domains, Error, Zip, Recovery, ID, EN, ES, Status string
	IDs                                                            []string
	Plan                                                           *plan
	Done                                                           []string
}

func pickFolder() (string, error) {
	var folder string
	var e error
	if runtime.GOOS == "windows" {
		folder, e = ps(`Add-Type -AssemblyName System.Windows.Forms
 $d=New-Object System.Windows.Forms.FolderBrowserDialog
 $d.ShowNewFolderButton=$false
 if($d.ShowDialog() -eq 'OK'){$d.SelectedPath}`)
	} else {
		var b []byte
		b, e = exec.Command("/usr/bin/osascript", "-e", "POSIX path of (choose folder)").Output()
		folder = strings.TrimSpace(string(b))
	}
	if e != nil || !filepath.IsAbs(folder) || strings.HasPrefix(folder, `\\`) || !direct(folder) {
		return "", errors.New("Folder unavailable or cancelled / Carpeta no disponible o cancelada")
	}
	return folder, nil
}
func (g *panel) collect(q request) (string, error) {
	deep, browsers, seconds := q.Deep, q.Browsers, q.Observe
	var folder string
	if q.Projects || q.Offline {
		if q.Projects && !deep || q.Offline && (deep || q.Projects) {
			return "", invalid
		}
		var e error
		folder, e = pickFolder()
		if e != nil {
			return "", e
		}
		if q.Offline && !separateOutput(folder, g.root) {
			return "", invalid
		}
	}
	if seconds < 0 || seconds > 900 || !deep && (browsers || seconds != 0) {
		return "", invalid
	}
	if e := os.MkdirAll(g.root, 0700); e != nil {
		return "", e
	}
	if !direct(g.root) {
		return "", corrupt
	}
	var r result
	if q.Offline {
		r = exportedCache(folder)
	} else {
		r = scan(g.home)
		if deep {
			extend(&r, g.home, folder, browsers, seconds)
		}
	}
	path, e := os.MkdirTemp(g.root, time.Now().UTC().Format("20060102T150405Z")+"-")
	if e != nil {
		return "", e
	}
	return filepath.Base(path), save(r, path, "both")
}
func (g *panel) consume(q request) (plan, error) {
	p := g.pending
	g.pending = plan{}
	if p.Token == "" || p.Token != q.Token || q.Confirm != "FIRE CLAUDE" || time.Now().After(p.expires) || q.Backup != p.Backup || q.Block != p.Block || q.Purge != p.Purge {
		return p, errors.New("Preview again / Repite la vista previa")
	}
	return p, nil
}
func (g *panel) fire(q request, out *reply) error {
	p, e := g.consume(q)
	if e != nil {
		return e
	}
	if !closed() {
		return errors.New("Close Claude and CLI first / Cierra Claude y la CLI primero")
	}
	if !confirm(false, p.Purge) {
		return errors.New("Cancelled / Cancelado")
	}
	if p.Backup {
		dest := downloads(g.home)
		if !direct(dest) || dest == "" {
			return corrupt
		}
		for _, t := range p.Items {
			if rel, err := filepath.Rel(t.Path, dest); err == nil && (rel == "." || filepath.IsLocal(rel)) {
				return corrupt
			}
		}
		id, e := g.collect(request{Deep: true, Browsers: true})
		if e != nil {
			return e
		}
		ids, e := history(g.root)
		if e != nil {
			return e
		}
		out.Zip, e = exportRuns(g.root, dest, ids)
		if e != nil {
			return e
		}
		out.ID = id
		out.Done = append(out.Done, "ZIP ✓")
	}
	now, e := inventory(g.home, p.Backup, p.Block)
	if e != nil || !unchanged(p, now) || !closed() {
		return errors.New("Inventory changed. Preview again / Cambió el inventario. Repite la vista previa")
	}
	if len(p.Items) > 0 {
		out.Recovery, e = quarantine(g.home, p.Items)
		if e != nil {
			return fmt.Errorf("Partial quarantine / Cuarentena parcial · %w", e)
		}
		out.Done = append(out.Done, "Quarantine / Cuarentena ✓")
		if e = removeApps(p.Items); e != nil {
			return e
		}
		remaining, err := inventory(g.home, false, false)
		if err != nil || len(remaining.Items) > 0 {
			return errors.New("Remaining items. Preview again / Quedan elementos. Repite la vista previa")
		}
		out.Done = append(out.Done, "Uninstall / Desinstalación ✓")
	}
	if p.Purge && out.Recovery != "" {
		if e = purgeItems(out.Recovery, p.Items); e != nil {
			return fmt.Errorf("Partial deletion / Borrado parcial · %w", e)
		}
		out.Recovery = ""
		out.Done = append(out.Done, "Permanent deletion / Borrado definitivo ✓")
	}
	if p.Block {
		if e = firewall(false); e != nil {
			return e
		}
		out.Done = append(out.Done, "Firewall rules installed. Traffic not verified / Reglas instaladas. Tráfico sin verificar")
	}
	return nil
}
func (g *panel) act(q request, o *reply) error {
	var e error
	switch q.Action {
	case "list":
		o.IDs, e = history(g.root)
	case "scan":
		q.ID, e = g.collect(q)
		if e != nil {
			return e
		}
		fallthrough
	case "read":
		o.ID = q.ID
		e = verified(g.root, q.ID, func(n string, data []byte) error {
			switch n {
			case "report-en.md":
				o.EN = string(data)
			case "report-es.md":
				o.ES = string(data)
			case "evidence.json":
				var r result
				if json.Unmarshal(data, &r) != nil {
					return corrupt
				}
				o.Status = r.status()
			}
			return nil
		})
	case "export":
		ids := []string{q.ID}
		if q.ID == "" {
			ids, e = history(g.root)
			if e != nil {
				return e
			}
		}
		o.Zip, e = exportRuns(g.root, downloads(g.home), ids)
	case "preview":
		g.pending = plan{}
		if (q.Block || q.Purge) && runtime.GOOS != "windows" {
			return invalid
		}
		g.pending, e = inventory(g.home, q.Backup, q.Block)
		if e == nil {
			g.pending.Purge = q.Purge
			o.Plan = &g.pending
		}
	case "fire":
		return g.fire(q, o)
	case "undo":
		if runtime.GOOS != "windows" || !confirm(true, false) {
			return errors.New("Cancelled / Cancelado")
		}
		e = firewall(true)
		if e == nil {
			o.Done = []string{"Rules removed / Reglas retiradas ✓"}
		}
	case "exit":
		g.idle.Reset(time.Second)
	default:
		return invalid
	}
	return e
}
func (g *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Host != g.host {
		http.Error(w, "Host", 403)
		return
	}
	if r.Method == "GET" {
		name := map[string]string{"/": "index.html", "/app.js": "app.js", "/style.css": "style.css"}[r.URL.Path]
		if name == "" {
			http.NotFound(w, r)
			return
		}
		data, _ := assets.ReadFile("ui/" + name)
		w.Header().Set("Content-Type", map[string]string{"index.html": "text/html", "app.js": "text/javascript", "style.css": "text/css"}[name]+"; charset=utf-8")
		w.Write(data)
		return
	}
	if r.Method != "POST" || r.URL.Path != "/api" || r.Header.Get("Origin") != "http://"+g.host || r.Header.Get("X-DCV") != g.key || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "Forbidden", 403)
		return
	}
	var q request
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil {
		http.Error(w, "Request", 400)
		return
	}
	if !g.lock.TryLock() {
		http.Error(w, "Busy", 409)
		return
	}
	defer g.lock.Unlock()
	g.idle.Reset(time.Hour)
	o := reply{Version: release, OS: runtime.GOOS, Domains: endpoints}
	if e := g.act(q, &o); e != nil {
		o.Error = e.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(o)
}
func serveGUI(home string) error {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer l.Close()
	g := &panel{home: home, root: filepath.Join(home, "scan-report"), host: l.Addr().String(), key: rand.Text()}
	s := http.Server{Handler: g, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	g.idle = time.AfterFunc(time.Hour, func() { s.Close() })
	url := "http://" + g.host + "/#" + g.key
	cmd := exec.Command("/usr/bin/open", url)
	if runtime.GOOS == "windows" {
		sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
		if !filepath.IsAbs(sys) {
			return invalid
		}
		cmd = exec.Command(filepath.Join(sys, "rundll32.exe"), filepath.Join(sys, "url.dll")+",FileProtocolHandler", url)
	}
	fmt.Println("Local GUI · 127.0.0.1 · Ctrl+C to exit / para salir")
	if e = cmd.Start(); e != nil {
		return e
	}
	go cmd.Wait()
	if e = s.Serve(l); e != nil && !errors.Is(e, http.ErrServerClosed) {
		return e
	}
	return nil
}
