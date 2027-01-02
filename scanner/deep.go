package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

type detail struct {
	Offline                 bool
	Counts, Gaps            map[string]int
	Sources                 []artifact
	Events                  []event
	Deadline, ScriptLast    string
	Sequence                uint64
	BrowserCheck            bool
	Observation             *observation
	seen, titles, addresses map[string]bool
}

func newDetail() *detail {
	return &detail{Counts: map[string]int{}, Gaps: map[string]int{}, seen: map[string]bool{}, titles: map[string]bool{}, addresses: map[string]bool{}}
}
func (d *detail) optional(err error, k string) {
	if err != nil && !os.IsNotExist(err) {
		d.Gaps[k]++
	}
}
func stable(info fs.FileInfo, p string) bool {
	now, e := os.Lstat(p)
	return e == nil && os.SameFile(info, now) && info.ModTime().Equal(now.ModTime()) && info.Size() == now.Size()
}
func direct(p string) bool {
	a, e := filepath.Abs(p)
	if e != nil {
		return false
	}
	real, e := filepath.EvalSymlinks(a)
	if runtime.GOOS == "windows" {
		return e == nil && strings.EqualFold(a, real)
	}
	return e == nil && a == real
}
func (d *detail) read(p, name string, limit int64) ([]byte, error) {
	info, e := os.Lstat(p)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > limit || !direct(p) {
		return nil, invalid
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !os.SameFile(info, st) {
		return nil, invalid
	}
	data := make([]byte, info.Size())
	if _, e = io.ReadFull(f, data); e != nil || !stable(info, p) {
		return nil, invalid
	}
	if name != "" {
		d.Sources = append(d.Sources, artifact{Name: name, Size: info.Size(), SHA256: digest(data), ModifiedUTC: info.ModTime().UTC().Format(time.RFC3339)})
	}
	return data, nil
}
func (d *detail) dirs(p string) []os.DirEntry {
	if _, e := os.Lstat(p); e != nil {
		d.optional(e, "directory")
		return nil
	}
	if !direct(p) {
		d.Gaps["link"]++
		return nil
	}
	a, e := os.ReadDir(p)
	d.optional(e, "directory")
	return a
}

var markerList = []string{"umber-finch", "umberfinch", "device_check_token", "browser_report", "cai_glistening_summit", "glistening summit", "event_logging/v2/batch", "s-cdn.anthropic.com", "hexagon-cdn", "api.anthropic.com", "datadog", "sentry", "statsig", "doubleclick", "googleadservices", "segment.io", "intercom", "crashpad", "telemetry"}

func (d *detail) signals(b []byte, area string) {
	b = bytes.ToLower(b)
	for _, k := range markerList {
		if n := bytes.Count(b, []byte(k)); n > 0 {
			d.Counts[area+"."+k] += n
		}
	}
	if area == "log" {
		for line := range bytes.Lines(b) {
			if bytes.Contains(line, []byte("datadog")) && bytes.Contains(line, []byte("failed")) {
				d.Counts["log.DatadogFailureLines"]++
			}
			if bytes.Contains(line, []byte("[umber-finch] not sent")) {
				d.Counts["log.UmberNotSent"]++
			}
		}
	}
}

var logName = regexp.MustCompile(`^(main[0-9]*|claude\.ai-web[0-9]*|chrome-native-host|coworkd|in-app-browser|remote-control|cowork_vm_node)\.log$`)

func (d *detail) logs(root, id string) {
	for _, f := range d.dirs(root) {
		if !logName.MatchString(f.Name()) {
			continue
		}
		b, e := d.read(filepath.Join(root, f.Name()), id+"-"+f.Name(), 32<<20)
		if e != nil {
			d.Gaps["logs"]++
			continue
		}
		d.Counts["logs.checked"]++
		d.signals(b, "log")
	}
}
func (d *detail) profile(dir string, visited map[string]bool) {
	if _, e := os.Lstat(dir); e != nil {
		d.optional(e, "profile")
		return
	}
	if !direct(dir) {
		d.Gaps["profile.link"]++
		return
	}
	key := filepath.Clean(dir)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	if visited[key] {
		return
	}
	visited[key] = true
	id := fmt.Sprintf("desktop-%03d", len(visited))
	d.Counts["profile.roots"]++
	d.cacheDirs(filepath.Join(dir, "Cache"), id)
	d.logs(filepath.Join(dir, "logs"), id)
	for _, name := range []string{"Network/Network Persistent State", "Network Persistent State", "config.json", "config.json.journal", "Preferences", "claude_desktop_config.json"} {
		b, e := d.read(filepath.Join(dir, name), id+"-"+filepath.Base(name), 16<<20)
		if e != nil {
			d.optional(e, "profile.files")
			continue
		}
		if strings.Contains(name, "Persistent State") {
			var state struct {
				Net struct {
					HTTP struct{ Servers []struct{ Server string } } `json:"http_server_properties"`
				}
			}
			if json.Unmarshal(b, &state) != nil {
				d.Gaps["network.state"]++
				continue
			}
			for _, s := range state.Net.HTTP.Servers {
				for _, host := range []string{"s-cdn.anthropic.com", "api.anthropic.com", "claude.ai", "hexagon-cdn.com", "hexagon-analytics.com", "siftscience.com"} {
					if matchServer(s.Server, host) {
						d.Counts["network."+host]++
					}
				}
			}
		} else {
			d.signals(b, "settings")
			d.checkConfig(b)
		}
	}
	for _, area := range []string{"sentry", "Crashpad"} {
		p := filepath.Join(dir, area)
		if _, e := os.Lstat(p); e != nil {
			d.optional(e, area)
			continue
		}
		if !direct(p) {
			d.Gaps[area]++
			continue
		}
		_ = filepath.WalkDir(p, func(_ string, f fs.DirEntry, e error) error {
			if e != nil {
				d.Gaps[area]++
				return nil
			}
			if !f.Type().IsRegular() {
				return nil
			}
			n := strings.ToLower(f.Name())
			if area == "Crashpad" && strings.HasSuffix(n, ".dmp") {
				d.Counts["Crashpad.dumps"]++
			}
			if area == "sentry" {
				for _, k := range []string{"scope", "session", "envelope", "queue"} {
					if strings.Contains(n, k) {
						d.Counts["Sentry."+k]++
					}
				}
			}
			return nil
		})
	}
	for _, base := range []string{"Local Storage/leveldb", "Session Storage"} {
		p := filepath.Join(dir, base)
		for _, f := range d.dirs(p) {
			ext := filepath.Ext(f.Name())
			if ext != ".ldb" && ext != ".log" && ext != ".sst" {
				continue
			}
			b, e := d.read(filepath.Join(p, f.Name()), fmt.Sprintf("%s-table-%04d", id, len(d.Sources)), 64<<20)
			if e == nil {
				if ext == ".log" {
					e = d.journal(b)
				} else {
					e = d.table(b)
				}
			}
			if e != nil {
				d.Gaps["LevelDB"]++
			} else {
				d.Counts["LevelDB.files"]++
			}
		}
	}
	for _, f := range d.dirs(filepath.Join(dir, "Partitions")) {
		if f.IsDir() && len(visited) >= 128 {
			d.Gaps["partitions.limit"]++
			break
		}
		if f.IsDir() {
			d.profile(filepath.Join(dir, "Partitions", f.Name()), visited)
		}
	}
}
func matchServer(s, host string) bool {
	s = strings.TrimPrefix(strings.ToLower(s), "https://")
	s = strings.SplitN(s, "/", 2)[0]
	s = strings.SplitN(s, ":", 2)[0]
	return domain(s, host)
}
func family(n string) bool {
	n = strings.ToLower(n)
	return strings.HasPrefix(n, "anthropicpbc.claude_") || strings.HasPrefix(n, "claude_")
}
func (d *detail) desktop(home, local, roam string, mac bool) {
	visited := map[string]bool{}
	add := func(p string) { d.profile(p, visited) }
	if mac {
		for _, n := range []string{"Claude", "Claude-Data"} {
			add(filepath.Join(home, "Library/Application Support", n))
		}
		d.logs(filepath.Join(home, "Library/Logs/Claude"), "mac")
	} else if local != "" && roam != "" {
		add(filepath.Join(roam, "Claude"))
		add(filepath.Join(local, "Claude"))
		add(filepath.Join(local, "Claude-Data"))
		for _, base := range []string{"Claude-Data", "Packages"} {
			for _, f := range d.dirs(filepath.Join(local, base)) {
				if !f.IsDir() || !family(f.Name()) {
					continue
				}
				p := filepath.Join(local, base, f.Name())
				if base == "Claude-Data" {
					add(p)
				} else {
					add(filepath.Join(p, "LocalCache/Roaming/Claude"))
					add(filepath.Join(p, "LocalCache/Local/Claude-Data"))
					add(filepath.Join(p, "LocalCache/Local/Claude"))
				}
			}
		}
	} else {
		d.Gaps["environment"]++
	}
	if d.Counts["SQLite.shards"]+d.Counts["simple.rows"]+d.Counts["blockfile.indexes"] == 0 {
		d.Gaps["desktop.cache.unavailable"]++
	}
}
func (d *detail) browsers(home, local string, mac bool) {
	d.BrowserCheck = true
	roots := []string{"BraveSoftware/Brave-Browser/User Data", "Google/Chrome/User Data", "Microsoft/Edge/User Data", "Chromium/User Data"}
	if mac {
		local = filepath.Join(home, "Library/Caches")
		roots = []string{"BraveSoftware/Brave-Browser", "Google/Chrome", "Microsoft Edge", "Chromium"}
	}
	if local == "" {
		d.Gaps["browser.environment"]++
		return
	}
	i := 0
	for _, root := range roots {
		for _, f := range d.dirs(filepath.Join(local, root)) {
			if f.Name() != "Default" && !strings.HasPrefix(f.Name(), "Profile ") {
				continue
			}
			i++
			p := filepath.Join(local, root, f.Name(), "Cache/Cache_Data")
			if _, e := os.Lstat(p); e == nil && !direct(p) {
				d.Gaps["browser.link"]++
				continue
			}
			d.cacheDirs(filepath.Dir(p), fmt.Sprintf("browser-%03d", i))
		}
	}
	d.Counts["browser.profiles"] = i
	if i == 0 {
		d.Gaps["browser.unavailable"]++
	}
}
func (d *detail) cacheDirs(root, id string) {
	for _, f := range d.dirs(root) {
		if f.Name() == "data_1" || f.Name() == "data_0" {
			d.cache(root, id+"-legacy")
			break
		}
	}
	d.cache(filepath.Join(root, "Cache_Data"), id)
}
func (d *detail) finish() {
	sort.SliceStable(d.Events, func(i, j int) bool { return d.Events[i].HTTPDateUTC < d.Events[j].HTTPDateUTC })
	if d.Counts["SQLite.rows"]+d.Counts["simple.rows"] > 0 && d.Counts["cache.parsedHTTPS"] == 0 {
		d.Gaps["cache.noParsedHTTPS"]++
	}
	d.Counts["Sift.images"] = len(d.Events)
}
