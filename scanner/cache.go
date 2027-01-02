package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	sqlite "github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/vfs/memdb"
)

var invalid = errors.New("unreadable or unsupported data")
var be = binary.BigEndian

const maxDB = 640 << 20

// SQLite WAL checksums are cumulative over the header and each frame.
// Never open an on-disk profile with SQLite, even in read-only mode.
func checkWords(p []byte, order binary.ByteOrder, a, b uint32) (uint32, uint32) {
	for len(p) >= 8 {
		a += order.Uint32(p) + b
		b += order.Uint32(p[4:]) + a
		p = p[8:]
	}
	return a, b
}
func replay(db, w []byte) ([]byte, int, error) {
	if len(db) < 100 || string(db[:16]) != "SQLite format 3\x00" {
		return nil, 0, invalid
	}
	if len(w) == 0 {
		return db, 0, nil
	}
	if len(w) < 32 || be.Uint32(w[4:]) != 3007000 {
		return nil, 0, invalid
	}
	var order binary.ByteOrder = binary.LittleEndian
	switch be.Uint32(w) {
	case 0x377f0682:
	case 0x377f0683:
		order = be
	default:
		return nil, 0, invalid
	}
	page := int(be.Uint32(w[8:]))
	if page < 512 || page > 65536 || page&(page-1) != 0 || (page != 65536 && page != int(be.Uint16(db[16:]))) || (page == 65536 && be.Uint16(db[16:]) != 1) {
		return nil, 0, invalid
	}
	a, b := checkWords(w[:24], order, 0, 0)
	if a != be.Uint32(w[24:]) || b != be.Uint32(w[28:]) {
		return nil, 0, invalid
	}
	width := page + 24
	frames := w[32:]
	last, size := 0, 0
	for i := 0; i < len(frames); i += width {
		f := frames[i:]
		if len(f) < width {
			return nil, 0, invalid
		}
		if !bytes.Equal(f[8:16], w[16:24]) {
			break
		} // stale frames after a checkpoint
		a, b = checkWords(f[:8], order, a, b)
		a, b = checkWords(f[24:width], order, a, b)
		if a != be.Uint32(f[16:]) || b != be.Uint32(f[20:]) || be.Uint32(f) == 0 {
			return nil, 0, invalid
		}
		if n := int(be.Uint32(f[4:])); n != 0 {
			last = i + width
			size = n * page
		}
	}
	if last == 0 {
		return db, 0, nil
	}
	if size > maxDB || size > len(db)+last {
		return nil, 0, invalid
	}
	if size > len(db) {
		db = append(db, make([]byte, size-len(db))...)
	}
	db = db[:size]
	for i := 0; i < last; i += width {
		end := int(be.Uint32(frames[i:])) * page
		if end <= size {
			copy(db[end-page:end], frames[i+24:i+width])
		}
	}
	return db, last / width, nil
}

type event struct {
	Source, HTTPDateUTC, LastUsedUTC, Route string
	Status, Bytes                           int
	GIF, Title, Address, UI, UU             bool
}

var chromiumPrefix = regexp.MustCompile("^(?:[0-9]+/[0-9]+/)?$")
var statusLine = regexp.MustCompile(`HTTP/[0-9.]+ ([0-9]{3})\b`)
var dateHeader = regexp.MustCompile(`(?i)(?:^|[\x00\n])date:\s*([a-z0-9,: ]{20,40}GMT)`)

func domain(host, s string) bool { return host == s || strings.HasSuffix(host, "."+s) }
func chromeTime(t int64) string {
	if t < 11644473600000000 || t > 20000000000000000 {
		return ""
	}
	return time.UnixMicro(t - 11644473600000000).UTC().Format(time.RFC3339)
}
func cacheURL(key string) *url.URL {
	// Chromium cache keys may start with an isolation key. Never search the query for hosts.
	raw := key[strings.LastIndexByte(key, ' ')+1:]
	if i := strings.Index(raw, "https://"); i >= 0 && chromiumPrefix.MatchString(raw[:i]) {
		raw = raw[i:]
	} else {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return nil
	}
	return u
}

var vendorDomains = []string{"datadoghq.com", "browser-intake-datadoghq.com", "sentry.io", "statsig.com", "doubleclick.net", "googletagmanager.com", "googleadservices.com", "segment.io", "intercom.io", "facebook.net", "stripe.com", "google-analytics.com"}

func candidate(host string, browser bool) bool {
	for _, name := range []string{"anthropic.com", "claude.ai", "claude.com", "hexagon-cdn.com", "hexagon-analytics.com", "siftscience.com", "sift.com"} {
		if domain(host, name) {
			return true
		}
	}
	if !browser {
		for _, name := range vendorDomains {
			if domain(host, name) {
				return true
			}
		}
	}
	return false
}
func (d *detail) record(source, key string, last int64, head []byte, length int) {
	u := cacheURL(key)
	if u == nil {
		return
	}
	raw := u.String()
	d.Counts["cache.parsedHTTPS"]++
	host := strings.ToLower(u.Hostname())
	var status int
	if m := statusLine.FindSubmatch(head); m != nil {
		fmt.Sscanf(string(m[1]), "%d", &status)
	}
	sift := host == "s-cdn.anthropic.com" || domain(host, "hexagon-cdn.com") || domain(host, "hexagon-analytics.com") || domain(host, "siftscience.com") || domain(host, "sift.com")
	anth := domain(host, "anthropic.com") || domain(host, "claude.ai") || domain(host, "claude.com")
	if !sift {
		if anth {
			if status == 200 {
				d.Counts["Anthropic.HTTP200"]++
			}
			for _, k := range []string{"device_check_token", "event_logging", "browser_report", "glistening_summit"} {
				if strings.Contains(u.Path, k) {
					d.Counts["HTTP."+k]++
				}
			}
		} else if !strings.HasPrefix(source, "browser") {
			for _, k := range vendorDomains {
				if domain(host, k) {
					d.Counts["HTTP."+k]++
				}
			}
		}
		return
	}
	if !strings.HasPrefix(u.Path, "/images/") || u.RawQuery == "" {
		if strings.HasSuffix(u.Path, ".js") && (!strings.HasPrefix(source, "browser") || host == "s-cdn.anthropic.com") {
			d.Counts["Sift.JS"]++
			if t := chromeTime(last); t > d.ScriptLast {
				d.ScriptLast = t
			}
		}
		return
	}
	q := u.Query()
	page, _ := url.Parse(q.Get("u"))
	route := "other"
	if page != nil && domain(strings.ToLower(page.Hostname()), "claude.ai") {
		switch strings.Split(strings.TrimPrefix(page.Path, "/"), "/")[0] {
		case "new":
			route = "new"
		case "artifacts":
			route = "artifacts"
		case "chat":
			route = "chat"
		default:
			route = "claude-other"
		}
	}
	if strings.HasPrefix(source, "browser") && route == "other" && host != "s-cdn.anthropic.com" {
		return
	}
	id := digest([]byte(raw))
	if d.seen[id] {
		d.Counts["Sift.duplicates"]++
		return
	}
	d.seen[id] = true
	e := event{Source: source, LastUsedUTC: chromeTime(last), Route: route, Status: status, Bytes: length, GIF: bytes.Contains(bytes.ToLower(head), []byte("image/gif")), Title: q.Get("t") != "", Address: q.Get("u") != "", UI: q.Get("ui") != "", UU: q.Get("uu") != ""}
	if m := dateHeader.FindSubmatch(head); m != nil {
		if t, err := time.Parse(time.RFC1123, string(m[1])); err == nil {
			e.HTTPDateUTC = t.UTC().Format(time.RFC3339)
		}
	}
	if e.HTTPDateUTC != "" && e.LastUsedUTC != "" {
		a, _ := time.Parse(time.RFC3339, e.HTTPDateUTC)
		b, _ := time.Parse(time.RFC3339, e.LastUsedUTC)
		if a.Sub(b).Abs() < time.Minute {
			d.Counts["Sift.datesWithinMinute"]++
		}
	}
	if e.Bytes == 43 && e.GIF {
		d.Counts["Sift.GIF43"]++
	}
	if e.Title {
		d.titles[digest([]byte(q.Get("t")))] = true
	}
	if e.Address {
		d.addresses[digest([]byte(q.Get("u")))] = true
	}
	d.Counts["Sift.title_variants"] = len(d.titles)
	d.Counts["Sift.address_variants"] = len(d.addresses)
	if e.Status == 200 && e.GIF {
		d.Counts["Sift.GIF200"]++
	}
	if e.Title && e.Address && e.UI && e.UU {
		d.Counts["Sift.all_fields"]++
	}
	d.Events = append(d.Events, e)
}

func (d *detail) shard(p, source string) error {
	wal := p + "-wal"
	initial, e := os.Lstat(p)
	if e != nil {
		return e
	}
	before, err := os.Lstat(wal)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := d.read(p, source, maxDB)
	if err != nil {
		return err
	}
	var w []byte
	if before != nil {
		w, err = d.read(wal, source+"-wal", 128<<20)
		if err != nil {
			return err
		}
		if !stable(before, wal) {
			return invalid
		}
	} else if _, err = os.Lstat(wal); !os.IsNotExist(err) {
		return invalid
	}
	if !stable(initial, p) {
		return invalid
	}
	data, n, err := replay(data, w)
	if err != nil {
		return err
	}
	d.Counts["WAL.frames"] += n
	memdb.Create("snapshot", data)
	defer memdb.Delete("snapshot")
	c, err := sqlite.Open("file:/snapshot?vfs=memdb&mode=ro")
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.Exec("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY"); err != nil {
		return err
	}
	c.Limit(sqlite.LIMIT_LENGTH, 8<<20)
	s, _, err := c.Prepare("SELECT cache_key,last_used,head,body_end FROM resources WHERE doomed=0")
	if err != nil {
		return err
	}
	defer s.Close()
	for s.Step() {
		d.Counts["SQLite.rows"]++
		d.record(source, s.ColumnText(0), s.ColumnInt64(1), s.ColumnRawBlob(2), s.ColumnInt(3))
	}
	return s.Err()
}

var shardName = regexp.MustCompile(`^sqldb[0-9]+$`)
var simpleName = regexp.MustCompile(`^[a-f0-9]{16}_0$`)

func (d *detail) cache(root, tag string) {
	if _, e := os.Lstat(root); e == nil && !direct(root) {
		d.Gaps["cache.link"]++
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		d.optional(err, "cache.access")
		return
	}
	found := 0
	for _, f := range entries {
		if f.Name() == "data_1" || f.Name() == "data_0" {
			found++
			d.blockfile(root, tag)
			break
		}
	}
	for _, f := range entries {
		p := filepath.Join(root, f.Name())
		if shardName.MatchString(f.Name()) {
			found++
			if d.shard(p, tag+"-"+f.Name()) != nil {
				d.Gaps["SQLite.snapshot"]++
			} else {
				d.Counts["SQLite.shards"]++
			}
		} else if simpleName.MatchString(f.Name()) {
			found++
			if d.simple(p, tag) != nil {
				d.Gaps["simple.cache"]++
			}
		}
	}
	if found == 0 && len(entries) > 0 {
		d.Gaps["cache.unsupported"]++
	}
}
func (d *detail) simple(p, tag string) error {
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 48 {
		return invalid
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	var h, t [24]byte
	le := binary.LittleEndian
	if _, err = f.ReadAt(h[:], 0); err != nil || le.Uint64(h[:]) != 0xfcfb6d1ba7725c30 {
		return invalid
	}
	n := int(le.Uint32(h[12:]))
	if n > 1<<20 {
		return invalid
	}
	key := make([]byte, n)
	if _, err = f.ReadAt(key, 24); err != nil {
		return err
	}
	if _, err = f.ReadAt(t[:], st.Size()-24); err != nil || le.Uint64(t[:]) != 0xf4fa6f45970d41d8 {
		return invalid
	}
	size := int64(le.Uint32(t[16:]))
	if size > 1<<20 || size == 0 {
		return invalid
	}
	offset := st.Size() - 24 - size
	if le.Uint32(t[8:])&2 != 0 {
		offset -= 32
	}
	if offset < 24+int64(n) {
		return invalid
	}
	meta := make([]byte, size)
	if _, err = f.ReadAt(meta, offset); err != nil || !stable(st, p) {
		return invalid
	}
	d.Counts["simple.rows"]++
	d.record(tag, string(key), 0, meta, -1)
	return nil
}
