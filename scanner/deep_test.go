package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang/snappy"
	sqlite "github.com/ncruces/go-sqlite3"
)

const sampleBeacon = "https://s-cdn.anthropic.com/images/demo.gif?t=PRIVATE_TITLE&ui=PRIVATE_USER&uu=PRIVATE_DEVICE&u=https%3A%2F%2Fclaude.ai%2Fchat%2FPRIVATE_CHAT"
const sampleHead = "HTTP/1.1 200 OK\x00Date: Mon, 01 Jan 2024 12:34:56 GMT\x00Content-Type: image/gif\x00"

func TestCacheAndPrivateReports(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "sqldb0")
	c, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Exec("CREATE TABLE resources(cache_key TEXT,last_used INTEGER,head BLOB,body_end INTEGER,doomed INTEGER)"); err != nil {
		t.Fatal(err)
	}
	s, _, err := c.Prepare("INSERT INTO resources VALUES (?,13348586096000000,?,42,?)")
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range []string{"1/0/" + sampleBeacon, sampleBeacon, "https://api.anthropic.com/api/event_logging/v2/batch", "https://s-cdn.anthropic.com.evil.invalid/images/f.gif?t=PRIVATE", "https://example.invalid/?u=" + sampleBeacon, sampleBeacon + "1"} {
		if s.BindText(1, k) != nil || s.BindBlob(2, []byte(sampleHead)) != nil || s.BindBool(3, i == 5) != nil || s.Exec() != nil || s.Reset() != nil {
			t.Fatal("insert")
		}
	}
	s.Close()
	c.Close()
	original, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	d := newDetail()
	d.cache(root, "desktop-001")
	d.finish()
	b, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(original, b) {
		t.Fatal("source changed")
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 1 {
		t.Fatal("unexpected sidecars")
	}
	if len(d.Events) != 1 || d.Counts["SQLite.rows"] != 5 || d.Counts["Sift.duplicates"] != 1 || d.Counts["HTTP.event_logging"] != 1 || len(d.Gaps) > 0 {
		t.Fatal(d.Counts, d.Gaps)
	}
	x := d.Events[0]
	if x.HTTPDateUTC != "2024-01-01T12:34:56Z" || x.Route != "chat" || !x.GIF || x.Status != 200 || !x.Title || !x.Address || !x.UI || !x.UU {
		t.Fatal(x)
	}
	d.Observation = &observation{Samples: 2, Claude: 1}
	r := result{Extended: d, Tool: release}
	out := t.TempDir()
	if err = save(r, out, "both"); err != nil {
		t.Fatal(err)
	}
	outputs, _ := os.ReadDir(out)
	if len(outputs) != 6 {
		t.Fatal(len(outputs))
	}
	for _, file := range outputs {
		raw, e := os.ReadFile(filepath.Join(out, file.Name()))
		if e != nil {
			t.Fatal(e)
		}
		for _, value := range []string{"PRIVATE", root, "/images/demo", digest([]byte("PRIVATE_TITLE")), digest([]byte(sampleBeacon))} {
			if bytes.Contains(raw, []byte(value)) {
				t.Fatal("leak", file.Name())
			}
		}
		if file.Name() == "SHA256SUMS" {
			for line := range strings.Lines(string(raw)) {
				pair := strings.Split(strings.TrimSpace(line), "  ")
				content, e := os.ReadFile(filepath.Join(out, pair[1]))
				if e != nil || digest(content) != pair[0] {
					t.Fatal("manifest")
				}
			}
		}
	}
	if !strings.Contains(r.report("es"), "Actividad actual") || !strings.Contains(r.report("en"), "Current activity") {
		t.Fatal("localization")
	}
}
func TestWalCommittedOnly(t *testing.T) {
	db := make([]byte, 1024)
	copy(db, "SQLite format 3\x00")
	be.PutUint16(db[16:], 512)
	w := make([]byte, 32)
	be.PutUint32(w, 0x377f0682)
	be.PutUint32(w[4:], 3007000)
	be.PutUint32(w[8:], 512)
	a, b := checkWords(w[:24], le, 0, 0)
	be.PutUint32(w[24:], a)
	be.PutUint32(w[28:], b)
	for i, commit := range []uint32{2, 0} {
		f := make([]byte, 536)
		be.PutUint32(f, 2)
		be.PutUint32(f[4:], commit)
		f[24] = byte(i + 1)
		a, b = checkWords(f[:8], le, a, b)
		a, b = checkWords(f[24:], le, a, b)
		be.PutUint32(f[16:], a)
		be.PutUint32(f[20:], b)
		w = append(w, f...)
	}
	out, n, e := replay(bytes.Clone(db), w)
	if e != nil || n != 1 || out[512] != 1 {
		t.Fatal(n, e)
	}
	w[56] ^= 1
	if _, _, e := replay(db, w); e == nil {
		t.Fatal("checksum")
	}
	for _, cut := range []int{1, 16, 35, 200} {
		if _, _, e := replay(db, w[:cut]); e == nil {
			t.Fatal("truncation", cut)
		}
	}
}
func TestSummitAndJournal(t *testing.T) {
	d := newDetail()
	key := []byte("_https://claude.ai\x00\x01cai_glistening_summit.next")
	v := []byte("\x01PRIVATE_IDENTIFIER 1700000000000.25")
	d.levelItem([]byte("_https://example.invalid\x00\x01cai_glistening_summit.next"), v, 1)
	if d.Deadline != "" {
		t.Fatal("origin")
	}
	row := make([]byte, 12)
	le.PutUint64(row, 4)
	le.PutUint32(row[8:], 1)
	row = append(row, 1, byte(len(key)))
	row = append(row, key...)
	row = append(row, byte(len(v)))
	row = append(row, v...)
	blk := make([]byte, 7)
	le.PutUint16(blk[4:], uint16(len(row)))
	blk[6] = 1
	blk = append(blk, row...)
	le.PutUint32(blk, masked(blk[6:]))
	if e := d.journal(blk); e != nil || d.Sequence != 4 || d.Counts["Summit.fractional"] != 1 || d.Deadline != "2023-11-14T22:13:20Z" {
		t.Fatal(e, d)
	}
	blk[0] ^= 1
	if d.journal(blk) == nil {
		t.Fatal("corruption")
	}
	j, _ := json.Marshal(d)
	if bytes.Contains(j, []byte("PRIVATE")) {
		t.Fatal("private ID")
	}
}
func TestCompressedTable(t *testing.T) {
	item := func(k, v []byte) []byte {
		a := append([]byte{0, byte(len(k)), byte(len(v))}, k...)
		a = append(a, v...)
		return append(a, 0, 0, 0, 0, 1, 0, 0, 0)
	}
	wrap := func(raw []byte) []byte {
		b := append(snappy.Encode(nil, raw), 1)
		return le.AppendUint32(b, masked(b))
	}
	key := le.AppendUint64([]byte("_https://claude.ai\x00\x01cai_glistening_summit.next"), 7<<8|1)
	data := wrap(item(key, []byte("\x01PRIVATE 1710000000000")))
	index := wrap(item([]byte("k"), []byte{0, byte(len(data) - 5)}))
	footer := make([]byte, 48)
	footer[2] = byte(len(data))
	footer[3] = byte(len(index) - 5)
	le.PutUint64(footer[40:], 0xdb4775248b80fb57)
	buf := append(append(data, index...), footer...)
	d := newDetail()
	if e := d.table(buf); e != nil || d.Sequence != 7 || d.Counts["Summit.fractional"] != 0 {
		t.Fatal(e, d.Sequence)
	}
	buf[0] ^= 1
	if d.table(buf) == nil {
		t.Fatal("bad crc")
	}
}
func TestProfileScopeAndGaps(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "Packages/AnthropicPBC.Claude_demo/LocalCache/Local/Unrelated/Cache/a"), []byte("unused"))
	r := result{State: map[string]int{}}
	r.packages(filepath.Join(root, "Packages"))
	if r.CacheFiles != 0 {
		t.Fatal("unrelated app")
	}
	base := filepath.Join(root, "Claude-Data/AnthropicPBC.Claude_demo")
	put(t, filepath.Join(base, "Cache/Cache_Data/sqldb0"), []byte("invalid"))
	put(t, filepath.Join(base, "Network/Network Persistent State"), []byte(`{"net":{"http_server_properties":{"servers":[{"server":"https://s-cdn.anthropic.com"}]}}}`))
	put(t, filepath.Join(base, "logs/main.log"), []byte("[umber-finch] not sent\nDatadog FAILED\n"))
	put(t, filepath.Join(base, "sentry/session.json"), nil)
	d := newDetail()
	d.desktop(root, root, root, false)
	if d.Gaps["SQLite.snapshot"] != 1 || d.Gaps["desktop.cache.unavailable"] != 1 || d.Counts["network.s-cdn.anthropic.com"] != 1 || d.Counts["log.UmberNotSent"] != 1 || d.Counts["log.DatadogFailureLines"] != 1 || d.Counts["Sentry.session"] != 1 {
		t.Fatal(d.Counts, d.Gaps)
	}
	d.checkConfig([]byte(`{"hooks":{"SessionStart":[]}}`))
	if d.Counts["config.review"] != 0 {
		t.Fatal("benign hook")
	}
	d.checkConfig([]byte(".github/setup.js"))
	if d.Counts["config.review"] != 1 {
		t.Fatal("loader")
	}
}
func TestIncompleteAndUnattributed(t *testing.T) {
	d := newDetail()
	d.record("browser-001", "https://hexagon-cdn.com/images/test.gif?t=PRIVATE", 0, nil, 0)
	d.record("desktop-001", "https://s-cdn.anthropic.com/images/test.gif?t=PRIVATE", 0, []byte("HTTP/1.1 403"), 0)
	if len(d.Events) != 1 || d.Counts["Sift.GIF200"] != 0 || d.Counts["Sift.all_fields"] != 0 {
		t.Fatal("incorrect attribution")
	}
}
