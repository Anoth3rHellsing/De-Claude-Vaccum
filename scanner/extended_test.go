package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSimpleCache(t *testing.T) {
	root := t.TempDir()
	h := make([]byte, 24)
	le.PutUint64(h, 0xfcfb6d1ba7725c30)
	le.PutUint32(h[12:], uint32(len(sampleBeacon)))
	tail := make([]byte, 24)
	le.PutUint64(tail, 0xf4fa6f45970d41d8)
	le.PutUint32(tail[8:], 2)
	le.PutUint32(tail[16:], uint32(len(sampleHead)))
	data := append(h, sampleBeacon...)
	data = append(data, sampleHead...)
	data = append(data, make([]byte, 32)...)
	data = append(data, tail...)
	path := filepath.Join(root, "0000000000000000_0")
	put(t, path, data)
	d := newDetail()
	d.cache(root, "desktop-001")
	if len(d.Events) != 1 || d.Events[0].Bytes != -1 || d.Counts["Sift.GIF200"] != 1 {
		t.Fatal(d.Gaps)
	}
	put(t, path, data[:32])
	d.cache(root, "desktop-002")
	if d.Gaps["simple.cache"] != 1 {
		t.Fatal("truncated file")
	}
}
func TestChromiumVariants(t *testing.T) {
	for _, prefix := range []string{"", "0/1/", "21/300/", "1/0/_dk_https://example.invalid https://example.invalid "} {
		d := newDetail()
		d.record("desktop-001", prefix+sampleBeacon, 0, []byte(sampleHead), 42)
		if len(d.Events) != 1 {
			t.Fatal("missed valid key", prefix)
		}
	}
	d := newDetail()
	d.Counts["SQLite.rows"] = 2
	d.finish()
	if d.Gaps["cache.noParsedHTTPS"] == 0 {
		t.Fatal("unsupported keys should warn")
	}
}

func TestExcludedSources(t *testing.T) {
	d := newDetail()
	for _, k := range []string{"http://example.invalid/?u=" + sampleBeacon, "https://bad.invalid/" + sampleBeacon, "https://s-cdn.anthropic.com@other.invalid/images/a?t=PRIVATE", "https://s-cdn.anthropic.com.evil.invalid/images/a?t=PRIVATE"} {
		d.record("desktop-001", k, 0, []byte(sampleHead), 1)
	}
	if len(d.Events) != 0 {
		t.Fatal("host confusion")
	}
	if !matchServer("https://api.anthropic.com:443", "api.anthropic.com") || matchServer("https://evil.invalid/api.anthropic.com", "api.anthropic.com") {
		t.Fatal("network state")
	}
	root := t.TempDir()
	put(t, filepath.Join(root, "Default/Cache/Cache_Data/index"), []byte("legacy"))
	d.browsers(t.TempDir(), t.TempDir(), false)
	if !d.BrowserCheck || d.Gaps["browser.unavailable"] != 1 {
		t.Fatal(d.Gaps)
	}
	d.cache(filepath.Join(root, "Default/Cache/Cache_Data"), "browser-001")
	if d.Gaps["cache.unsupported"] != 1 {
		t.Fatal("unknown cache format")
	}
}
func TestStaticAndDeepSeparated(t *testing.T) {
	r := result{Tool: release}
	dir := t.TempDir()
	if err := save(r, dir, "en"); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"report-es.md", "timeline.csv", "source-hashes.txt"} {
		if _, err := os.Stat(filepath.Join(dir, file)); !os.IsNotExist(err) {
			t.Fatal(file)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "report-en.md"))
	if bytes.Contains(b, []byte("Extended local review")) {
		t.Fatal("unexpected deep scan")
	}
	d := newDetail()
	d.Gaps["cache.access"] = 1
	r.Extended = d
	r.Skipped = 1
	if r.status() != "INCOMPLETE" || !bytes.Contains([]byte(r.report("es")), []byte("cache.access")) {
		t.Fatal("gap missing")
	}
}
