package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func blockData(id, width int) []byte {
	b := make([]byte, blockStart+8*width)
	le.PutUint32(b, 0xc104cac3)
	le.PutUint32(b[4:], 0x20000)
	le.PutUint16(b[8:], uint16(id))
	le.PutUint32(b[12:], uint32(width))
	le.PutUint32(b[16:], 1)
	le.PutUint32(b[20:], 8)
	b[80] = 0xff
	return b
}
func blockFixture(version uint32, padding int, externalHeader bool) map[string][]byte {
	key := "1/0/" + sampleBeacon + strings.Repeat("X", padding)
	a := uint32(0xa0010000)
	if len(key) <= 927 {
		a |= uint32((96+len(key))/256) << 24
	}
	index := make([]byte, indexStart+32)
	le.PutUint32(index, 0xc103cac3)
	le.PutUint32(index[4:], version)
	le.PutUint32(index[8:], 1)
	le.PutUint32(index[28:], 8)
	le.PutUint32(index[indexStart+12:], a)
	data := blockData(1, 256)
	e := data[blockStart:]
	r := blockData(0, 36)
	le.PutUint64(r[blockStart:], 13348586096000000)
	le.PutUint32(r[blockStart+24:], a)
	hdr := blockData(2, 1024)
	files := map[string][]byte{"index": index, "data_0": r, "data_1": data, "data_2": hdr}
	le.PutUint32(e, 3)
	le.PutUint32(e[8:], 0x90000000)
	le.PutUint32(e[32:], uint32(len(key)))
	switch {
	case len(key) >= 16384:
		le.PutUint32(e[36:], 0x800000ac)
		files["f_0000ac"] = append([]byte(key), 0)
	case len(key) > 927:
		blocks := uint32(len(key) / 4096)
		le.PutUint32(e[36:], 0xc0040000|blocks<<24)
		files["data_4"] = blockData(4, 4096)
		copy(files["data_4"][blockStart:], key)
	default:
		copy(e[96:], key)
	}
	le.PutUint32(e[44:], 42)
	// The body address does not exist. The reader must not fetch it.
	le.PutUint32(e[60:], 0x800000bb)
	if externalHeader {
		h := sampleHead + strings.Repeat("X", 17000)
		le.PutUint32(e[40:], uint32(len(h)))
		le.PutUint32(e[56:], 0x800000ab)
		files["f_0000ab"] = []byte(h)
	} else {
		le.PutUint32(e[40:], uint32(len(sampleHead)))
		le.PutUint32(e[56:], 0xb0020000)
		copy(hdr[blockStart:], sampleHead)
	}
	return files
}
func writeBlocks(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for name, b := range files {
		put(t, filepath.Join(root, name), b)
	}
}
func TestBlockfileVersionsAndPrivacy(t *testing.T) {
	for _, v := range []struct {
		name     string
		version  uint32
		pad      int
		external bool
	}{
		{"inline", 0x20000, 0, false}, {"multiblock", 0x20001, 450, false}, {"long-block", 0x30000, 5000, false}, {"long-external", 0x30000, 18000, true},
	} {
		t.Run(v.name, func(t *testing.T) {
			root := t.TempDir()
			files := blockFixture(v.version, v.pad, v.external)
			writeBlocks(t, root, files)
			d := newDetail()
			d.Offline = true
			d.blockfile(root, "browser-export")
			d.finish()
			if len(d.Gaps) != 0 || len(d.Events) != 1 || d.Counts["blockfile.rows"] != 1 {
				t.Fatal(d.Gaps, d.Counts)
			}
			x := d.Events[0]
			if x.Status != 200 || !x.GIF || !x.Title || !x.UU || x.Bytes != 42 || x.LastUsedUTC == "" || x.HTTPDateUTC != "2024-01-01T12:34:56Z" {
				t.Fatal(x)
			}
			r := result{Tool: release, Extended: d}
			out := t.TempDir()
			if err := save(r, out, "both"); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"report-en.md", "report-es.md", "timeline.csv", "source-hashes.txt", "evidence.json"} {
				b, err := os.ReadFile(filepath.Join(out, name))
				if err != nil || bytes.Contains(b, []byte("PRIVATE")) || bytes.Contains(b, []byte(root)) || bytes.Contains(b, []byte("demo.gif")) {
					t.Fatal(name, err)
				}
			}
			for name, b := range files {
				after, err := os.ReadFile(filepath.Join(root, name))
				if err != nil || !bytes.Equal(b, after) {
					t.Fatal("source changed")
				}
			}
			names, _ := os.ReadDir(root)
			if len(names) != len(files) {
				t.Fatal("side effect")
			}
		})
	}
}
func TestBlockfileIntegrity(t *testing.T) {
	for _, tc := range []struct {
		name, gap string
		mutate    func(map[string][]byte)
	}{
		{"magic", "invalid", func(f map[string][]byte) { f["index"][0] = 0 }},
		{"version", "version", func(f map[string][]byte) { f["index"][4] = 99 }},
		{"truncated", "invalid", func(f map[string][]byte) { f["index"] = f["index"][:indexStart] }},
		{"invalid-address", "invalid", func(f map[string][]byte) { f["index"][indexStart+15] = 0x70 }},
		{"block-header", "invalid", func(f map[string][]byte) { f["data_1"][12] = 1 }},
		{"allocation", "invalid", func(f map[string][]byte) { f["data_1"][80] = 0 }},
		{"size", "invalid", func(f map[string][]byte) { le.PutUint32(f["data_1"][blockStart+32:], 0xffffffff) }},
		{"bucket", "bucket", func(f map[string][]byte) { f["data_1"][blockStart] = 1 }},
		{"dangling", "missing", func(f map[string][]byte) { delete(f, "data_2") }},
		{"updating", "changed", func(f map[string][]byte) { f["data_1"][56] = 1 }},
		{"cycle", "cycle", func(f map[string][]byte) { copy(f["data_1"][blockStart+4:], f["index"][indexStart+12:indexStart+16]) }},
		{"rank", "ranking", func(f map[string][]byte) { f["data_0"][blockStart+28] = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			f := blockFixture(0x30000, 0, false)
			tc.mutate(f)
			writeBlocks(t, root, f)
			d := newDetail()
			d.blockfile(root, "browser-001")
			if d.Gaps["blockfile."+tc.gap] == 0 {
				t.Fatal(d.Gaps)
			}
			if tc.name == "rank" && (len(d.Events) != 1 || d.Events[0].LastUsedUTC != "") {
				t.Fatal("untrusted timestamp")
			}
			if tc.name != "cycle" && tc.name != "rank" && len(d.Events) != 0 {
				t.Fatal("invalid response accepted")
			}
		})
	}
}
func TestBlockfileDiscoveryAndChains(t *testing.T) {
	for _, path := range []string{"Cache", "Cache/Cache_Data"} {
		root := t.TempDir()
		f := blockFixture(0x30000, 0, false)
		first := f["data_1"][blockStart:]
		copy(first[1024:], first[:256])
		le.PutUint32(first[20:], 1)
		le.PutUint32(first[4:], 0xa0010004)
		le.PutUint32(f["data_0"][blockStart+24:], 0xa0010004)
		le.PutUint32(f["index"][8:], 2)
		writeBlocks(t, filepath.Join(root, path), f)
		d := newDetail()
		d.cacheDirs(filepath.Join(root, "Cache"), "desktop-001")
		if len(d.Events) != 1 || len(d.Gaps) > 0 || d.Counts["blockfile.inactive"] != 1 {
			t.Fatal(d.Gaps, d.Counts)
		}
	}
}
func TestBlockfileUnrelated(t *testing.T) {
	f := blockFixture(0x30000, 0, false)
	key := "https://example.invalid/PRIVATE"
	e := f["data_1"][blockStart:]
	copy(e[96:], key+"\x00")
	le.PutUint32(e[32:], uint32(len(key)))
	delete(f, "data_2")
	root := t.TempDir()
	writeBlocks(t, root, f)
	d := newDetail()
	d.blockfile(root, "browser-001")
	if len(d.Gaps) > 0 || len(d.Events) != 0 || d.Counts["blockfile.rows"] != 1 {
		t.Fatal("unrelated headers inspected")
	}
}

func TestBlockfileDestination(t *testing.T) {
	root := t.TempDir()
	if separateOutput(root, root) || separateOutput(root, filepath.Join(root, "reports", "new")) || !separateOutput(root, t.TempDir()) {
		t.Fatal("destination overlaps source")
	}
}
func TestBlockfileAccessGap(t *testing.T) {
	d := newDetail()
	d.Offline = true
	d.Counts["blockfile.detected"] = 1
	d.blockGap(os.ErrPermission)
	r := result{Extended: d, Skipped: 1}
	if r.status() != "INCOMPLETE" || !strings.Contains(r.report("en"), "Access denied") || !strings.Contains(r.report("es"), "Acceso denegado") {
		t.Fatal("missing coverage warning")
	}
}
