package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, p string, b []byte) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func archive(body string) []byte {
	pad := (len(body) + 3) &^ 3
	b := make([]byte, 16+pad)
	for i, n := range []int{4, pad + 8, pad + 4, len(body)} {
		binary.LittleEndian.PutUint32(b[4*i:], uint32(n))
	}
	copy(b[16:], body)
	return append(b, []byte("abc")...)
}
func sample(hash string) []byte {
	return archive(fmt.Sprintf(`{"files":{"resources":{"files":{"umber-finch.bin":{"size":3,"offset":"0","integrity":{"algorithm":"SHA256","hash":"%s"}}}}}}`, hash))
}
func TestVersions(t *testing.T) {
	for v, want := range map[string]bool{"19.39161.7.0": true, "19.39161.7": true, "19.39161.8.0": false, "20.3155.0.0": true, "20.3155.2": false, "19.39161.7.1": false, "broken": false} {
		if known.MatchString(normalize(v)) != want {
			t.Error(v)
		}
	}
}
func TestMSIX(t *testing.T) {
	root := t.TempDir()
	h := digest([]byte("abc"))
	put(t, filepath.Join(root, "app/resources/app.asar"), sample(h))
	put(t, filepath.Join(root, "app/resources/ion-dist.asar"), []byte("cai_glistening_summit siftCdnHost"))
	var r result
	r.msix(root, "19.39161.7.0")
	if r.status() != "LIMITED" || len(r.Bundles) != 1 {
		t.Fatal(r)
	}
	b := r.Bundles[0]
	if !b.Listed || b.Version != "19.39161.7" || b.RawVersion != "19.39161.7.0" || len(b.Files) != 3 || b.Files[1].SHA256 != h || b.Files[2].Markers["siftCdnHost"] != 1 {
		t.Error(b)
	}
}
func TestNegativeAndLoose(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "resources/app.asar"), archive(`{"files":{}}`))
	var r result
	r.msix(root, "19.39161.8.0")
	if r.status() != "LIMITED" || len(r.Bundles[0].Files) != 1 || r.Bundles[0].Listed {
		t.Fatal(r)
	}
	put(t, filepath.Join(root, "resources/umber-finch.bin"), []byte("abc"))
	r.msix(root, "19.39161.8.0")
	if len(r.Bundles[1].Files) != 2 {
		t.Fatal(r)
	}
}
func TestIncomplete(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("short"), sample("bad"), archive(`{"files":{"umber-finch.bin":{"size":9,"offset":"0"}}}`), archive(`{"files":{"umber-finch.bin":null}}`)} {
		root := t.TempDir()
		var r result
		if b != nil {
			put(t, filepath.Join(root, "app/resources/app.asar"), b)
		}
		r.msix(root, "19.39161.7.0")
		if r.status() != "INCOMPLETE" || r.Skipped == 0 {
			t.Error(r)
		}
	}
}
func TestFamiliesAndPrivacy(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"AnthropicPBC.Claude_x", "Claude_y", "Unrelated_z"} {
		put(t, filepath.Join(root, name, "LocalCache/Roaming/Claude/umber-finch.json"), []byte("PRIVATE"))
		put(t, filepath.Join(root, name, "LocalCache/Roaming/Claude/Partitions/PRIVATE/Cache/data"), []byte("PRIVATE"))
	}
	r := result{State: map[string]int{}}
	r.packages(root)
	if r.State["umber-finch.json"] != 2 || r.Files != 4 || r.CacheFiles != 2 {
		t.Fatal(r)
	}
	for _, lang := range []string{"es", "en", "both"} {
		d := t.TempDir()
		if err := save(r, d, lang); err != nil {
			t.Fatal(err)
		}
		if save(r, d, lang) == nil {
			t.Fatal("overwrite")
		}
		for _, name := range []string{"report-en.md", "report-es.md", "evidence.json", "SHA256SUMS"} {
			b, e := os.ReadFile(filepath.Join(d, name))
			if lang != "both" && strings.HasPrefix(name, "report-") && name != "report-"+lang+".md" {
				if !os.IsNotExist(e) {
					t.Fatal(name)
				}
				continue
			}
			if e != nil || strings.Contains(string(b), "PRIVATE") || strings.Contains(string(b), root) {
				t.Error(name, e)
			}
			if name == "report-es.md" && !strings.Contains(string(b), "Informe de evidencia") {
				t.Error(name)
			}
			if name == "report-en.md" && !strings.Contains(string(b), "Local evidence") {
				t.Error(name)
			}
		}
	}
}
