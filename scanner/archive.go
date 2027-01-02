package main

import (
	"archive/zip"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var runName = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9]+$`)
var reportNames = []string{"evidence.json", "report-en.md", "report-es.md", "timeline.csv", "source-hashes.txt"}
var corrupt = errors.New("Invalid or changed report / Informe inválido o modificado")

func history(root string) ([]string, error) {
	ids := []string{}
	entries, e := os.ReadDir(root)
	if os.IsNotExist(e) {
		return ids, nil
	}
	if e != nil || !direct(root) {
		return nil, corrupt
	}
	for _, f := range entries {
		if runName.MatchString(f.Name()) {
			if !f.IsDir() {
				return nil, corrupt
			}
			ids = append(ids, f.Name())
		}
	}
	slices.Reverse(ids)
	return ids, nil
}

// Never archive arbitrary neighbors, symlinks, or files omitted from the manifest.
func verified(root, id string, visit func(string, []byte) error) error {
	if !runName.MatchString(id) {
		return corrupt
	}
	dir := filepath.Join(root, id)
	if !direct(dir) {
		return corrupt
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer r.Close()
	read := func(n string) ([]byte, error) {
		st, e := r.Lstat(n)
		if e != nil || !st.Mode().IsRegular() || st.Size() > 128<<20 {
			return nil, corrupt
		}
		f, e := r.Open(n)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, st.Size()+1))
		if e != nil || int64(len(b)) != st.Size() || !stable(st, filepath.Join(dir, n)) {
			return nil, corrupt
		}
		return b, nil
	}
	manifest, e := read("SHA256SUMS")
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(manifest), "\n"), "\n") {
		hash, n, ok := strings.Cut(line, "  ")
		if !ok || !slices.Contains(reportNames, n) || seen[n] {
			return corrupt
		}
		b, e := read(n)
		if e != nil || digest(b) != hash {
			return corrupt
		}
		seen[n] = true
		if e = visit(n, b); e != nil {
			return e
		}
	}
	if !seen["evidence.json"] || !(seen["report-en.md"] || seen["report-es.md"]) || seen["timeline.csv"] != seen["source-hashes.txt"] {
		return corrupt
	}
	for _, n := range reportNames {
		if !seen[n] {
			if _, e := r.Lstat(n); !os.IsNotExist(e) {
				return corrupt
			}
		}
	}
	return visit("SHA256SUMS", manifest)
}

func exportRuns(root, dest string, ids []string) (string, error) {
	if len(ids) == 0 {
		return "", errors.New("No reports / Sin informes")
	}
	if !filepath.IsAbs(dest) || !direct(dest) {
		return "", errors.New("Check Downloads / Revisa Descargas")
	}
	name := filepath.Join(dest, "De-Claude-Vaccum-"+time.Now().UTC().Format("20060102-150405")+"-"+rand.Text()[:8]+".zip")
	f, e := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	success := false
	defer func() {
		f.Close()
		if !success {
			os.Remove(name)
		}
	}()
	z := zip.NewWriter(f)
	hashes := map[string]string{}
	for _, id := range ids {
		e = verified(root, id, func(n string, b []byte) error {
			key := id + "/" + n
			w, e := z.Create(key)
			if e != nil {
				return e
			}
			hashes[key] = digest(b)
			_, e = w.Write(b)
			return e
		})
		if e != nil {
			return "", fmt.Errorf("%s · %w", id, e)
		}
	}
	if z.Close() != nil || f.Sync() != nil || f.Close() != nil {
		return "", corrupt
	}
	reader, e := zip.OpenReader(name)
	if e != nil {
		return "", e
	}
	defer reader.Close()
	for _, file := range reader.File {
		rc, e := file.Open()
		if e != nil {
			return "", e
		}
		b, e := io.ReadAll(io.LimitReader(rc, (128<<20)+1))
		rc.Close()
		if e != nil || digest(b) != hashes[file.Name] {
			return "", corrupt
		}
		delete(hashes, file.Name)
	}
	if len(hashes) != 0 {
		return "", corrupt
	}
	success = true
	return name, nil
}
