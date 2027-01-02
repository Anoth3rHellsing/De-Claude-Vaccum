package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const release = "1.4.0"

var validVersion = regexp.MustCompile(`^\d{1,6}\.\d{1,6}\.\d{1,6}(\.\d{1,6})?$`)

func normalize(v string) string {
	if !validVersion.MatchString(v) {
		return "?"
	}
	if strings.Count(v, ".") == 3 {
		return strings.TrimSuffix(v, ".0")
	}
	return v
}

var known = regexp.MustCompile(`^(19\.(28495|56994)\.\d+|19\.39161\.[0-7]|20\.3155\.[01])$`)

type bundle struct {
	Source, Version, RawVersion string
	Listed                      bool
	Files                       []artifact
}
type artifact struct {
	Name, SHA256, ModifiedUTC string
	Size                      int64
	Markers                   map[string]int
}
type result struct {
	Extended                          *detail
	Tool, Platform, UTC               string
	Bundles                           []bundle
	Roots, Files, CacheFiles, Skipped int
	State                             map[string]int
}

func (r *result) issue(err error) {
	if !errors.Is(err, fs.ErrNotExist) {
		r.Skipped++
	}
}
func (r *result) metadata(root string) {
	if _, err := os.Lstat(root); err != nil {
		r.issue(err)
		return
	}
	r.Roots++
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			r.Skipped++
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			r.Skipped++
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		r.Files++
		if strings.Contains(strings.ToLower(filepath.ToSlash(path)), "/cache/") {
			r.CacheFiles++
		}
		n := strings.ToLower(d.Name())
		if strings.HasPrefix(n, "umber-finch") {
			switch n {
			case "umber-finch.json", "umber-finch-2.json", "umber-finch-3.json":
				r.State[n]++
			default:
				r.State["umber-finch*"]++
			}
		}
		return nil
	})
	if err != nil {
		r.Skipped++
	}
}
func (r *result) packages(root string) {
	ds, e := os.ReadDir(root)
	if e != nil {
		r.issue(e)
		return
	}
	for _, d := range ds {
		n := strings.ToLower(d.Name())
		if strings.HasPrefix(n, "anthropicpbc.claude_") || strings.HasPrefix(n, "claude_") {
			for _, sub := range []string{"LocalCache/Roaming/Claude", "LocalCache/Local/Claude", "LocalCache/Local/Claude-Data"} {
				r.metadata(filepath.Join(root, d.Name(), sub))
			}
		}
	}
}

type entry struct {
	Files     map[string]*entry
	Offset    string
	Size      int64
	Unpacked  bool
	Integrity struct{ Algorithm, Hash string }
}

func packed(data []byte) (*artifact, error) {
	invalid := errors.New("invalid or unsupported ASAR")
	if len(data) < 16 {
		return nil, invalid
	}
	word := func(i int) int { return int(binary.LittleEndian.Uint32(data[i:])) }
	start, n := 8+word(4), word(12)
	if word(0) != 4 || start > len(data) || n > 32<<20 || 16+n > start || word(8)+12 != start {
		return nil, invalid
	}
	var root entry
	if json.Unmarshal(data[16:16+n], &root) != nil || root.Files == nil {
		return nil, invalid
	}
	var hit *artifact
	var visit func(*entry, int) error
	visit = func(dir *entry, depth int) error {
		if dir == nil || depth > 128 {
			return invalid
		}
		for name, item := range dir.Files {
			if item == nil {
				return invalid
			}
			if strings.EqualFold(name, "umber-finch.bin") {
				if hit != nil || item.Unpacked {
					return invalid
				}
				off, e := strconv.Atoi(item.Offset)
				if e != nil || off < 0 || off > len(data)-start || item.Size <= 0 || item.Size > int64(len(data)-start-off) {
					return invalid
				}
				payload := data[start+off : start+off+int(item.Size)]
				hit = &artifact{Name: "app.asar::umber-finch.bin", Size: item.Size, SHA256: digest(payload)}
				if item.Integrity.Hash != "" && (!strings.EqualFold(item.Integrity.Algorithm, "SHA256") || !strings.EqualFold(item.Integrity.Hash, hit.SHA256)) {
					return invalid
				}
			}
			if item.Files != nil {
				if err := visit(item, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	err := visit(&root, 0)
	return hit, err
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

var markers = []string{"umber-finch", "device_check_token", "cai_glistening_summit", "siftCdnHost", "siftBeaconKey", "s-cdn.anthropic.com", "browser_report", "SendBrowserReport", "event_logging/v2/batch", "sift_browser_script_kill_switch", "sentry.io", "datadog", "statsig", "intercom.io", "doubleclick.net", "googleadservices.com", "segment.io"}

func (r *result) inspect(dir, source, version string, required bool) {
	st, e := os.Lstat(dir)
	if e != nil {
		if required {
			r.Skipped++
		} else {
			r.issue(e)
		}
		return
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || (source != "MSIX" && !direct(dir)) {
		r.Skipped++
		return
	}
	b := bundle{Source: source, Version: normalize(version)}
	if validVersion.MatchString(version) {
		b.RawVersion = version
	}
	b.Listed = known.MatchString(b.Version)
	for _, name := range []string{"app.asar", "ion-dist.asar", "umber-finch.bin", "app.asar.unpacked/resources/umber-finch.bin"} {
		// WindowsApps parents can be non-enumerable even for a readable signed package.
		// Check the package-relative path instead of resolving protected ancestors.
		if source == "MSIX" && strings.HasPrefix(name, "app.asar.unpacked/") {
			safe := true
			for _, part := range []string{"app.asar.unpacked", "app.asar.unpacked/resources"} {
				st, err := os.Lstat(filepath.Join(dir, part))
				if err != nil {
					r.issue(err)
					safe = false
					break
				}
				if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
					r.Skipped++
					safe = false
					break
				}
			}
			if !safe {
				continue
			}
		}
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			if name == "app.asar" {
				r.Skipped++
			} else {
				r.issue(err)
			}
			continue
		}
		const limit = 512 << 20
		if !info.Mode().IsRegular() || (source != "MSIX" && !direct(path)) || info.Size() > limit || info.Size() == 0 {
			r.Skipped++
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			r.Skipped++
			continue
		}
		data := make([]byte, info.Size())
		_, err = io.ReadFull(f, data)
		after, se := f.Stat()
		f.Close()
		if err != nil || se != nil || !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) || after.Size() != info.Size() {
			r.Skipped++
			continue
		}
		a := artifact{Name: name, Size: info.Size(), SHA256: digest(data), ModifiedUTC: info.ModTime().UTC().Format(time.RFC3339)}
		if strings.HasSuffix(name, ".asar") {
			a.Markers = map[string]int{}
			for _, m := range markers {
				a.Markers[m] = bytes.Count(data, []byte(m))
			}
		}
		b.Files = append(b.Files, a)
		if name == "app.asar" {
			p, err := packed(data)
			if err != nil {
				r.Skipped++
			} else if p != nil {
				b.Files = append(b.Files, *p)
			}
		}
	}
	r.Bundles = append(r.Bundles, b)
}
func (r result) status() string {
	if (len(r.Bundles) == 0 && (r.Extended == nil || !r.Extended.Offline)) || r.Skipped > 0 {
		return "INCOMPLETE"
	}
	return "LIMITED"
}
func (r result) summary() string { return fmt.Sprintf("%s %s", r.UTC, r.status()) }
