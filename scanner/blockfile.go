package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// See Chromium net/disk_cache/blockfile/{disk_format,disk_format_base,addr}.h.
// Read only entries reachable from index buckets. Never carve old/free blocks.
const (
	indexStart = 368
	blockStart = 8192
	maxEntries = 500000
	maxRead    = 512 << 20
)

var blockWidths = [...]int{0, 36, 256, 1024, 4096}

type blockHandle struct {
	f      *os.File
	info   os.FileInfo
	header []byte
}
type blockReader struct {
	root  string
	files map[int]*blockHandle
	left  int
}

var errLimit = errors.New("blockfile limit")
var errChanged = errors.New("blockfile changed")
var errFormat = errors.New("unknown blockfile version")

func (d *detail) blockGap(err error) {
	k := "invalid"
	switch {
	case errors.Is(err, errLimit):
		k = "limit"
	case errors.Is(err, errChanged):
		k = "changed"
	case errors.Is(err, errFormat):
		k = "version"
	case os.IsPermission(err):
		k = "denied"
	case os.IsNotExist(err):
		k = "missing"
	case !errors.Is(err, invalid) && !errors.Is(err, io.EOF):
		k = "read"
	}
	d.Gaps["blockfile."+k]++
}
func openBlock(path string) (*blockHandle, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || !direct(path) {
		return nil, invalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !os.SameFile(info, st) {
		f.Close()
		return nil, errChanged
	}
	return &blockHandle{f: f, info: st}, nil
}
func (br *blockReader) region(a uint32, n int) ([]byte, error) {
	if a>>31 == 0 || n < 0 || n > 1<<20 {
		return nil, invalid
	}
	kind := (a >> 28) & 7
	if kind >= uint32(len(blockWidths)) {
		return nil, invalid
	}
	var h *blockHandle
	var offset int64
	if kind == 0 {
		if n == 0 {
			return nil, invalid
		}
		name := fmt.Sprintf("f_%06x", a&0x0fffffff)
		var err error
		h, err = openBlock(filepath.Join(br.root, name))
		if err != nil {
			return nil, err
		}
		defer h.f.Close()
	} else {
		if a&0x0c000000 != 0 {
			return nil, invalid
		}
		id := int(a >> 16 & 255)
		start := int(a & 65535)
		count := int(a>>24&3) + 1
		width := blockWidths[kind]
		if n == 0 {
			n = width * count
		}
		if n > width*count || start+count > (blockStart-80)*8 {
			return nil, invalid
		}
		h = br.files[id]
		if h == nil {
			var err error
			h, err = openBlock(filepath.Join(br.root, fmt.Sprintf("data_%d", id)))
			if err != nil {
				return nil, err
			}
			hdr := make([]byte, blockStart)
			if _, err = h.f.ReadAt(hdr, 0); err != nil {
				h.f.Close()
				return nil, err
			}
			if le.Uint32(hdr) != 0xc104cac3 || le.Uint32(hdr[4:]) != 0x20000 || int(le.Uint16(hdr[8:])) != id {
				h.f.Close()
				return nil, invalid
			}
			h.header = hdr
			br.files[id] = h
		}
		if int(le.Uint32(h.header[12:])) != width || int(le.Uint32(h.header[20:])) < start+count {
			return nil, invalid
		}
		if le.Uint32(h.header[56:]) != 0 {
			return nil, errChanged
		}
		for i := start; i < start+count; i++ {
			if h.header[80+i/8]&(1<<uint(i%8)) == 0 {
				return nil, invalid
			}
		}
		offset = int64(blockStart + start*width)
	}
	if int64(n)+offset > h.info.Size() {
		return nil, invalid
	}
	br.left -= n
	if br.left < 0 {
		return nil, errLimit
	}
	b := make([]byte, n)
	if _, err := h.f.ReadAt(b, offset); err != nil {
		return nil, err
	}
	if kind == 0 && !stable(h.info, h.f.Name()) {
		return nil, errChanged
	}
	return b, nil
}
func (br *blockReader) key(entry []byte) (string, error) {
	n := int(le.Uint32(entry[32:]))
	addr := le.Uint32(entry[36:])
	if n == 0 || n >= 1<<20 {
		return "", invalid
	}
	data := entry[96:]
	if addr != 0 {
		if n <= 927 || addr>>28 == 9 {
			return "", invalid
		}
		var e error
		data, e = br.region(addr, n+1)
		if e != nil {
			return "", e
		}
	}
	if n >= len(data) || data[n] != 0 || bytes.IndexByte(data[:n], 0) >= 0 {
		return "", invalid
	}
	return string(data[:n]), nil
}
func (br *blockReader) entry(d *detail, tag string, addr uint32, b []byte) error {
	key, e := br.key(b)
	if e != nil {
		return e
	}
	d.Counts["blockfile.rows"]++
	// Do not access response streams for unrelated sites.
	u := cacheURL(key)
	if u == nil {
		return nil
	}
	d.Counts["blockfile.https"]++
	host := strings.ToLower(u.Hostname())
	if !candidate(host, strings.HasPrefix(tag, "browser")) {
		return nil
	}
	size := int(le.Uint32(b[40:]))
	body := int(int32(le.Uint32(b[44:])))
	haddr := le.Uint32(b[56:])
	if size > 1<<20 || body < 0 || haddr>>28 == 9 {
		return invalid
	}
	var head []byte
	if size > 0 {
		head, e = br.region(haddr, size)
		if e != nil {
			return e
		}
	} else {
		d.Gaps["blockfile.noHeaders"]++
	}
	var last int64
	rank := le.Uint32(b[8:])
	if rank>>28 == 9 {
		r, err := br.region(rank, 36)
		if err != nil {
			d.blockGap(err)
		} else if le.Uint32(r[24:]) != addr || le.Uint32(r[28:]) != 0 {
			d.Gaps["blockfile.ranking"]++
		} else {
			last = int64(le.Uint64(r))
		}
	} else {
		d.Gaps["blockfile.ranking"]++
	}
	if size > 0 && !statusLine.Match(head) {
		d.Gaps["blockfile.unknownHTTP"]++
	}
	d.Counts["blockfile.candidates"]++
	d.record(tag+"-blockfile", key, last, head, body)
	return nil
}
func (d *detail) blockfile(root, tag string) {
	d.Counts["blockfile.detected"]++
	initial := d.Counts["blockfile.rows"]
	https := d.Counts["blockfile.https"]
	defer func() {
		if d.Counts["blockfile.rows"] > initial && d.Counts["blockfile.https"] == https {
			d.Gaps["blockfile.noParsedHTTPS"]++
		}
	}()
	index := filepath.Join(root, "index")
	st, e := os.Lstat(index)
	if e != nil {
		d.blockGap(e)
		return
	}
	b, e := d.read(index, tag+"-blockfile-index", indexStart+(4<<20)*4)
	if e != nil {
		d.blockGap(e)
		return
	}
	if len(b) < indexStart || le.Uint32(b) != 0xc103cac3 {
		d.blockGap(invalid)
		return
	}
	switch le.Uint32(b[4:]) {
	case 0x20000, 0x20001, 0x30000:
	default:
		d.blockGap(errFormat)
		return
	}
	buckets := int(le.Uint32(b[28:]))
	if buckets == 0 {
		buckets = 65536
	}
	if buckets&(buckets-1) != 0 || buckets > 4<<20 || len(b) < indexStart+buckets*4 {
		d.blockGap(invalid)
		return
	}
	if le.Uint32(b[32:]) != 0 {
		d.Gaps["blockfile.unclean"]++
	}
	if le.Uint32(b[4:]) == 0x30000 && le.Uint32(b[56:]) != 0 {
		d.Gaps["blockfile.corruption"]++
	}
	br := blockReader{root: root, files: map[int]*blockHandle{}, left: maxRead}
	defer func() {
		for _, h := range br.files {
			if !stable(h.info, h.f.Name()) {
				d.blockGap(errChanged)
			}
			h.f.Close()
		}
		if !stable(st, index) {
			d.blockGap(errChanged)
		}
	}()
	d.Counts["blockfile.indexes"]++
	seen := map[uint32]bool{}
	for i := 0; i < buckets; i++ {
		a := le.Uint32(b[indexStart+i*4:])
		for a != 0 {
			if len(seen) >= maxEntries || br.left < 0 {
				d.blockGap(errLimit)
				return
			}
			if seen[a] {
				d.Gaps["blockfile.cycle"]++
				break
			}
			seen[a] = true
			if a>>28 != 10 {
				d.blockGap(invalid)
				break
			}
			entry, err := br.region(a, 0)
			if err != nil {
				d.blockGap(err)
				break
			}
			if int(le.Uint32(entry))&(buckets-1) != i {
				d.Gaps["blockfile.bucket"]++
				break
			}
			if le.Uint32(entry[20:]) == 0 {
				if e := br.entry(d, tag, a, entry); e != nil {
					d.blockGap(e)
				}
			} else {
				d.Counts["blockfile.inactive"]++
			}
			a = le.Uint32(entry[4:])
		}
	}
	if len(seen) == 0 && le.Uint32(b[8:]) > 0 {
		d.Gaps["blockfile.emptyIndex"]++
	}
}

// Compare resolved parents even when the output directory doesn't exist yet.
func separateOutput(input, out string) bool {
	root, err := filepath.Abs(input)
	if err != nil {
		return false
	}
	if real, e := filepath.EvalSymlinks(root); e == nil {
		root = real
	}
	dir, err := filepath.Abs(out)
	if err != nil {
		return false
	}
	for {
		if real, e := filepath.EvalSymlinks(dir); e == nil {
			dir = real
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
	rel, e := filepath.Rel(root, dir)
	return e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
