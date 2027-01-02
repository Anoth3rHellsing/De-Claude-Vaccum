package main

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang/snappy"
)

var le = binary.LittleEndian
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func masked(b []byte) uint32 {
	c := crc32.Checksum(b, castagnoli)
	return (c>>15 | c<<17) + 0xa282ead8
}
func take(b *[]byte) (int, error) {
	v, n := binary.Uvarint(*b)
	if n <= 0 || v > 1<<31 {
		return 0, invalid
	}
	*b = (*b)[n:]
	return int(v), nil
}
func block(table, ref []byte) ([]byte, error) {
	off, e := take(&ref)
	if e != nil {
		return nil, e
	}
	n, e := take(&ref)
	if e != nil || n > 16<<20 || off+n+5 > len(table) {
		return nil, invalid
	}
	raw := table[off : off+n+5]
	if masked(raw[:n+1]) != le.Uint32(raw[n+1:]) {
		return nil, invalid
	}
	switch raw[n] {
	case 0:
		return raw[:n], nil
	case 1:
		size, e := snappy.DecodedLen(raw[:n])
		if e != nil || size > 16<<20 {
			return nil, invalid
		}
		return snappy.Decode(nil, raw[:n])
	}
	return nil, invalid
}
func entries(b []byte, fn func([]byte, []byte) error) error {
	if len(b) < 4 {
		return invalid
	}
	end := len(b) - 4 - 4*int(le.Uint32(b[len(b)-4:]))
	if end < 0 {
		return invalid
	}
	b = b[:end]
	var key []byte
	for len(b) > 0 {
		shared, e := take(&b)
		if e != nil || shared > len(key) {
			return invalid
		}
		extra, e := take(&b)
		if e != nil || shared+extra > 1<<20 {
			return invalid
		}
		size, e := take(&b)
		if e != nil || extra+size > len(b) {
			return invalid
		}
		key = append(key[:shared], b[:extra]...)
		if e = fn(key, b[extra:extra+size]); e != nil {
			return e
		}
		b = b[extra+size:]
	}
	return nil
}
func (d *detail) table(b []byte) error {
	if len(b) < 48 || le.Uint64(b[len(b)-8:]) != 0xdb4775248b80fb57 {
		return invalid
	}
	footer := b[len(b)-48:]
	for range 2 {
		if _, e := take(&footer); e != nil {
			return e
		}
	}
	index, e := block(b, footer)
	if e != nil {
		return e
	}
	budget := 256 << 20
	return entries(index, func(_, ref []byte) error {
		data, e := block(b, ref)
		if e != nil {
			return e
		}
		budget -= len(data)
		if budget < 0 {
			return invalid
		}
		return entries(data, func(k, v []byte) error {
			if len(k) < 8 {
				return invalid
			}
			suffix := le.Uint64(k[len(k)-8:])
			if suffix&255 == 1 {
				d.levelItem(k[:len(k)-8], v, suffix>>8)
			}
			return nil
		})
	})
}

var schedule = regexp.MustCompile(`^[^ ]{1,128} ([0-9]{13}(?:\.[0-9]+)?)$`)

func (d *detail) levelItem(k, v []byte, seq uint64) {
	if !bytes.HasPrefix(k, []byte("_https://claude.ai\x00")) {
		return
	}
	for _, m := range []string{"umber-finch", "device_check_token", "browser_report", "cai_glistening_summit", "sift_browser_script_kill_switch", "s-cdn.anthropic.com"} {
		if bytes.Contains(k, []byte(m)) || bytes.Contains(v, []byte(m)) {
			d.Counts["LevelDB."+m]++
		}
	}
	if !bytes.HasSuffix(k, []byte("\x00\x01cai_glistening_summit.next")) {
		return
	}
	m := schedule.FindSubmatch(bytes.TrimPrefix(v, []byte{1}))
	if m == nil {
		d.Gaps["schedule.format"]++
		return
	}
	stamp, e := strconv.ParseFloat(string(m[1]), 64)
	if e != nil || stamp < 1e12 || stamp > 4e12 {
		return
	}
	d.Counts["Summit.schedule"]++
	if math.Trunc(stamp) != stamp {
		d.Counts["Summit.fractional"]++
	}
	when := time.UnixMilli(int64(stamp)).UTC().Format(time.RFC3339Nano)
	if when > d.Deadline {
		d.Deadline = when
		d.Sequence = seq
	}
}

// LevelDB write batches can span several 32 KiB log blocks.
func (d *detail) journal(b []byte) error {
	var partial []byte
	for len(b) > 0 {
		n := min(len(b), 32768)
		blk := b[:n]
		b = b[n:]
		for len(blk) >= 7 {
			size := int(le.Uint16(blk[4:]))
			kind := blk[6]
			if kind == 0 && size == 0 {
				break
			}
			if size+7 > len(blk) || masked(blk[6:7+size]) != le.Uint32(blk) {
				return invalid
			}
			part := blk[7 : 7+size]
			blk = blk[7+size:]
			if (kind == 1 || kind == 2) != (partial == nil) || kind < 1 || kind > 4 {
				return invalid
			}
			partial = append(partial, part...)
			if kind == 2 || kind == 3 {
				continue
			}
			if len(partial) < 12 {
				return invalid
			}
			seq, count := le.Uint64(partial), le.Uint32(partial[8:])
			row := partial[12:]
			partial = nil
			for i := uint32(0); i < count; i++ {
				if len(row) == 0 {
					return invalid
				}
				typ := row[0]
				row = row[1:]
				n, e := take(&row)
				if e != nil || n > len(row) {
					return invalid
				}
				k := row[:n]
				row = row[n:]
				if typ == 0 {
					continue
				}
				if typ != 1 {
					return invalid
				}
				n, e = take(&row)
				if e != nil || n > len(row) {
					return invalid
				}
				if strings.HasPrefix(string(k), "_https://claude.ai") {
					d.levelItem(k, row[:n], seq+uint64(i))
				}
				row = row[n:]
			}
			if len(row) > 0 {
				return invalid
			}
		}
	}
	if partial != nil {
		return invalid
	}
	return nil
}
