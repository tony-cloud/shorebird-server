package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"io"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/shorebird-server/internal/db"
)

// Match the CLI's symbols/sbsymbols.dart encoder. An expired, incomplete or
// malformed index leaves the original offsets available to the operator.
func (h *CrashHandler) symbolicate(ctx context.Context, appID uuid.UUID, c *db.CrashRecord) {
	if h.Storage == nil {
		return
	}
	frames := slices.Clone(c.RawFrames)
	for _, kind := range []string{"release", "patch"} {
		needed := func(image string) bool {
			if kind == "patch" {
				return image == "vmcode"
			}
			return image == "release" || image == "host"
		}
		if !slices.ContainsFunc(frames, func(f db.CrashFrame) bool { return needed(f.ImageKind) }) {
			continue
		}
		id := c.ReleaseID
		if kind == "patch" {
			p, err := h.DB.GetPatchByReleaseNumber(ctx, c.ReleaseID, c.PatchNumber, c.Arch, c.Platform)
			if err != nil {
				continue
			}
			id = p.ID
		}
		key, err := h.DB.GetSymbolKey(ctx, appID, kind, id, c.Platform, c.Arch)
		if err != nil || key == "" {
			continue
		}
		obj, err := h.Storage.GetObject(ctx, key, false)
		if err != nil {
			continue
		}
		index := readCrashSymbols(obj, key)
		obj.Close()
		if index == nil {
			continue
		}
		for i, f := range frames {
			if needed(f.ImageKind) {
				if name := index.lookup(f); name != "" {
					frames[i].Symbol = name
					c.ResolvedFrames = frames
				}
			}
		}
	}
}

const maxCrashSymbolBytes = 64 << 20

func readCrashSymbols(obj io.Reader, key string) *crashSymbols {
	obj = io.LimitReader(obj, maxCrashSymbolBytes)
	var r io.Reader
	switch {
	case strings.HasSuffix(key, ".gzip"):
		g, err := gzip.NewReader(obj)
		if err != nil {
			return nil
		}
		defer g.Close()
		r = g
	case strings.HasSuffix(key, ".zstd"):
		z, err := zstd.NewReader(obj, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxCrashSymbolBytes))
		if err != nil {
			return nil
		}
		defer z.Close()
		r = z
	default:
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(r, maxCrashSymbolBytes+1))
	if err != nil || len(b) > maxCrashSymbolBytes {
		return nil
	}
	return parseCrashSymbols(b)
}

type crashSymbols struct {
	images map[string]uint16
	rows   []byte
	names  []byte
}

func crashSymbolName(table []byte, offset uint32) string {
	if uint64(offset) >= uint64(len(table)) || offset > 0 && table[offset-1] != 0 {
		return ""
	}
	s := table[offset:]
	end := bytes.IndexByte(s[:min(len(s), 1025)], 0)
	if end <= 0 || !utf8.Valid(s[:end]) || bytes.IndexFunc(s[:end], unicode.IsControl) >= 0 {
		return ""
	}
	return string(s[:end])
}

func parseCrashSymbols(b []byte) *crashSymbols {
	le := binary.LittleEndian
	if len(b) < 20 || string(b[:4]) != "SBSY" || le.Uint16(b[4:]) != 1 || le.Uint16(b[6:]) != 0 || le.Uint16(b[10:]) != 0 {
		return nil
	}
	images := le.Uint16(b[8:])
	count := le.Uint32(b[12:])
	names := le.Uint32(b[16:])
	start := 20 + 4*int(images)
	end := uint64(start) + 16*uint64(count)
	if images == 0 || end+uint64(names) != uint64(len(b)) {
		return nil
	}
	index := &crashSymbols{images: map[string]uint16{}, rows: b[start:end], names: b[end:]}
	for i := uint16(0); i < images; i++ {
		name := crashSymbolName(index.names, le.Uint32(b[20+4*int(i):]))
		if _, duplicate := index.images[name]; name == "" || duplicate {
			return nil
		}
		index.images[name] = i
	}
	var lastImage uint16
	var lastStart uint32
	for row := index.rows; len(row) > 0; row = row[16:] {
		image, offset := le.Uint16(row), le.Uint32(row[4:])
		if image >= images || le.Uint16(row[2:]) != 0 || le.Uint32(row[8:]) == 0 || le.Uint32(row[12:]) >= names ||
			image < lastImage || image == lastImage && offset < lastStart {
			return nil
		}
		lastImage, lastStart = image, offset
	}
	return index
}

func (s *crashSymbols) lookup(f db.CrashFrame) string {
	image, ok := s.images[f.ImageKind]
	if !ok {
		return ""
	}
	le := binary.LittleEndian
	end := sort.Search(len(s.rows)/16, func(i int) bool {
		row := s.rows[16*i:]
		id := le.Uint16(row)
		return id > image || id == image && le.Uint32(row[4:]) > f.PCOffset
	})
	if end == 0 {
		return ""
	}
	row := s.rows[16*(end-1):]
	if le.Uint16(row) != image || f.PCOffset-le.Uint32(row[4:]) >= le.Uint32(row[8:]) {
		return ""
	}
	return crashSymbolName(s.names, le.Uint32(row[12:]))
}
