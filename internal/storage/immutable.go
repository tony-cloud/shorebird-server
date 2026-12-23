package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/minio/minio-go/v7"
)

// ImmutableStore accepts only measured objects in the private P4 namespaces.
type ImmutableStore interface {
	PutImmutable(context.Context, string, io.Reader, int64, string) error
}

var immutableName = regexp.MustCompile(`^immutable-v3/(packages|transports|deliveries)/[0-9a-f]{64}$`)
var ErrImmutable = errors.New("immutable object mismatch")

func ImmutableName(kind, digest string) string { return "immutable-v3/" + kind + "/" + digest }
func reservedObject(key string) bool {
	norm := strings.ReplaceAll(key, "\\", "/")
	clean := strings.TrimPrefix(path.Clean("/"+norm), "/")
	return clean == "immutable-v3" || strings.HasPrefix(clean, "immutable-v3/")
}
func validImmutable(key, digest string, size int64) bool {
	return immutableName.MatchString(key) && filepath.Base(key) == digest && size > 0 && size <= MaxUploadBytes
}
func measuredCopy(dst io.Writer, r io.Reader, n int64, digest string) error {
	h := sha256.New()
	w, e := io.Copy(io.MultiWriter(dst, h), io.LimitReader(r, n+1))
	if e != nil {
		return e
	}
	if w != n || hex.EncodeToString(h.Sum(nil)) != digest {
		return ErrImmutable
	}
	return nil
}
func verifyExisting(s Store, ctx context.Context, key string, n int64, digest string) error {
	reader, e := s.GetObject(ctx, key, false)
	if e != nil {
		return e
	}
	defer reader.Close()
	return measuredCopy(io.Discard, reader, n, digest)
}

// PromoteImmutable adopts a measured immutable object or conditionally creates
// it from staging. S3 may deny the initial GET for both missing and unreadable
// objects. In that case only a successful conditional write or a verified
// conflict can establish its contents.
func PromoteImmutable(ctx context.Context, store Store, source, key string, size int64, digest string) error {
	writer, ok := store.(ImmutableStore)
	if !ok || !validImmutable(key, digest, size) {
		return ErrImmutable
	}
	err := verifyExisting(store, ctx, key, size, digest)
	if err == nil {
		if local, ok := store.(*LocalStore); ok {
			return local.persistImmutableLink(key)
		}
		return nil
	}
	var se minio.ErrorResponse
	canWrite := errors.Is(err, os.ErrNotExist)
	if errors.As(err, &se) {
		canWrite = se.Code == "NoSuchKey" || se.Code == "NoSuchObject" || se.StatusCode == http.StatusForbidden
	}
	if !canWrite {
		return err
	}
	staged, err := store.GetObject(ctx, source, false)
	if err != nil {
		return err
	}
	defer staged.Close()
	return writer.PutImmutable(ctx, key, staged, size, digest)
}

// Each adopter persists the complete path before it can publish a database
// reference, even when a different writer created the hardlink.
func (s *LocalStore) persistImmutableLink(key string) error {
	name, err := s.objectPath("releases", key)
	if err != nil {
		return err
	}
	for dir := filepath.Dir(name); ; dir = filepath.Dir(dir) {
		if err = s.syncDirectory(dir); err != nil {
			return err
		}
		if dir == s.baseDir {
			return nil
		}
	}
}

func syncDir(path string) error {
	if runtime.GOOS == "windows" {
		// Windows FlushFileBuffers on a directory handle returns ERROR_ACCESS_DENIED
		// without SeBackupPrivilege; verify the directory exists after file Sync+Link.
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return os.ErrInvalid
		}
		return nil
	}
	d, e := os.Open(path)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (s *LocalStore) PutImmutable(ctx context.Context, key string, r io.Reader, n int64, digest string) error {
	if !validImmutable(key, digest, n) {
		return ErrImmutable
	}
	if _, e := s.objectPath("releases", key); e != nil {
		return e
	}
	root, e := s.openScopeRoot("releases")
	if e != nil {
		return e
	}
	defer root.Close()
	if e = rejectSymlinks(root, key, true); e != nil {
		return e
	}
	dir := path.Dir(key)
	if e = root.MkdirAll(dir, 0o700); e != nil {
		return e
	}
	if e = rejectSymlinks(root, key, true); e != nil {
		return e
	}
	tmp, tmpRel, e := createTempInRoot(root, dir, ".publish-")
	if e != nil {
		return e
	}
	defer root.Remove(tmpRel)
	if e = measuredCopy(tmp, r, n, digest); e == nil {
		e = tmp.Sync()
	}
	closeErr := tmp.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = root.Link(tmpRel, key); e != nil {
		if !errors.Is(e, os.ErrExist) {
			return e
		}
		if e = verifyExisting(s, ctx, key, n, digest); e != nil {
			return e
		}
	}
	return s.persistImmutableLink(key)
}
func (s *S3Store) PutImmutable(ctx context.Context, key string, r io.Reader, n int64, digest string) error {
	if !validImmutable(key, digest, n) {
		return ErrImmutable
	}
	tmp, e := os.CreateTemp("", ".shorebird-publish-*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if e = measuredCopy(tmp, r, n, digest); e != nil {
		return e
	}
	opts := minio.PutObjectOptions{DisableMultipart: true, ContentType: "application/octet-stream"}
	opts.SetMatchETagExcept("*")
	for attempt := 0; attempt < 3; attempt++ {
		if _, e = tmp.Seek(0, io.SeekStart); e != nil {
			return e
		}
		_, e = s.client.PutObject(ctx, s.releaseBucket, key, tmp, n, opts)
		if e == nil {
			return nil
		}
		switch minio.ToErrorResponse(e).StatusCode {
		case http.StatusConflict:
			continue
		case http.StatusPreconditionFailed:
			return verifyExisting(s, ctx, key, n, digest)
		default:
			return e
		}
	}
	return e
}
