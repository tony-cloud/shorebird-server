package storage

import (
	"context"
	"os"
	"regexp"

	"github.com/minio/minio-go/v7"
)

// BuildCleanup only accepts server-generated private build object paths.
type BuildCleanup interface {
	RemoveFailedBuild(context.Context, string) error
}

var buildObjectKey = regexp.MustCompile(`^builds/[0-9a-f-]{36}/(asset|debug_bundle|release|patch)/[0-9a-f-]{36}(\.sbsymbols\.(gzip|zstd))?$`)

func (s *LocalStore) RemoveFailedBuild(_ context.Context, key string) error {
	if !buildObjectKey.MatchString(key) {
		return os.ErrInvalid
	}
	path, err := s.objectPath("releases", key)
	if err != nil {
		return err
	}
	return os.Remove(path)
}
func (s *S3Store) RemoveFailedBuild(ctx context.Context, key string) error {
	if !buildObjectKey.MatchString(key) {
		return os.ErrInvalid
	}
	return s.client.RemoveObject(ctx, s.releaseBucket, key, minio.RemoveObjectOptions{})
}
