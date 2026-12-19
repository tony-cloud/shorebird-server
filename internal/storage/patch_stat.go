package storage

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/minio/minio-go/v7"
)

// PatchObjectComplete checks the private transport, whose digest can differ
// from the installed code hash. Both upload adapters publish atomically.
func PatchObjectComplete(ctx context.Context, store Store, key string, size int64) (bool, error) {
	if size <= 0 || size > MaxUploadBytes {
		return false, nil
	}
	switch s := store.(type) {
	case *LocalStore:
		path, err := s.objectPath("releases", key)
		if err != nil {
			return false, err
		}
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return info.Mode().IsRegular() && info.Size() == size, nil
	case *S3Store:
		info, err := s.client.StatObject(ctx, s.releaseBucket, key, minio.StatObjectOptions{})
		if err != nil {
			if code := minio.ToErrorResponse(err).Code; code == "NoSuchKey" || code == "NotFound" {
				return false, nil
			}
			return false, err
		}
		return info.Size == size, nil
	default:
		reader, err := store.GetObject(ctx, key, false)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		defer reader.Close()
		got, err := io.Copy(io.Discard, io.LimitReader(reader, size+1))
		return got == size, err
	}
}
