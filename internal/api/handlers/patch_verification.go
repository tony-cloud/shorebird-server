package handlers

import (
	"context"
	"github.com/shorebird-server/internal/db"
	"github.com/shorebird-server/internal/storage"
)

// Read storage before taking publication locks. The transaction checks the
// observed registration identity again before selecting or publishing it.
func verifyPatchUploads(ctx context.Context, store db.Store, objects storage.Store, release int, verified db.VerifiedPatchArtifacts) error {
	patches, err := store.ListLifecyclePatches(ctx, release)
	if err != nil {
		return err
	}
	for _, p := range patches {
		if err := verifyPatchArtifacts(ctx, store, objects, p.ID, verified); err != nil {
			return err
		}
	}
	return nil
}

func verifyPatchArtifacts(ctx context.Context, store db.Store, objects storage.Store, id int, verified db.VerifiedPatchArtifacts) error {
	artifacts, err := store.GetPatchArtifacts(ctx, id)
	if err != nil {
		return err
	}
	for _, a := range artifacts {
		complete, err := storage.PatchObjectComplete(ctx, objects, a.StorageKey, a.Size)
		if err != nil {
			return err
		}
		verified.Record(a, complete)
	}
	return nil
}
