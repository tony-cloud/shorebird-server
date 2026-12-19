package db

import "context"

// Positive IDs denote complete objects. Negative IDs denote inspected but
// incomplete objects. An absent ID was registered after storage preflight.
type VerifiedPatchArtifacts map[int]PatchArtifactRow

func (v VerifiedPatchArtifacts) Record(a PatchArtifactRow, complete bool) {
	key := a.ID
	if !complete {
		key = -key
	}
	v[key] = a
}

func (v VerifiedPatchArtifacts) check(a PatchArtifactRow) (bool, error) {
	observed, complete := v[a.ID]
	if !complete {
		observed = v[-a.ID]
	}
	if observed.ID != a.ID || observed.PatchID != a.PatchID || observed.Platform != a.Platform || observed.Arch != a.Arch || observed.StorageKey != a.StorageKey || observed.Size != a.Size || observed.Hash != a.Hash {
		return false, patchActionError("patch_upload_conflict")
	}
	return complete, nil
}

// A retry can supersede an abandoned grant for one architecture. Only its
// latest registration may be offered to devices.
func (v VerifiedPatchArtifacts) uploads(ctx context.Context, tx selectionTx, patchID int, platform string) (anyComplete, allComplete bool, err error) {
	rows, err := tx.rows(ctx, `SELECT a.id,a.patch_id,a.platform,a.arch,a.storage_key,a.size,a.hash FROM patch_artifacts a WHERE a.patch_id=$1
 AND NOT EXISTS(SELECT 1 FROM patch_artifacts newer WHERE newer.patch_id=a.patch_id AND newer.platform=a.platform AND newer.arch=a.arch AND newer.id>a.id)`, patchID)
	if err != nil {
		return false, false, err
	}
	defer rows.Close()
	allComplete = true
	for rows.Next() {
		var a PatchArtifactRow
		if err = rows.Scan(&a.ID, &a.PatchID, &a.Platform, &a.Arch, &a.StorageKey, &a.Size, &a.Hash); err != nil {
			return false, false, err
		}
		if platform != "" && platform != a.Platform {
			continue
		}
		uploaded, e := v.check(a)
		if e != nil {
			return false, false, e
		}
		anyComplete = anyComplete || uploaded
		allComplete = allComplete && uploaded
	}
	return anyComplete, anyComplete && allComplete, rows.Err()
}
