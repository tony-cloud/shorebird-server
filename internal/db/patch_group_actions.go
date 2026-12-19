package db

import (
	"context"
	"slices"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/mod/semver"
)

type PatchGroupAction struct {
	Action      string
	Channel     string
	Platforms   []string
	BasisPoints int
	Verified    VerifiedPatchArtifacts
}

type PatchGroupResult struct {
	PatchIDs        []int    `json:"patch_ids"`
	ReleaseVersions []string `json:"release_versions"`
	Channel         string   `json:"channel,omitempty"`
	BasisPoints     int      `json:"rollout_basis_points,omitempty"`
	IsRolledBack    *bool    `json:"is_rolled_back,omitempty"`
}

type activeMember struct {
	releaseID         int
	version, platform string
	flutterVersion    *string
	patch             *LifecyclePatch
}

// Older records can lack a Flutter version. Only reject known versions
// without device rollback support, and only for a patched group member.
func rollbackUnsupported(flutterVersion *string) bool {
	if flutterVersion == nil {
		return false
	}
	version := "v" + strings.TrimPrefix(strings.TrimSpace(*flutterVersion), "v")
	return semver.IsValid(version) && semver.Compare(version, "v3.22.3") <= 0
}

func activeGroupMembers(ctx context.Context, tx selectionTx, appID uuid.UUID, id int, platforms []string) ([]activeMember, error) {
	// Lock release rows before reading status or patch state, including writes
	// from the older single-release endpoints.
	if err := tx.exec(ctx, `UPDATE releases SET id=id WHERE app_id=$1 AND id IN
		(SELECT release_id FROM patch_group_releases WHERE app_id=$1 AND group_id=$2)`, appID.String(), id); err != nil {
		return nil, err
	}
	rows, err := tx.rows(ctx, `SELECT r.id,r.version,r.selection_protocol,s.platform,r.flutter_version
		FROM patch_group_releases m JOIN releases r ON m.release_id=r.id AND m.app_id=r.app_id
		JOIN release_platform_statuses s ON s.release_id=r.id
		WHERE m.app_id=$1 AND m.group_id=$2 AND s.status='active' ORDER BY r.id,s.platform`, appID.String(), id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var active []activeMember
	for rows.Next() {
		var member activeMember
		var protocol int
		if err := rows.Scan(&member.releaseID, &member.version, &protocol, &member.platform, &member.flutterVersion); err != nil {
			return nil, err
		}
		if len(platforms) > 0 && !slices.Contains(platforms, member.platform) {
			continue
		}
		if protocol != 1 {
			return nil, ErrSelectionProtocol
		}
		active = append(active, member)
	}
	return active, rows.Err()
}

func applyPatchGroupAction(ctx context.Context, store transactionStore, appID uuid.UUID, name string, action PatchGroupAction) (*PatchGroupResult, error) {
	result := &PatchGroupResult{PatchIDs: []int{}, ReleaseVersions: []string{}}
	err := store.withTx(ctx, func(tx selectionTx) error {
		if err := lockGroupApp(ctx, tx, appID, action.Action != "rollback"); err != nil {
			return err
		}
		id, err := groupID(ctx, tx, appID, name)
		if err != nil {
			return err
		}
		members, err := activeGroupMembers(ctx, tx, appID, id, action.Platforms)
		if err != nil {
			return err
		}
		if len(members) == 0 && action.Action != "rollback" {
			return ErrPatchGroupEmpty
		}
		var first *LifecyclePatch
		for i := range members {
			m := &members[i]
			patch, err := latestUploadedPatch(ctx, tx, m.releaseID, m.platform, action.Verified)
			if err != nil {
				return err
			}
			if patch == nil {
				if action.Action == "rollback" {
					continue
				}
				return ErrPatchGroupUnpatched
			}
			if action.Action == "rollback" && rollbackUnsupported(m.flutterVersion) {
				return patchActionError("patch_rollback_unsupported")
			}
			if action.Action != "promote" && patch.Channel == "" {
				return ErrPatchGroupNoChannel
			}
			if first == nil {
				first = patch
			} else if first.Channel != patch.Channel || (action.Action != "rollback" && first.IsRolledBack != patch.IsRolledBack) {
				return ErrPatchGroupDiffer
			}
			m.patch = patch
		}
		switch action.Action {
		case "promote":
			// The CLI supplies a name directly. Any newly created channel must
			// disappear too if a member fails its promotion.
			if err := tx.exec(ctx, `INSERT INTO channels(app_id,name) VALUES($1,$2) ON CONFLICT(app_id,name) DO NOTHING`, appID.String(), action.Channel); err != nil {
				return err
			}
			result.Channel = action.Channel
		case "rollout":
			result.Channel = first.Channel
			result.BasisPoints = action.BasisPoints
		case "rollback", "rollforward":
			rolledBack := action.Action == "rollback"
			result.IsRolledBack = &rolledBack
		default:
			return ErrPatchAction
		}
		// A legacy patch ID can own artifacts for several platforms. Its
		// lifecycle is indivisible, so require the full set of those platforms
		// to be selected and latest, then change the ID only once.
		legacyCounts := map[int]int{}
		for _, m := range members {
			if m.patch != nil && m.patch.Platform == "" {
				legacyCounts[m.patch.ID]++
			}
		}
		for id, selected := range legacyCounts {
			var uploaded int
			if err := tx.row(ctx, `SELECT COUNT(DISTINCT platform) FROM patch_artifacts WHERE patch_id=$1`, id).Scan(&uploaded); err != nil {
				return err
			}
			if selected != uploaded {
				return ErrPatchGroupDiffer
			}
		}
		for _, m := range members {
			if m.patch == nil {
				continue
			}
			if m.patch.Platform == "" {
				if legacyCounts[m.patch.ID] == 0 {
					continue
				}
				delete(legacyCounts, m.patch.ID)
			}
			if err := applyPatchAction(ctx, tx, appID, m.patch.ID, m.patch.Platform, action.Action, result.Channel, action.BasisPoints, action.Verified); err != nil {
				return err
			}
			result.PatchIDs = append(result.PatchIDs, m.patch.ID)
			result.ReleaseVersions = append(result.ReleaseVersions, m.version)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(result.PatchIDs)
	result.PatchIDs = slices.Compact(result.PatchIDs)
	slices.Sort(result.ReleaseVersions)
	result.ReleaseVersions = slices.Compact(result.ReleaseVersions)
	return result, nil
}
