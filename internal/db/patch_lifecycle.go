package db

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

type PatchLifecycleStore interface {
	AllocatePatch(context.Context, uuid.UUID, PatchAllocation) (PatchAllocationResult, error)
	ListLifecyclePatches(context.Context, int) ([]LifecyclePatch, error)
	ChangePatch(context.Context, uuid.UUID, PatchChange) (bool, error)
	DevicePatchCandidates(context.Context, uuid.UUID, int, string, string, string, string) ([]PatchWithArtifactRow, []int, error)
}

func allocatePatchForApp(ctx context.Context, store transactionStore, app uuid.UUID, a PatchAllocation) (PatchAllocationResult, error) {
	var result PatchAllocationResult
	err := store.withTx(ctx, func(tx selectionTx) error {
		return allocatePatch(ctx, tx, app, a, &result)
	})
	return result, err
}

func changeAppPatch(ctx context.Context, store transactionStore, app uuid.UUID, c PatchChange) (bool, error) {
	var changed bool
	err := store.withTx(ctx, func(tx selectionTx) error {
		if err := lockGroupApp(ctx, tx, app, c.Action != "rollback" && c.Action != "notes"); err != nil {
			return err
		}
		var e error
		changed, e = changePatch(ctx, tx, app, c)
		return e
	})
	return changed, err
}

func listLifecyclePatches(ctx context.Context, store transactionStore, release int) ([]LifecyclePatch, error) {
	var patches []LifecyclePatch
	err := store.withTx(ctx, func(tx selectionTx) error {
		var e error
		patches, e = readLifecyclePatches(ctx, tx, release, 0)
		return e
	})
	return patches, err
}

type PatchAllocation struct {
	Verified  VerifiedPatchArtifacts
	ReleaseID int
	Platform  string
	LinkKey   *string
	GitSHA    *string
	GitDirty  *bool
}
type PatchAllocationResult struct {
	ID             int       `json:"id"`
	Number         int       `json:"number"`
	Created        bool      `json:"created"`
	Link           PatchLink `json:"link"`
	SupportsAssets bool      `json:"supports_assets"`
}
type PatchLink struct {
	Result              string   `json:"result"`
	Reason              string   `json:"reason,omitempty"`
	Platforms           []string `json:"platforms,omitempty"`
	LinkNumber          int      `json:"link_number,omitempty"`
	PlatformPatchNumber int      `json:"platform_patch_number,omitempty"`
}
type PatchChange struct {
	Verified  VerifiedPatchArtifacts
	ReleaseID int
	PatchID   int
	Action    string
	ChannelID int
	Notes     *string
	RolloutRequest
}
type LifecyclePatch struct {
	ID           int
	Number       int
	ReleaseID    int
	Platform     string
	LinkKey      *string
	GitSHA       *string
	GitDirty     *bool
	Channel      string
	IsRolledBack bool
	Uploaded     bool
	Notes        *string
	CreatedAt    ShorebirdTime
	*PatchRollout
}

func patchPlatform(p string) bool {
	switch p {
	case "ios", "android", "macos", "linux", "windows":
		return true
	}
	return false
}

var gitSHA = regexp.MustCompile(`^[a-fA-F0-9]{1,64}$`)

// Allocation and promotion serialize with group operations in app, release order.
func lockPatchRelease(ctx context.Context, tx selectionTx, app uuid.UUID, release int) (int, error) {
	if err := lockGroupApp(ctx, tx, app, true); err != nil {
		return 0, err
	}
	return lockAppRelease(ctx, tx, app, release)
}

func lockAppRelease(ctx context.Context, tx selectionTx, app uuid.UUID, release int) (int, error) {
	var protocol int
	err := tx.row(ctx, `UPDATE releases SET id=id WHERE id=$1 AND app_id=$2 RETURNING selection_protocol`, release, app.String()).Scan(&protocol)
	return protocol, err
}

func allocatePatch(ctx context.Context, tx selectionTx, app uuid.UUID, a PatchAllocation, out *PatchAllocationResult) error {
	if a.Platform != "" && !patchPlatform(a.Platform) || a.LinkKey != nil && (strings.TrimSpace(*a.LinkKey) == "" || utf8.RuneCountInString(*a.LinkKey) > 255) ||
		a.GitSHA != nil && !gitSHA.MatchString(*a.GitSHA) || a.GitDirty != nil && a.GitSHA == nil {
		return patchActionError("invalid_patch_metadata")
	}
	protocol, err := lockPatchRelease(ctx, tx, app, a.ReleaseID)
	if err != nil {
		return err
	}
	if protocol == 3 || protocol == 2 && a.LinkKey != nil {
		return ErrSelectionProtocol
	}
	if protocol == 2 {
		a.Platform = ""
	}
	out.Created = true
	out.Link.Result = "none"
	if err = tx.row(ctx, `SELECT COALESCE(MAX(number),0)+1 FROM patches WHERE release_id=$1`, a.ReleaseID).Scan(&out.Number); err != nil {
		return err
	}
	if a.LinkKey != nil && a.Platform != "" {
		var number int
		if err = tx.row(ctx, `SELECT COALESCE(MAX(number),0) FROM patches WHERE release_id=$1 AND link_key=$2 AND platform<>''`, a.ReleaseID, *a.LinkKey).Scan(&number); err != nil {
			return err
		}
		if number > 0 {
			if err = tryLinkPatch(ctx, tx, a, number, out); err != nil || !out.Created {
				return err
			}
		}
	}
	return tx.row(ctx, `INSERT INTO patches(release_id,number,platform,link_key,git_sha,git_dirty) VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
		a.ReleaseID, out.Number, a.Platform, a.LinkKey, a.GitSHA, a.GitDirty).Scan(&out.ID)
}

func tryLinkPatch(ctx context.Context, tx selectionTx, a PatchAllocation, number int, out *PatchAllocationResult) error {
	var newest int
	if err := tx.row(ctx, `SELECT COALESCE(MAX(number),0) FROM patches p WHERE release_id=$1 AND
 (p.platform=$2 OR (p.platform='' AND EXISTS(SELECT 1 FROM patch_artifacts pa WHERE pa.patch_id=p.id AND pa.platform=$2)))`, a.ReleaseID, a.Platform).Scan(&newest); err != nil {
		return err
	}
	siblings, err := readLifecyclePatches(ctx, tx, a.ReleaseID, number)
	if err != nil {
		return err
	}
	var matching *LifecyclePatch
	var others []string
	revoked := false
	for i, p := range siblings {
		revoked = revoked || p.IsRolledBack
		if p.Platform == a.Platform {
			matching = &siblings[i]
		} else if p.Platform != "" {
			others = append(others, p.Platform)
		}
	}
	if matching != nil && matching.Channel == "" && matching.Uploaded && !revoked && newest <= number {
		matching.Uploaded, _, err = a.Verified.uploads(ctx, tx, matching.ID, a.Platform)
		if err != nil {
			return err
		}
	}
	switch {
	case revoked:
		out.Link.Reason = "number_rolled_back"
	case newest > number:
		out.Link.Reason = "platform_has_newer_patch"
		out.Link.PlatformPatchNumber = newest
	case matching != nil && (matching.Uploaded || matching.Channel != ""):
		out.Link.Reason = "platform_already_patched"
	default:
		out.Number = number
		out.Link.Platforms = others
		out.Link.Result = "linked"
		if matching != nil {
			out.Created = false
			out.ID = matching.ID
			out.Link.Result = "reused"
		}
		return nil
	}
	out.Link.Result = "not_linked"
	out.Link.LinkNumber = number
	return nil
}

func readLifecyclePatches(ctx context.Context, tx selectionTx, release, number int) ([]LifecyclePatch, error) {
	rows, err := tx.rows(ctx, `SELECT p.id,p.number,p.platform,p.link_key,p.git_sha,p.git_dirty,p.notes,p.created_at,
 CASE WHEN r.selection_protocol=3 THEN EXISTS(SELECT 1 FROM v3_patch_status s WHERE s.patch_id=p.id AND s.status='rolledback')
 ELSE p.rolled_back OR EXISTS(SELECT 1 FROM rolled_back_patches rb WHERE rb.release_id=p.release_id AND rb.patch_number=p.number) END,
 EXISTS(SELECT 1 FROM patch_artifacts a WHERE a.patch_id=p.id),
 COALESCE(c.name,''),COALESCE(pc.rollout,'')
 FROM patches p JOIN releases r ON r.id=p.release_id
 LEFT JOIN patch_channels pc ON pc.id=(SELECT x.id FROM patch_channels x WHERE x.patch_id=p.id ORDER BY x.promoted_at DESC,x.id DESC LIMIT 1)
 LEFT JOIN channels c ON c.id=pc.channel_id
 WHERE p.release_id=$1 AND ($2=0 OR p.number=$2) ORDER BY p.number DESC,p.platform,p.id`, release, number)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var patches []LifecyclePatch
	now := time.Now().UTC()
	for rows.Next() {
		p := LifecyclePatch{ReleaseID: release}
		var raw string
		if err = rows.Scan(&p.ID, &p.Number, &p.Platform, &p.LinkKey, &p.GitSHA, &p.GitDirty, &p.Notes, &p.CreatedAt, &p.IsRolledBack, &p.Uploaded, &p.Channel, &raw); err != nil {
			return nil, err
		}
		if p.Channel != "" {
			v, e := activeRollout(raw, now)
			if e != nil {
				return nil, e
			}
			p.PatchRollout = &v
		}
		patches = append(patches, p)
	}
	return patches, rows.Err()
}

func latestUploadedPatch(ctx context.Context, tx selectionTx, release int, platform string, verified VerifiedPatchArtifacts) (*LifecyclePatch, error) {
	rows, err := tx.rows(ctx, `SELECT DISTINCT p.id,p.number FROM patches p JOIN patch_artifacts a ON a.patch_id=p.id
 WHERE p.release_id=$1 AND a.platform=$2 ORDER BY p.number DESC`, release, platform)
	if err != nil {
		return nil, err
	}
	var candidates [][2]int
	for rows.Next() {
		var pair [2]int
		if err = rows.Scan(&pair[0], &pair[1]); err != nil {
			rows.Close()
			return nil, err
		}
		candidates = append(candidates, pair)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, pair := range candidates {
		anyUploaded, complete, e := verified.uploads(ctx, tx, pair[0], platform)
		if e != nil {
			return nil, e
		}
		if !anyUploaded {
			continue
		}
		patches, e := readLifecyclePatches(ctx, tx, release, pair[1])
		if e != nil {
			return nil, e
		}
		for _, p := range patches {
			if p.ID == pair[0] {
				if complete || p.Channel != "" {
					return &p, nil
				}
				break
			}
		}
	}
	return nil, nil
}

// The caller holds the group's app and release locks for the entire batch.
func applyPatchAction(ctx context.Context, tx selectionTx, app uuid.UUID, patchID int, platform, action, channel string, basisPoints int, verified VerifiedPatchArtifacts) error {
	change := PatchChange{Verified: verified, PatchID: patchID, Action: action, RolloutRequest: RolloutRequest{Platforms: []string{platform}}}
	if platform == "" {
		var stored string
		if err := tx.row(ctx, "SELECT platform FROM patches WHERE id=$1", patchID).Scan(&stored); err != nil {
			return err
		}
		if stored != "" {
			return patchActionError("patch_platforms_differ")
		}
		change.Platforms = nil
	}
	if basisPoints != 0 {
		v := float64(basisPoints) / 100
		change.Percentage = &v
	}
	if action == "promote" {
		err := tx.row(ctx, "SELECT id FROM channels WHERE app_id=$1 AND name=$2", app.String(), channel).Scan(&change.ChannelID)
		if NoRow(err) {
			return patchActionError("channel_not_found")
		}
		if err != nil {
			return err
		}
	}
	_, err := changePatch(ctx, tx, app, change)
	return err
}

func changePatch(ctx context.Context, tx selectionTx, app uuid.UUID, change PatchChange) (bool, error) {
	if err := change.RolloutRequest.validate(change.Action); err != nil {
		return false, err
	}
	var release, number int
	if err := tx.row(ctx, "SELECT release_id,number FROM patches WHERE id=$1", change.PatchID).Scan(&release, &number); err != nil {
		return false, err
	}
	if change.ReleaseID != 0 && change.ReleaseID != release {
		return false, patchActionError("patch_not_found")
	}
	protocol, err := lockAppRelease(ctx, tx, app, release)
	if err != nil {
		return false, err
	}
	if protocol == 3 {
		return false, ErrSelectionProtocol
	}
	if change.Action == "notes" {
		return true, tx.exec(ctx, "UPDATE patches SET notes=COALESCE($1,notes) WHERE id=$2", change.Notes, change.PatchID)
	}
	rollback := change.Action == "rollback" || change.Action == "rollforward"
	if protocol == 2 {
		if !rollback || change.Platforms != nil {
			return false, ErrSelectionProtocol
		}
		return setRevocation(ctx, tx, release, number, change.Action == "rollback")
	}
	siblings, err := readLifecyclePatches(ctx, tx, release, number)
	if err != nil {
		return false, err
	}
	if change.Action == "promote" || change.Action == "rollout" || change.Action == "rollforward" {
		for i, p := range siblings {
			if change.Platforms != nil && p.Platform != "" && !slices.Contains(change.Platforms, p.Platform) {
				continue
			}
			anyUploaded, complete, e := change.Verified.uploads(ctx, tx, p.ID, p.Platform)
			if e != nil {
				return false, e
			}
			siblings[i].Uploaded = complete || anyUploaded && p.Channel != ""
		}
	}
	selected, err := selectPatchPlatforms(ctx, tx, siblings, change)
	if err != nil {
		return false, err
	}
	for _, p := range selected {
		if !p.Uploaded && (change.Action == "promote" || change.Action == "rollout" || (change.Action == "rollforward" && p.IsRolledBack)) {
			return false, patchActionError("patch_upload_incomplete")
		}
	}
	if rollback {
		// A legacy admin rollback covered the number. Materialize it per ID before
		// restoring a subset so the other platforms stay revoked.
		if err = tx.exec(ctx, `UPDATE patches SET rolled_back=TRUE WHERE release_id=$1 AND number=$2
 AND EXISTS(SELECT 1 FROM rolled_back_patches WHERE release_id=$1 AND patch_number=$2)`, release, number); err != nil {
			return false, err
		}
		if err = tx.exec(ctx, "DELETE FROM rolled_back_patches WHERE release_id=$1 AND patch_number=$2", release, number); err != nil {
			return false, err
		}
		revoked := change.Action == "rollback"
		changed := false
		for _, p := range selected {
			if p.IsRolledBack == revoked {
				continue
			}
			if err = tx.exec(ctx, "UPDATE patches SET rolled_back=$1 WHERE id=$2", revoked, p.ID); err != nil {
				return false, err
			}
			changed = true
		}
		return changed, nil
	}
	if change.Action != "promote" && change.Action != "rollout" {
		return false, ErrPatchAction
	}
	var channel string
	if change.Action == "promote" {
		err = tx.row(ctx, "SELECT name FROM channels WHERE id=$1 AND app_id=$2", change.ChannelID, app.String()).Scan(&channel)
		if NoRow(err) {
			return false, patchActionError("channel_not_found")
		}
		if err != nil {
			return false, err
		}
	}
	now := time.Now().UTC()
	for _, p := range selected {
		current := 0.0
		if change.Action == "rollout" || channel == p.Channel {
			if p.PatchRollout == nil {
				return false, patchActionError("patch_not_on_channel")
			}
			current = p.Percentage
		}
		v, e := change.RolloutRequest.start(now, current)
		if e != nil {
			return false, e
		}
		raw, e := json.Marshal(v)
		if e != nil {
			return false, e
		}
		if change.Action == "promote" {
			var pending bool
			if e = tx.row(ctx, `SELECT EXISTS(SELECT 1 FROM build_uploads WHERE patch_id=$1 AND kind='asset')
 AND NOT EXISTS(SELECT 1 FROM patch_asset_manifests WHERE patch_id=$1)`, p.ID).Scan(&pending); e != nil {
				return false, e
			}
			if pending {
				return false, patchActionError("asset_manifest_not_committed")
			}
			if e = tx.exec(ctx, "DELETE FROM patch_channels WHERE patch_id=$1", p.ID); e != nil {
				return false, e
			}
			e = tx.exec(ctx, "INSERT INTO patch_channels(patch_id,channel_id,rollout) VALUES($1,$2,$3)", p.ID, change.ChannelID, string(raw))
		} else {
			e = tx.exec(ctx, `UPDATE patch_channels SET rollout=$1 WHERE patch_id=$2 AND channel_id=(SELECT id FROM channels WHERE app_id=$3 AND name=$4)`, string(raw), p.ID, app.String(), p.Channel)
		}
		if e != nil {
			return false, e
		}
	}
	return true, nil
}

func selectPatchPlatforms(ctx context.Context, tx selectionTx, siblings []LifecyclePatch, c PatchChange) ([]LifecyclePatch, error) {
	var selected []LifecyclePatch
	for _, p := range siblings {
		if c.Platforms != nil {
			if p.Platform == "" {
				// A legacy ID may own several platforms. A subset cannot safely change
				// the channel or rollback state of that shared ID.
				var count int
				if err := tx.row(ctx, `SELECT COUNT(DISTINCT platform),COALESCE(MIN(platform),'') FROM patch_artifacts WHERE patch_id=$1`, p.ID).Scan(&count, &p.Platform); err != nil {
					return nil, err
				}
				if count > 1 {
					return nil, patchActionError("patch_platforms_differ")
				}
			}
			if !slices.Contains(c.Platforms, p.Platform) {
				continue
			}
		}
		if c.Action == "rollout" && !p.Uploaded && c.Platforms == nil {
			continue
		}
		if len(selected) > 0 {
			first := selected[0]
			mixedChannel := (c.Action == "promote" || c.Action == "rollout") && first.Channel != p.Channel
			mixedState := (c.Action == "rollout" || c.Action == "rollforward") && first.IsRolledBack != p.IsRolledBack
			if c.Platforms == nil && (mixedChannel || mixedState) {
				return nil, patchActionError("patch_platforms_differ")
			}
			if c.Action == "rollout" && first.Channel != p.Channel {
				return nil, patchActionError("patch_platforms_on_several_tracks")
			}
		}
		selected = append(selected, p)
	}
	if c.Platforms != nil && len(c.Platforms) != len(selected) {
		return nil, patchActionError("patch_platform_not_found")
	}
	if len(selected) == 0 {
		return nil, patchActionError("patch_not_on_channel")
	}
	return selected, nil
}

func (s *SqliteStore) AllocatePatch(ctx context.Context, app uuid.UUID, a PatchAllocation) (PatchAllocationResult, error) {
	return allocatePatchForApp(ctx, s, app, a)
}
func (s *SqliteStore) ChangePatch(ctx context.Context, app uuid.UUID, c PatchChange) (bool, error) {
	return changeAppPatch(ctx, s, app, c)
}
func (s *SqliteStore) ListLifecyclePatches(ctx context.Context, release int) ([]LifecyclePatch, error) {
	return listLifecyclePatches(ctx, s, release)
}

func (s *PgStore) AllocatePatch(ctx context.Context, app uuid.UUID, a PatchAllocation) (PatchAllocationResult, error) {
	return allocatePatchForApp(ctx, s, app, a)
}
func (s *PgStore) ChangePatch(ctx context.Context, app uuid.UUID, c PatchChange) (bool, error) {
	return changeAppPatch(ctx, s, app, c)
}
func (s *PgStore) ListLifecyclePatches(ctx context.Context, release int) ([]LifecyclePatch, error) {
	return listLifecyclePatches(ctx, s, release)
}
