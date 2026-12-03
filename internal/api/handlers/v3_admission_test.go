package handlers

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"testing"
	"time"

	"github.com/shorebird-server/internal/db"
	v3 "github.com/shorebird-server/internal/selection/v3"
	"github.com/shorebird-server/internal/storage"
)

func addSignerHistory(delegation obj, key, role string) {
	history := elems(delegation["role_history"])
	history = append(history, obj{"key_id": key, "role": role})
	sort.Slice(history, func(i, j int) bool { return val(history[i], "key_id") < val(history[j], "key_id") })
	delegation["role_history"] = history
}

func (f *serviceFixture) releaseAdmission(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	rid := get(f.db.GetReleaseByAppIDAndVersion(ctx, f.app.ID, "v3")).ID
	path := f.path + "/update-authority"
	replaceHead := func(doc string, delegation obj) {
		t.Helper()
		err := f.db.AuthorityTransaction(ctx, rid, func(tx *db.AuthorityTx) error {
			return tx.Exec(`UPDATE v3_authorities SET document=$1,digest=$2 WHERE release_id=$3 AND generation=1`, doc, v3.Hash(v3.Canonical(delegation)), rid)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	expired := clone(f.delegation)
	expired["issued_at"] = dec(time.Now().Add(-2 * time.Minute).Unix())
	expired["expires_at"] = dec(time.Now().Add(-time.Minute).Unix())
	expiredEnvelope := f.root.env("update-delegation", expired)
	replaceHead(`{"trust":null}`, expired)
	f.call(t, "GET", path, f.owner, nil, 400)
	forged := obj{"trust": f.trust, "delegation": newSigner(t).env("update-delegation", expired)}
	replaceHead(data(forged), expired)
	if got := f.call(t, "GET", path, f.owner, nil, 409); got["code"] != "trust_unverified" {
		t.Fatal("an untrusted head did not return a trust error", got)
	}
	replaceHead(data(obj{"trust": f.trust, "delegation": expiredEnvelope}), expired)
	historical := f.call(t, "GET", path, f.owner, nil, 200)
	if !same(historical["delegation"], expiredEnvelope) || elems(historical["targets"])[0]["target_id"] != f.tid {
		t.Fatal("expired editor head lost the signed delegation or package association")
	}
	if got := f.check(t, 409); got["code"] != "trust_expired" {
		t.Fatal("expired head authorized a device check", got)
	}

	next := clone(f.delegation)
	next["generation"] = "2"
	secondPatchKey, secondOnlineKey := newSigner(t), newSigner(t)
	addSignerHistory(next, secondPatchKey.id, "patch-artifact")
	f.call(t, "PUT", path, f.owner, obj{"expected_generation": "1", "expected_delegation_sha256": v3.Hash(v3.Canonical(expired)), "trust": f.trust, "delegation": f.root.env("update-delegation", next), "packages": []any{}}, 200)
	f.delegation = next
	f.cas = obj{"expected_generation": "2", "expected_delegation_sha256": v3.Hash(v3.Canonical(next))}

	second := clone(f.release)
	second["release_version"] = "v3-second"
	created := f.call(t, "POST", f.appPath+"/releases", f.owner, obj{"version": second["release_version"], "flutter_revision": "test", "selection_protocol": 3}, 201)
	secondPath := f.appPath + "/releases/" + fmt.Sprint(created["release"].(obj)["id"])
	secondAuthority := secondPath + "/update-authority"
	if got := f.call(t, "GET", secondAuthority, f.owner, nil, 404); got["code"] != "not_found" {
		t.Fatal("missing editor head did not return not_found", got)
	}
	f.call(t, "GET", secondAuthority, f.outsider, nil, 403)
	primary := []byte("unique archive for the second release")
	target, yaml := f.compiledPackage(t, second, primary, nil)
	pkg := f.uploadReleaseArtifact(t, secondPath, val(target, "platform"), val(target, "arch"), primary)
	pkgID := fmt.Sprint(pkg["id"])
	body := obj{"expected_generation": "0", "expected_delegation_sha256": nil, "trust": f.trust, "packages": []any{obj{
		"target_id": v3.TargetID(second, target), "release_artifact_id": pkgID, "supplement_artifact_id": nil, "compiled_yaml": base64.StdEncoding.EncodeToString(yaml),
	}}}
	secondDelegation := clone(next)
	secondDelegation["generation"] = "1"
	secondDelegation["release"] = second
	secondDelegation["targets"] = []any{target}
	addSignerHistory(secondDelegation, secondOnlineKey.id, "online-selection")
	secondRoles := secondDelegation["roles"].(obj)
	roleEntry := func(role string, signer testSigner) obj {
		entry := clone(elems(secondRoles[role])[0])
		for name, value := range signer.entry() {
			entry[name] = value
		}
		return entry
	}
	secondRoles["patch-artifact"] = []any{roleEntry("patch-artifact", secondPatchKey)}
	secondRoles["online-selection"] = []any{roleEntry("online-selection", secondOnlineKey)}

	// The earlier trust bundle still authenticates the package, while the new trust revokes its build signer.
	replacementBuild := newSigner(t)
	buildPayload := get(base64.StdEncoding.DecodeString(val(f.trust["delegations"].(obj), "payload")))
	delegates := readObj(string(buildPayload))
	delegates["version"] = 2
	delegates["revoked_key_ids"] = []any{f.build.id}
	buildKey := elems(delegates["roles"].(obj)["build-manifest"])[0]
	for name, value := range replacementBuild.entry() {
		buildKey[name] = value
	}
	currentTrust := clone(f.trust)
	currentTrust["delegations"] = f.root.env("release-delegations", delegates)
	learnRevocation := func(delegation obj) obj {
		revoked := clone(delegation)
		revoked["build_delegations_version"] = "2"
		revoked["build_delegations_sha256"] = v3.Hash(v3.Canonical(delegates))
		revoked["revoked_key_ids"] = []any{f.build.id}
		addSignerHistory(revoked, replacementBuild.id, "build-manifest")
		return revoked
	}
	revokedBody := clone(body)
	revokedBody["trust"] = currentTrust
	revokedBody["delegation"] = f.root.env("update-delegation", learnRevocation(secondDelegation))
	if got := f.call(t, "PUT", secondAuthority, f.owner, revokedBody, 403); got["code"] != "signer_revoked" {
		t.Fatal("new target signed by a revoked build signer did not return signer_revoked", got)
	}
	immutable := storage.ImmutableName("packages", v3.Hash(primary))
	if r, err := f.objects.GetObject(ctx, immutable, false); !errors.Is(err, fs.ErrNotExist) {
		if r != nil {
			r.Close()
		}
		t.Fatal("revoked package was promoted or immutable absence could not be verified", err)
	}
	secondID := get(f.db.GetReleaseByAppIDAndVersion(ctx, f.app.ID, val(second, "release_version"))).ID
	var targetCount, changedArtifacts int
	err := f.db.AuthorityTransaction(ctx, secondID, func(tx *db.AuthorityTx) error {
		if err := tx.Row(`SELECT COUNT(*) FROM v3_targets WHERE release_id=$1`, secondID).Scan(&targetCount); err != nil {
			return err
		}
		return tx.Row(`SELECT COUNT(*) FROM release_artifacts WHERE release_id=$1 AND storage_key=$2`, secondID, immutable).Scan(&changedArtifacts)
	})
	if err != nil || targetCount != 0 || changedArtifacts != 0 {
		t.Fatalf("revoked package changed registration state, targets %d, artifacts %d, error %v", targetCount, changedArtifacts, err)
	}
	f.call(t, "GET", secondAuthority, f.owner, nil, 404)

	shared := clone(secondDelegation)
	shared["roles"].(obj)["online-selection"] = next["roles"].(obj)["online-selection"]
	body["delegation"] = f.root.env("update-delegation", shared)
	if got := f.call(t, "PUT", secondAuthority, f.owner, body, 403); got["code"] != "signer_role" {
		t.Fatal("active online key was shared across releases", got)
	}
	body["delegation"] = f.root.env("update-delegation", secondDelegation)
	f.call(t, "PUT", secondAuthority, f.owner, body, 200)
	f.call(t, "GET", secondAuthority, f.owner, nil, 200)

	orig := f.check(t, 200)["grant"].(obj)
	f.enroll(t)
	patch := f.patch(t, "A", "0")
	f.call(t, "POST", f.path+"/selections", f.owner, f.assignBody(orig, "pro", patch.cap), 200)
	paid := f.check(t, 200)
	if paid["delivery"] == nil {
		t.Fatal("existing package had no patch before its signer was revoked")
	}
	revoked := learnRevocation(next)
	revoked["generation"] = "3"
	rotation := clone(f.cas)
	rotation["delegation"] = f.root.env("update-delegation", revoked)
	rotation["trust"] = currentTrust
	rotation["packages"] = []any{}
	f.call(t, "PUT", path, f.owner, rotation, 200)
	base := f.check(t, 200)
	if base["delivery"] != nil || base["grant"].(obj)["statement_sha256"] != nil {
		t.Fatal("previously admitted target delivered a patch after its build signer was revoked")
	}
}
