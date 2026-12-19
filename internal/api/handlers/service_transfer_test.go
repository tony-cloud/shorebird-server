package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/shorebird-server/internal/db"
)

type transferBeforeChannelStore struct {
	db.Store
	transfer func()
}

func (s transferBeforeChannelStore) CreateChannel(ctx context.Context, app uuid.UUID, name string) (*db.ChannelRow, error) {
	s.transfer()
	return s.Store.CreateChannel(ctx, app, name)
}

func TestServiceChannelTransfer(t *testing.T) {
	f := newAPIFixture(t)
	creator := f.serviceCreator(t)
	developer := f.issueServiceCredential(t, creator, "developer")
	dest, err := f.db.CreateOrganization(t.Context(), "Destination", "team")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.AddUserToOrganization(t.Context(), f.ownerID, dest, "admin"); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/apps/" + f.app.ID.String()
	store := transferBeforeChannelStore{Store: f.db, transfer: func() {
		f.appRequest(t, "PATCH", path+"/transfer", creator, fmt.Sprintf(`{"organization_id":%d}`, dest), 204)
	}}
	router := NewRouter(f.auth, store, f.objects, nil, "", PatchDeliveryConfig{})
	const body = `{"channel":"beta"}`
	req := httptest.NewRequest(http.MethodPost, path+"/channels", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+developer.token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("stale channel request returned %d %s", w.Code, w.Body)
	}
	if _, err := f.db.GetChannelByAppIDAndName(t.Context(), f.app.ID, "beta"); !db.NoRow(err) {
		t.Fatalf("channel lookup after denial returned %v", err)
	}
	f.app.OrganizationID = dest
	current := f.issueServiceCredential(t, creator, "developer")
	f.appRequest(t, "POST", path+"/channels", current.token, body, 201)
}

func TestServiceV3Transfer(t *testing.T) {
	f := newServiceFixture(t, newAPIFixture(t), true)
	creator := f.serviceCreator(t)
	developer := f.issueServiceCredential(t, creator, "developer")
	dest, err := f.db.CreateOrganization(t.Context(), "Destination", "team")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.AddUserToOrganization(t.Context(), f.ownerID, dest, "admin"); err != nil {
		t.Fatal(err)
	}
	release, err := f.db.GetReleaseByAppIDAndVersion(t.Context(), f.app.ID, "v3")
	if err != nil {
		t.Fatal(err)
	}
	source := f.app.OrganizationID
	f.fault.inject(1, func(ctx context.Context, id int, callback func(*db.AuthorityTx) error) error {
		if err := f.db.UpdateAppOrganization(t.Context(), f.app.ID, source, dest); err != nil {
			return err
		}
		return f.db.AuthorityTransaction(ctx, id, callback)
	})
	body := f.mut(obj{})
	path := f.path + "/patches"
	if got := f.call(t, "POST", path, developer.token, body, 403)["code"]; got != "entitlement_denied" {
		t.Fatalf("stale reservation returned %v", got)
	}
	var patches, receipts int
	err = f.db.AuthorityTransaction(t.Context(), release.ID, func(tx *db.AuthorityTx) error {
		return tx.Row(`SELECT (SELECT COUNT(*) FROM patches WHERE release_id=$1),
			(SELECT COUNT(*) FROM v3_receipts WHERE release_id=$1 AND request_id=$2)`,
			release.ID, body["request_id"]).Scan(&patches, &receipts)
	})
	if err != nil || patches != 0 || receipts != 0 {
		t.Fatalf("stale reservation left %d patches and %d receipts, error %v", patches, receipts, err)
	}
	f.app.OrganizationID = dest
	current := f.issueServiceCredential(t, creator, "developer")
	if got := f.call(t, "POST", path, current.token, body, 200)["patch_number"]; got != "1" {
		t.Fatalf("new owner received patch number %v", got)
	}
}

type beforeReleaseDeleteStore struct {
	db.Store
	before func()
}

func (s beforeReleaseDeleteStore) DeleteRelease(ctx context.Context, id int) error {
	s.before()
	return s.Store.DeleteRelease(ctx, id)
}

func TestServiceConcurrentReleaseDelete(t *testing.T) {
	f := newAPIFixture(t)
	creator := f.serviceCreator(t)
	developer := f.issueServiceCredential(t, creator, "developer")
	path := fmt.Sprintf("/api/v1/apps/%s/releases/%d", f.app.ID, f.release.ID)
	doDelete := func(before func(), want int) {
		t.Helper()
		store := beforeReleaseDeleteStore{Store: f.db, before: before}
		router := NewRouter(f.auth, store, f.objects, nil, "", PatchDeliveryConfig{})
		req := httptest.NewRequest(http.MethodDelete, path, nil)
		req.Header.Set("Authorization", "Bearer "+developer.token)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("release deletion returned %d %s, want %d", w.Code, w.Body, want)
		}
	}
	dest, err := f.db.CreateOrganization(t.Context(), "Destination", "team")
	if err != nil {
		t.Fatal(err)
	}
	doDelete(func() {
		if err := f.db.UpdateAppOrganization(t.Context(), f.app.ID, f.app.OrganizationID, dest); err != nil {
			t.Fatal(err)
		}
	}, 403)
	if err := f.db.UpdateAppOrganization(t.Context(), f.app.ID, dest, f.app.OrganizationID); err != nil {
		t.Fatal(err)
	}
	doDelete(func() {
		f.appRequest(t, "DELETE", path, creator, "", 204)
	}, 204)
}
