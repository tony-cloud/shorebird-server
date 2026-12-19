package db

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

type serviceOrganizationKey struct{}

var ErrServiceOrganization = errors.New("app outside service organization")

// WithServiceOrganization carries the authenticated organization's ID through
// every transaction in a request, including retries after external work.
func WithServiceOrganization(ctx context.Context, orgID int) context.Context {
	return context.WithValue(ctx, serviceOrganizationKey{}, orgID)
}

const releaseAppID = "(SELECT app_id FROM releases WHERE id=$1)"
const patchAppID = "(SELECT r.app_id FROM releases r JOIN patches p ON p.release_id=r.id WHERE p.id=$1)"

// Take the app lock before any release or child lock. RETURNING observes the
// owner after a concurrent transfer and holds it stable through commit. A write
// as the first statement also avoids SQLite deferred read-to-write upgrades.
func lockApp(ctx context.Context, tx selectionTx, appExpr string, id any, publishing bool) error {
	var owner int
	var archived bool
	err := tx.row(ctx, "UPDATE apps SET id=id WHERE id="+appExpr+" RETURNING organization_id, archived_at IS NOT NULL", id).Scan(&owner, &archived)
	if err != nil {
		return err
	}
	if orgID, service := ctx.Value(serviceOrganizationKey{}).(int); service && owner != orgID {
		return ErrServiceOrganization
	}
	if publishing && archived {
		return ErrAppArchived
	}
	return nil
}

// Human and device transactions that only need a release lock retain their
// existing lock scope. Service operations also serialize with app transfers.
func lockServiceReleaseApp(ctx context.Context, tx selectionTx, releaseID int) error {
	if _, service := ctx.Value(serviceOrganizationKey{}).(int); !service {
		return nil
	}
	return lockApp(ctx, tx, releaseAppID, releaseID, false)
}

func withAppWrite(ctx context.Context, store transactionStore, appID uuid.UUID, write func(selectionTx) error) error {
	return store.withTx(ctx, func(tx selectionTx) error {
		if _, service := ctx.Value(serviceOrganizationKey{}).(int); service {
			if err := lockGroupApp(ctx, tx, appID, false); err != nil {
				return err
			}
		}
		return write(tx)
	})
}
