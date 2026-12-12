// Package secretservice is the daemon's own client of the backend Secret
// Service. The HTTP proxy keeps its CAs and secrets there (ADR 0014).
package secretservice

import (
	"context"
	"errors"
	"fmt"

	"github.com/godbus/dbus/v5"

	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

var (
	// Reports that no item has the attributes that a read asked for.
	ErrNoItem = errors.New("no item")
	// Reports that the item or collection is locked. The client shows no
	// unlock prompt.
	ErrLocked = errors.New("locked")
)

type Client struct{ conn *dbus.Conn }

func NewClient(conn *dbus.Conn) Client { return Client{conn} }

// Returns the secret of an unlocked item with the attributes. Errors with
// ErrNoItem when no item has them, and ErrLocked when only locked ones do.
func (c Client) Read(ctx context.Context, attrs dbustypes.Attributes) ([]byte, error) {
	var unlocked, locked []dbus.ObjectPath
	if err := c.object(dbustypes.ServicePath).CallWithContext(ctx, dbustypes.ServiceInterface.Member("SearchItems"), 0, attrs).Store(&unlocked, &locked); err != nil {
		return nil, err
	}
	if len(unlocked) == 0 {
		if len(locked) > 0 {
			return nil, lockedErr(attrs)
		}
		return nil, fmt.Errorf("%w with %s", ErrNoItem, attrs)
	}
	session, err := c.openSession(ctx)
	if err != nil {
		return nil, err
	}
	defer c.closeSession(session)
	var secret dbustypes.Secret
	err = c.object(unlocked[0]).CallWithContext(ctx, dbustypes.ItemInterface.Member("GetSecret"), 0, session).Store(&secret)
	return secret.Value, lockedAs(err, unlocked[0])
}

// Stores value in the default collection, replacing the item with the same
// attributes. Errors with ErrLocked when the collection is locked.
func (c Client) Store(ctx context.Context, props dbustypes.ItemProperties, value []byte, contentType string) error {
	var collection dbus.ObjectPath
	if err := c.object(dbustypes.ServicePath).CallWithContext(ctx, dbustypes.ServiceInterface.Member("ReadAlias"), 0, string(dbustypes.DefaultAlias)).Store(&collection); err != nil {
		return err
	}
	if collection == dbustypes.NoObject {
		return errors.New("the Secret Service has no default collection")
	}
	session, err := c.openSession(ctx)
	if err != nil {
		return err
	}
	defer c.closeSession(session)
	secret := dbustypes.Secret{Session: session, Value: value, ContentType: contentType}
	var item, prompt dbus.ObjectPath
	if err := c.object(collection).CallWithContext(ctx, dbustypes.CollectionInterface.Member("CreateItem"), 0, props.Variants(), secret, true).Store(&item, &prompt); err != nil {
		return lockedAs(err, collection)
	}
	if prompt != dbustypes.NoObject {
		return lockedErr(collection)
	}
	return nil
}

// Returns ErrLocked, naming the object, when err is an IsLocked reply. A
// backend may reply IsLocked instead of returning a prompt. Returns other
// errors unchanged.
func lockedAs(err error, object dbus.ObjectPath) error {
	if dbustypes.IsLocked.Is(err) {
		return lockedErr(object)
	}
	return err
}

func lockedErr(what any) error { return fmt.Errorf("%v: %w", what, ErrLocked) }

func (c Client) openSession(ctx context.Context) (dbus.ObjectPath, error) {
	var output dbus.Variant
	var session dbus.ObjectPath
	err := c.object(dbustypes.ServicePath).CallWithContext(ctx, dbustypes.ServiceInterface.Member("OpenSession"), 0, string(dbustypes.AlgorithmPlain), dbus.MakeVariant("")).Store(&output, &session)
	return session, err
}

func (c Client) closeSession(session dbus.ObjectPath) {
	c.object(session).Call(dbustypes.SessionInterface.Member("Close"), 0) //nolint:errcheck // the backend drops it with the connection anyway
}

func (c Client) object(path dbus.ObjectPath) dbus.BusObject {
	return c.conn.Object(string(dbustypes.ServiceName), path)
}
