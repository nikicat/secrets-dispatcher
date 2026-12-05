package daemon

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
)

// The daemon's startup parameters.
type Config struct {
	Bus Bus

	// The version that GetVersion reports.
	Version string
}

// The bus that the daemon registers on.
type Bus interface {
	Connect() (*dbus.Conn, error)
}

type SystemBus struct{}

// The bus at a D-Bus address, such as unix:path=/run/dbus/system_bus_socket.
type BusAt string

func (SystemBus) Connect() (*dbus.Conn, error) { return dbus.ConnectSystemBus() }
func (a BusAt) Connect() (*dbus.Conn, error)   { return dbus.Connect(string(a)) }

// Registers the daemon on D-Bus, sends READY=1 via sd-notify, and serves until
// the given context ends.
func Run(ctx context.Context, cfg Config) error {
	conn, err := cfg.Bus.Connect()
	if err != nil {
		return fmt.Errorf("connect to D-Bus: %w", err)
	}
	defer conn.Close()

	if err := exportDispatcher(conn, NewDispatcher(cfg.Version)); err != nil {
		return err
	}

	reply, err := conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("request bus name %q: %w", BusName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("not primary owner of %q (reply=%d); policy rejected or name already taken", BusName, reply)
	}

	slog.Info("daemon ready", "bus_name", BusName)

	SdNotify("READY=1")

	<-ctx.Done()

	slog.Info("daemon shutting down")
	return nil
}

// Exports the dispatcher at ObjectPath, with the Introspectable interface that
// busctl introspect needs to describe it.
func exportDispatcher(conn *dbus.Conn, d *Dispatcher) error {
	if err := conn.Export(d, ObjectPath, string(Interface)); err != nil {
		return fmt.Errorf("export dispatcher: %w", err)
	}
	node := &introspect.Node{
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			{Name: string(Interface), Methods: introspect.Methods(d)},
		},
	}
	if err := conn.Export(introspect.NewIntrospectable(node), ObjectPath, string(dbustypes.IntrospectableInterface)); err != nil {
		return fmt.Errorf("export introspectable: %w", err)
	}
	return nil
}
