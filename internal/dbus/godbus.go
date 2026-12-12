package dbus

import godbus "github.com/godbus/dbus/v5"

// The godbus vocabulary the rest of the repo uses; nothing outside this package imports godbus.
type (
	ObjectPath       = godbus.ObjectPath
	Variant          = godbus.Variant
	Message          = godbus.Message
	Signal           = godbus.Signal
	Call             = godbus.Call
	Error            = godbus.Error
	Flags            = godbus.Flags
	HeaderField      = godbus.HeaderField
	MatchOption      = godbus.MatchOption
	RequestNameFlags = godbus.RequestNameFlags
	RequestNameReply = godbus.RequestNameReply
)

const (
	FlagNoAutoStart = godbus.FlagNoAutoStart

	FieldPath      = godbus.FieldPath
	FieldInterface = godbus.FieldInterface
	FieldMember    = godbus.FieldMember
	FieldSender    = godbus.FieldSender

	NameFlagAllowReplacement = godbus.NameFlagAllowReplacement
	NameFlagReplaceExisting  = godbus.NameFlagReplaceExisting
	NameFlagDoNotQueue       = godbus.NameFlagDoNotQueue

	RequestNameReplyPrimaryOwner = godbus.RequestNameReplyPrimaryOwner
	RequestNameReplyInQueue      = godbus.RequestNameReplyInQueue
	RequestNameReplyAlreadyOwner = godbus.RequestNameReplyAlreadyOwner
)

var ErrClosed = godbus.ErrClosed

func MakeVariant(v any) Variant { return godbus.MakeVariant(v) }

func Store(src []any, dest ...any) error { return godbus.Store(src, dest...) }
