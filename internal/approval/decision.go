package approval

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/nikicat/secrets-dispatcher/internal/strs"
)

// How a request ended and who or what decided it. The API's wire carries them
// as two fields, resolution and by (ADR 0016).
type Decision struct {
	resolution Resolution
	by         decider
}

func (d Decision) Resolution() Resolution { return d.resolution }

func (d Decision) By() Decider { return Decider{d.by} }

func (d Decision) EndsPending() bool { return d.By().variant().endsPending() }

// Reports whether the user u made the decision.
func (d Decision) MadeBy(u User) bool { return d.by == decider(u) }

// Returns the error that a request ending as d fails with, or nil when d
// approves it.
func (d Decision) err() error { return d.By().variant().err(d.resolution) }

// Returns the resolution and the decider for the audit log.
func (d Decision) logAttrs() []slog.Attr {
	return append([]slog.Attr{slog.String("resolution", string(d.resolution))}, d.By().variant().logAttrs()...)
}

// Carries a decider as ADR 0016's tagged `by`. It wraps decider because
// encoding/json cannot decode into an interface.
type Decider struct{ by decider }

// Returns the decider. The zero value's is an empty otherDecider.
func (d Decider) variant() decider {
	if d.by == nil {
		return otherDecider{}
	}
	return d.by
}

// Names who or what decided a request, one variant for each kind of ADR 0016's
// `by`.
type decider interface {
	// Checks whether it ends a pending request, rather than settling a request at once.
	endsPending() bool
	// Returns the attributes that name the decider in the audit log.
	logAttrs() []slog.Attr
	wire() deciderWire
	// Returns the text that a frontend shows for the decider.
	label() string
	// Returns the error that a request it ended as res fails with, or nil when
	// res approves it.
	err(res Resolution) error
}

// A decider on the API's wire. A known decider's label is derived from it, so
// reading one ignores the label.
type deciderWire struct {
	Kind    deciderKind `json:"kind"`
	Surface Surface     `json:"surface,omitempty"`
	Rule    RuleLabel   `json:"rule,omitempty"`
	Name    string      `json:"name,omitempty"`
	Label   string      `json:"label"`
}

type deciderKind string

const (
	kindUser    deciderKind = "user"
	kindRule    deciderKind = "rule"
	kindSettled deciderKind = "settled"
	kindEnded   deciderKind = "ended"
)

// A surface through which the user decides a request (ADR 0007).
type Surface string

// The web UI, whose answers carry the session's name (ADR 0025).
const SurfaceWeb Surface = "web"

func (s Surface) label() string         { return "via " + string(s) }
func (s Surface) logAttrs() []slog.Attr { return []slog.Attr{slog.String("by", string(s))} }
func (s Surface) wire() deciderWire     { return deciderWire{Kind: kindUser, Surface: s} }

// A surface on the dispatcher's host, which answers without a session.
type HostSurface Surface

const (
	SurfaceNotification HostSurface = "notification"
	// The command-line client.
	SurfaceCLI HostSurface = "cli"
)

var hostSurfaces = []HostSurface{SurfaceNotification, SurfaceCLI}

// The name of a browser session, a slug given at login. History records an
// answer given in the web UI with the name of its session (ADR 0025).
type SessionName string

// Returns the attribute that names the session in a log line.
func (n SessionName) LogAttr() slog.Attr { return slog.String("session", string(n)) }

func (n *SessionName) UnmarshalText(text []byte) (err error) {
	*n, err = strs.ParseSlug[SessionName]("session name", string(text))
	return err
}

// The user as a decider, who answers through one of the surfaces (ADR 0007).
type User interface {
	decider
	user()
}

func (HostSurface) user() {}
func (SessionName) user() {}

// A decider, neither the user nor a rule, that ends a pending request.
type ender string

const (
	byExpiry    ender = "expiry"
	byCancelled ender = "cancelled"
	byShutdown  ender = "shutdown"
)

var enders = []ender{byExpiry, byCancelled, byShutdown}

// A decider, other than a rule, that settles a request at once.
type settler string

const (
	byBurst       settler = "burst"
	byDisabled    settler = "disabled"
	byNoSecret    settler = "no_secret"
	byNoOperation settler = "no_operation"
	byChromeDummy settler = "chrome_dummy"
)

var settlers = []settler{byBurst, byDisabled, byNoSecret, byNoOperation, byChromeDummy}

// A rule, by its label.
type ruleDecider RuleLabel

// A decider of a kind or name that a newer daemon sends and this build does
// not know. A frontend still shows the label it was sent (ADR 0016).
type otherDecider deciderWire

func (HostSurface) endsPending() bool       { return true }
func (SessionName) endsPending() bool       { return true }
func (ender) endsPending() bool             { return true }
func (settler) endsPending() bool           { return false }
func (ruleDecider) endsPending() bool       { return false }
func (otherDecider) endsPending() bool      { return false }
func (s HostSurface) logAttrs() []slog.Attr { return Surface(s).logAttrs() }
func (n SessionName) logAttrs() []slog.Attr {
	return append(SurfaceWeb.logAttrs(), n.LogAttr())
}
func (e ender) logAttrs() []slog.Attr   { return []slog.Attr{slog.String("by", string(e))} }
func (s settler) logAttrs() []slog.Attr { return []slog.Attr{slog.String("by", string(s))} }
func (r ruleDecider) logAttrs() []slog.Attr {
	return []slog.Attr{slog.String("by", string(kindRule)), slog.String("rule", string(r))}
}
func (o otherDecider) logAttrs() []slog.Attr {
	return []slog.Attr{slog.String("by", string(o.Kind)), slog.String("name", o.label())}
}
func (s HostSurface) wire() deciderWire { return Surface(s).wire() }
func (n SessionName) wire() deciderWire {
	w := SurfaceWeb.wire()
	w.Name = string(n)
	return w
}
func (e ender) wire() deciderWire        { return deciderWire{Kind: kindEnded, Name: string(e)} }
func (s settler) wire() deciderWire      { return deciderWire{Kind: kindSettled, Name: string(s)} }
func (r ruleDecider) wire() deciderWire  { return deciderWire{Kind: kindRule, Rule: RuleLabel(r)} }
func (o otherDecider) wire() deciderWire { return deciderWire(o) }
func (s HostSurface) label() string      { return Surface(s).label() }
func (n SessionName) label() string      { return SurfaceWeb.label() + " (" + string(n) + ")" }
func (e ender) label() string            { return string(e) }
func (s settler) label() string          { return string(s) }
func (r ruleDecider) label() string      { return "rule " + string(r) }
func (o otherDecider) label() string     { return o.Label }

func (HostSurface) err(res Resolution) error  { return res.err() }
func (SessionName) err(res Resolution) error  { return res.err() }
func (ender) err(res Resolution) error        { return res.err() }
func (settler) err(res Resolution) error      { return res.err() }
func (otherDecider) err(res Resolution) error { return res.err() }

// Returns the resolution's error wrapped with the rule's label, or nil when res
// approves. A denial errors with ErrDeniedByRule.
func (r ruleDecider) err(res Resolution) error {
	err := res.err()
	if res == ResolutionDenied {
		err = ErrDeniedByRule
	}
	if err == nil {
		return nil
	}
	return ruleError(err, RuleLabel(r))
}

func (d Decider) Label() string { return d.variant().label() }

func (d Decider) MarshalJSON() ([]byte, error) {
	by := d.variant()
	w := by.wire()
	w.Label = by.label()
	return json.Marshal(w)
}

// Parses the decider by its kind. A kind or name that this build does not know
// becomes an otherDecider. Errors when a rule decider names no rule.
func (d *Decider) UnmarshalJSON(b []byte) error {
	var w deciderWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	parse, ok := deciderParsers[w.Kind]
	if !ok {
		d.by = otherDecider(w)
		return nil
	}
	dec, err := parse(w)
	d.by = dec
	return err
}

// Parses a decider of each kind from its wire.
var deciderParsers = map[deciderKind]func(deciderWire) (decider, error){
	kindUser: func(w deciderWire) (decider, error) {
		switch {
		case w.Name == "":
			return oneOf(hostSurfaces, HostSurface(w.Surface), w), nil
		case w.Surface == SurfaceWeb:
			return SessionName(w.Name), nil
		default:
			return otherDecider(w), nil
		}
	},
	kindRule: func(w deciderWire) (decider, error) {
		if w.Rule == "" {
			return nil, errors.New("rule decider without a rule")
		}
		return ruleDecider(w.Rule), nil
	},
	kindSettled: func(w deciderWire) (decider, error) {
		return oneOf(settlers, settler(w.Name), w), nil
	},
	kindEnded: func(w deciderWire) (decider, error) {
		return oneOf(enders, ender(w.Name), w), nil
	},
}

// Returns d when known has it, and the otherDecider of its wire otherwise.
func oneOf[D interface {
	~string
	decider
}](known []D, d D, w deciderWire) decider {
	if !slices.Contains(known, d) {
		return otherDecider(w)
	}
	return d
}

func Approval(by User) Decision { return Decision{ResolutionApproved, by} }

func Denial(by User) Decision { return Decision{ResolutionDenied, by} }

// Returns DecisionCancelled, for a request that its client withdrew. History
// records the withdrawal, not the given user.
func Cancellation(User) Decision { return DecisionCancelled }

var (
	// Ends a request that its client withdrew or went away from.
	DecisionCancelled = Decision{ResolutionCancelled, byCancelled}
	decisionExpired   = Decision{ResolutionExpired, byExpiry}
	decisionShutdown  = Decision{ResolutionCancelled, byShutdown}
	decisionBurst     = Decision{ResolutionApproved, byBurst}
	// Approves every request of a disabled manager.
	decisionDisabled = Decision{ResolutionApproved, byDisabled}
	// Approves a call that reveals no secret (ADR 0018).
	decisionNoSecret = Decision{ResolutionApproved, byNoSecret}
	// Refuses a request that matches no declared operation (ADR 0019).
	decisionNoOperation = Decision{ResolutionRefused, byNoOperation}
	// Drops a Chrome dummy secret write (ADR 0018).
	decisionChromeDummy = Decision{ResolutionIgnored, byChromeDummy}
)

// Returns the decision that the rule makes.
func (r RuleMatch) decide() Decision {
	return Decision{r.Action.outcome(), ruleDecider(r.Label)}
}

// Returns err wrapped with the name of the rule that caused it.
func ruleError(err error, rule RuleLabel) error {
	return fmt.Errorf("%w: %s", err, rule)
}

// Returns the decision of a rule that an approval made, which approves.
func (r MadeRule) Decision() Decision {
	return r.match().decide()
}
