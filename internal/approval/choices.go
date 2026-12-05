package approval

import (
	"encoding/json"
	"errors"
)

// Names one answer that the user can give to a request.
type ChoiceID string

const (
	ChoiceApprove     ChoiceID = "approve"
	ChoiceAutoApprove ChoiceID = "auto_approve"
	ChoiceDeny        ChoiceID = "deny"
)

// One answer that the user can give to a request (ADR 0016). Only the
// auto-approve choice has a scope, the one its rule gets (ADR 0004).
type Choice struct {
	id    ChoiceID
	scope AutoApproveScope
}

func ApproveChoice() Choice { return Choice{id: ChoiceApprove} }
func DenyChoice() Choice    { return Choice{id: ChoiceDeny} }

func AutoApproveChoice(scope AutoApproveScope) Choice {
	return Choice{id: ChoiceAutoApprove, scope: scope}
}

func (c Choice) ID() ChoiceID { return c.id }

// Returns the scope of the rule that the choice adds, or false for a choice
// that adds no rule.
func (c Choice) Scope() (AutoApproveScope, bool) {
	return c.scope, c.id == ChoiceAutoApprove
}

// Returns approve, then approve with auto-approve when the request is
// AutoApprovable, then deny.
func (r *Request) Choices() []Choice {
	choices := []Choice{ApproveChoice()}
	if scope, err := r.AutoApproveScope(); err == nil {
		choices = append(choices, AutoApproveChoice(scope))
	}
	return append(choices, DenyChoice())
}

// The JSON form of a Choice.
type choiceWire struct {
	ID    ChoiceID          `json:"id"`
	Scope *AutoApproveScope `json:"scope,omitempty"`
}

func (c Choice) MarshalJSON() ([]byte, error) {
	w := choiceWire{ID: c.id}
	if scope, ok := c.Scope(); ok {
		w.Scope = &scope
	}
	return json.Marshal(w)
}

// Keeps an id that this build does not know, so that a frontend still shows it
// (ADR 0016). Errors when the auto-approve choice has no scope.
func (c *Choice) UnmarshalJSON(data []byte) error {
	var w choiceWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	switch w.ID {
	case ChoiceApprove:
		*c = ApproveChoice()
	case ChoiceDeny:
		*c = DenyChoice()
	case ChoiceAutoApprove:
		if w.Scope == nil {
			return errors.New("the auto_approve choice has no scope")
		}
		*c = AutoApproveChoice(*w.Scope)
	default:
		*c = Choice{id: w.ID}
	}
	return nil
}
