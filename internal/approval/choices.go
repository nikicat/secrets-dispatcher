package approval

import (
	"encoding/json"
	"errors"
)

// Names one answer that the user can give to a request.
type ChoiceID string

const (
	ChoiceApprove ChoiceID = "approve"
	ChoiceAddRule ChoiceID = "add_rule"
	ChoiceDeny    ChoiceID = "deny"
)

// One answer that the user can give to a request (ADR 0016). Only the
// add_rule choice has a rule, the one it adds (ADR 0004).
type Choice struct {
	id   ChoiceID
	rule Rule
}

func ApproveChoice() Choice { return Choice{id: ChoiceApprove} }
func DenyChoice() Choice    { return Choice{id: ChoiceDeny} }

func AddRuleChoice(rule Rule) Choice {
	return Choice{id: ChoiceAddRule, rule: rule}
}

func (c Choice) ID() ChoiceID { return c.id }

// Returns the rule that the choice adds, without its expiry, or false for a
// choice that adds no rule.
func (c Choice) Rule() (Rule, bool) {
	return c.rule, c.id == ChoiceAddRule
}

// Returns approve, add_rule when the request earns a temporary rule, and deny,
// in that order.
func (r *Request) Choices() []Choice {
	choices := []Choice{ApproveChoice()}
	if rule, err := r.EarnedRule(); err == nil {
		choices = append(choices, AddRuleChoice(rule))
	}
	return append(choices, DenyChoice())
}

// The JSON form of a Choice.
type choiceWire struct {
	ID   ChoiceID `json:"id"`
	Rule *Rule    `json:"rule,omitempty"`
}

func (c Choice) MarshalJSON() ([]byte, error) {
	w := choiceWire{ID: c.id}
	if rule, ok := c.Rule(); ok {
		w.Rule = &rule
	}
	return json.Marshal(w)
}

// Keeps an id that this build does not know, so that a frontend still shows it
// (ADR 0016). Errors when the add_rule choice has no rule.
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
	case ChoiceAddRule:
		if w.Rule == nil {
			return errors.New("the add_rule choice has no rule")
		}
		*c = AddRuleChoice(*w.Rule)
	default:
		*c = Choice{id: w.ID}
	}
	return nil
}
