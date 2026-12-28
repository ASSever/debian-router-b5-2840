package configplan

import (
	"errors"
	"slices"
)

// PreparationOrder folds comparison rows into one node per owner. An
// unchanged prerequisite must be supplied by a trusted observation.
func (c Comparison) PreparationOrder(available map[string]bool) ([]string, error) {
	deps := make(map[string][]string)
	var owners []string
	for _, row := range c.Rows {
		if row.Owner == "" {
			return nil, errors.New("missing comparison owner")
		}
		if _, ok := deps[row.Owner]; !ok {
			owners = append(owners, row.Owner)
		}
		deps[row.Owner] = append(deps[row.Owner], row.Requires...)
	}
	order := make([]string, 0, len(owners))
	visiting := map[string]bool{}
	done := map[string]bool{}
	var visit func(string) error
	visit = func(owner string) error {
		if done[owner] {
			return nil
		}
		if visiting[owner] {
			return errors.New("cyclic preparation dependencies")
		}
		required, ok := deps[owner]
		if !ok {
			if available[owner] && owner != "" {
				return nil
			}
			return errors.New("unresolved preparation dependency")
		}
		visiting[owner] = true
		// Repeated rows may introduce additional edges for the same owner.
		slices.Sort(required)
		for _, dep := range slices.Compact(required) {
			if err := visit(dep); err != nil {
				return err
			}
		}
		visiting[owner] = false
		done[owner] = true
		order = append(order, owner)
		return nil
	}
	slices.Sort(owners)
	for _, owner := range owners {
		if err := visit(owner); err != nil {
			return nil, err
		}
	}
	return order, nil
}
