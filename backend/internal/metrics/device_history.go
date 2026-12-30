package metrics

import (
	"context"
	"time"
)

// Span covers the latest continuous sequence with at least one confirmed
// address of this device. No interpolation across unobserved samples.
type Span struct {
	From  int64 `json:"from_ms,omitempty"`
	Until int64 `json:"until_ms,omitempty"`
	Split bool  `json:"split,omitempty"`
}

func (s Span) append(next Span) Span {
	if s.Until == 0 {
		return next
	}
	if s.Until != next.From || next.Split {
		next.Split = true
		return next
	}
	s.Until = next.Until
	return s
}

func (w *window) mergeOwnership(delta map[string]Span) {
	for id, span := range delta {
		if w.Ownership == nil {
			w.Ownership = make(map[string]Span)
		}
		previous, ok := w.Ownership[id]
		if !ok && len(w.Ownership) >= maxSources {
			w.Truncated = true
			continue
		}
		w.Ownership[id] = previous.append(span)
	}
}

// Total includes every attributed interval of this tier, including earlier
// ones before a gap. A nil total means no observation, never measured zero.
type DeviceHistory struct {
	Step  int64   `json:"step"`
	Total *Volume `json:"total"`
	Span
	Partial   bool `json:"partial"`
	Stale     bool `json:"stale"`
	Reset     bool `json:"reset"`
	Truncated bool `json:"truncated"`
}

func deviceRange(now time.Time, step int64) (int64, int64, error) {
	for _, t := range tiers {
		if t.seconds == step {
			to := (now.Unix()/step + 1) * step
			return to - step*t.rows, to, nil
		}
	}
	return 0, 0, ErrRange
}

func (s *Store) DeviceHistory(ctx context.Context, id string, now time.Time, step int64) (DeviceHistory, error) {
	from, to, err := deviceRange(now, step)
	h := DeviceHistory{Step: step}
	if err != nil || id == "" {
		return h, ErrRange
	}
	err = s.windows(ctx, from, to, step, func(w window) {
		h.Reset = h.Reset || w.Reset
		h.Truncated = h.Truncated || w.Truncated
		h.Partial = h.Partial || w.Unknown || w.Reset || w.Truncated
		found := false
		for _, e := range w.Entries {
			if e.Device != id {
				continue
			}
			if h.Total == nil {
				h.Total = &Volume{}
			}
			if !h.Total.add(e.Volume) {
				h.Truncated = true
				continue
			}
			found = true
		}
		if !found {
			return
		}
		span, ok := w.Ownership[id]
		// Earlier releases recorded attributed bytes but not exact timestamps.
		// Never extrapolate their start from the UTC bucket boundary.
		if !ok || span.From <= 0 || span.Until <= span.From || span.Until > now.UnixMilli() {
			h.Partial = true
			h.Span = Span{}
			return
		}
		h.Span = h.Span.append(span)
	})
	if err != nil {
		return DeviceHistory{}, err
	}
	h.Stale = !s.Available() || h.Until == 0 || now.Sub(time.UnixMilli(h.Until)) > 2*Interval
	h.Partial = h.Partial || h.Truncated || h.Stale || h.Split || h.From > from*1000
	return h, nil
}
