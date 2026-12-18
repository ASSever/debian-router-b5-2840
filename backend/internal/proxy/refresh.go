package proxy

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"time"
)

func (s Subscription) SourceIndex(id string) int {
	return slices.IndexFunc(s.Report.Sources, func(src Source) bool { return src.ID == id })
}

func (s *Subscription) Remember(id, address string, internal bool, minutes int, now time.Time) error {
	i := s.SourceIndex(id)
	if i < 0 || minutes < 0 || minutes > 10080 || address == "" {
		return ErrInvalidSubscription
	}
	if s.Feeds == nil {
		s.Feeds = make(map[string]string)
	}
	s.Feeds[id] = address
	src := &s.Report.Sources[i]
	src.Managed = true
	src.Internal = internal
	src.Interval = minutes
	src.Last = now.Unix()
	src.Next = nextAttempt(now, minutes, 0)
	return nil
}

func (s *Subscription) Schedule(id string, minutes int, now time.Time) error {
	i := s.SourceIndex(id)
	if i < 0 || s.Feeds[id] == "" || minutes < 0 || minutes > 10080 {
		return ErrInvalidSubscription
	}
	src := &s.Report.Sources[i]
	src.Interval = minutes
	src.Next = nextAttempt(now, minutes, src.Failures)
	s.Report.ID = rand.Text()
	return nil
}

func nextAttempt(now time.Time, minutes, failures int) int64 {
	if minutes == 0 {
		return 0
	}
	delay := min(minutes<<min(max(failures, 0), 6), 10080)
	return now.Add(time.Duration(delay) * time.Minute).Unix()
}

func (s Subscription) Due(now time.Time) string {
	for _, src := range s.Report.Sources {
		if src.Interval >= 1 && src.Interval <= 10080 && src.Next > 0 && src.Next <= now.Unix() && s.Feeds[src.ID] != "" {
			return src.ID
		}
	}
	return ""
}

// Refresh never applies an agent profile. Any rejected row invalidates the
// complete refresh. Failed attempts update only public scheduling metadata.
func (s Subscription) Refresh(ctx context.Context, id string, now time.Time, active func(context.Context) (Profile, error)) (Subscription, error) {
	i := s.SourceIndex(id)
	if i < 0 || s.Feeds[id] == "" {
		return s, ErrInvalidSubscription
	}
	src := s.Report.Sources[i]
	if src.Last > 0 && now.Unix()-src.Last < 10 {
		return s, ErrRefreshLimited
	}
	body, err := FetchSource(ctx, s.Feeds[id], src.Internal)
	var parsed Subscription
	if err == nil {
		parsed, err = Parse(body)
		if err == nil && (parsed.Report.Rejected != 0 || parsed.Report.Imported == 0) {
			err = ErrInvalidSubscription
		}
	}
	if err == nil {
		var p Profile
		p, err = active(ctx)
		if err == nil {
			var candidate Subscription
			candidate, err = s.EditSource(id, "", &parsed, p)
			if err == nil {
				err = candidate.Remember(id, s.Feeds[id], src.Internal, src.Interval, now)
				if err == nil {
					return candidate, nil
				}
			}
		}
	}
	if ctx.Err() != nil {
		return s, ErrFetchFailed
	}
	src.Failures = min(7, src.Failures+1)
	src.Next = nextAttempt(now, src.Interval, src.Failures)
	src.Last = now.Unix()
	src.Failure = "subscription_fetch_failed"
	for _, allowed := range []error{ErrInvalidURL, ErrSubscriptionTooLarge, ErrServerInUse, ErrInvalidSubscription, ErrProfileUnavailable} {
		if errors.Is(err, allowed) {
			src.Failure = allowed.Error()
			break
		}
	}
	s.Report.Sources = slices.Clone(s.Report.Sources)
	s.Report.Sources[i] = src
	return s, err
}

var ErrRefreshLimited = errors.New("refresh_limited")
