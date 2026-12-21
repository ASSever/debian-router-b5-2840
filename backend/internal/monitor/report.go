package monitor

import (
	"context"
	"math"
	"sync/atomic"
	"time"
)

type Quality struct {
	Attempts  int       `json:"attempts"`
	Successes int       `json:"successes"`
	Timeouts  int       `json:"timeouts"`
	Loss      float64   `json:"loss_percent"`
	Latency   *float64  `json:"latency_ms"`
	Jitter    *float64  `json:"jitter_ms"`
	Next      time.Time `json:"next"`
}

type Report struct {
	Incomplete bool               `json:"incomplete"`
	Editable   bool               `json:"editable"`
	Events     []Event            `json:"events"`
	At         time.Time          `json:"at"`
	Revision   string             `json:"revision"`
	Config     Config             `json:"config"`
	History    []Sample           `json:"history"`
	Quality    map[string]Quality `json:"quality"`
	Stale      bool               `json:"stale"`
}

// Latest twenty attempts in the report window. A gap does not count as a probe.
func summarize(history []Sample, name, revision string) Quality {
	var q Quality
	var total, diff, prev float64
	for _, s := range history {
		if s.Target != name || s.Revision != revision {
			continue
		}
		q.Attempts++
		if s.TimedOut {
			q.Timeouts++
		}
		if s.Result == OK {
			latency := float64(s.DurationMS)
			total += latency
			if q.Successes > 0 {
				diff += math.Abs(latency - prev)
			}
			prev = latency
			q.Successes++
		}
		if q.Attempts == 20 {
			break
		}
	}
	if q.Attempts > 0 {
		q.Loss = 100 * float64(q.Attempts-q.Successes) / float64(q.Attempts)
	}
	if q.Successes > 0 {
		mean := total / float64(q.Successes)
		q.Latency = &mean
	}
	if q.Successes > 1 {
		jitter := diff / float64(q.Successes-1)
		q.Jitter = &jitter
	}
	return q
}

type Scheduler struct {
	file     string
	current  atomic.Pointer[Config]
	Wake     chan struct{}
	report   atomic.Pointer[Report]
	cfg      Config
	prober   Prober
	next     map[string]time.Time
	failures map[string]int
}

func NewScheduler(cfg Config) *Scheduler {
	return &Scheduler{Wake: make(chan struct{}, 1), cfg: cfg, prober: NewProber(cfg), next: make(map[string]time.Time), failures: make(map[string]int)}
}

func (s *Scheduler) record(row Sample, now time.Time) {
	count := s.failures[row.Target]
	if row.Result == OK {
		count = 0
	} else {
		count = min(3, count+1)
	}
	s.failures[row.Target] = count
	s.next[row.Target] = now.Add(time.Duration(s.cfg.IntervalSeconds<<count) * time.Second)
}

func (s *Scheduler) Tick(ctx context.Context, h *History, dir string) error {
	if cfg := s.current.Load(); cfg != nil && cfg.Revision() != s.prober.revision {
		s.cfg = *cfg
		s.prober = NewProber(*cfg)
		clear(s.next)
		clear(s.failures)
	}
	var due []Target
	for _, t := range s.cfg.Targets {
		if !s.next[t.Name].After(time.Now()) {
			due = append(due, t)
		}
	}
	samples := s.prober.CheckAll(ctx, due)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	now := time.Now().UTC()
	save, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if len(samples) > 0 {
		if err := h.Save(save, samples, now); err != nil {
			return err
		}
		for _, row := range samples {
			s.record(row, now)
		}
	}
	history, err := ReadHistory(save, dir, 320)
	if err != nil {
		return err
	}
	report := Report{At: now, Revision: s.prober.revision, Config: s.cfg, History: history, Quality: map[string]Quality{}}
	for _, t := range s.cfg.Targets {
		q := summarize(history, t.Name, report.Revision)
		q.Next = s.next[t.Name]
		report.Quality[t.Name] = q
	}
	report.Events, err = h.events(save)
	if err != nil {
		return err
	}
	report.Editable = s.current.Load() != nil
	s.report.Store(&report)
	return nil
}

func (s *Scheduler) Interval() time.Duration {
	return time.Duration(s.cfg.IntervalSeconds) * time.Second
}
