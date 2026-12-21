package privilegedagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
)

func appendSwitches(ctx context.Context, r *monitor.Report) {
	transitions, err := network.RecordedTransitions()
	if err != nil {
		r.Incomplete = true
	}
	for _, e := range transitions {
		if !validPath(e.From) || !validPath(e.To) {
			continue
		}
		switch e.Reason {
		case "failed_over", "no_confirmed_path", "preferred_recovered", "confirmed":
			recordTransition(r, e.At, "policy", string(e.From), string(e.To), e.Reason)
		}
	}
	// The two older services only record committed changes in the journal.
	// Never forward the message, group name, member identifiers or target address.
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--system", "--since=-7d", "--quiet", "--no-pager", "-n", "64", "-o", "json", "--output-fields=MESSAGE,_SYSTEMD_UNIT", "-u", "debian-router-failover.service", "-u", "debian-router-recovery.service", "--grep=switched_from=|mode=(proxy|zapret) primary_healthy=")
	raw, err := cmd.Output()
	if err == nil {
		readSwitchLog(r, string(raw))
	} else if ctx.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
		r.Incomplete = true
	}
	sort.SliceStable(r.Events, func(i, j int) bool { return r.Events[i].At.After(r.Events[j].At) })
}

func validPath(k pathpolicy.Kind) bool {
	return k == pathpolicy.Direct || k == pathpolicy.Block || k == pathpolicy.Assisted || k == pathpolicy.Proxy
}

var switched = regexp.MustCompile(` switched_from=[0-9]+ switched_to=[0-9]+$`)

func readSwitchLog(r *monitor.Report, raw string) {
	for _, line := range strings.Split(raw, "\n") {
		var row struct {
			Message string `json:"MESSAGE"`
			Unit    string `json:"_SYSTEMD_UNIT"`
			Stamp   string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal([]byte(line), &row) != nil {
			continue
		}
		stamp, err := strconv.ParseInt(row.Stamp, 10, 64)
		if err != nil {
			continue
		}
		at := time.UnixMicro(stamp).UTC()
		switch row.Unit {
		case "debian-router-failover.service":
			if strings.HasSuffix(row.Message, "mode=proxy primary_healthy=false proxy_healthy=true") {
				recordTransition(r, at, "legacy", "zapret", "proxy", "failed_over")
			}
			if strings.Contains(row.Message, "mode=zapret primary_healthy=true proxy_healthy=") {
				recordTransition(r, at, "legacy", "proxy", "zapret", "preferred_recovered")
			}
		case "debian-router-recovery.service":
			if switched.MatchString(row.Message) {
				recordTransition(r, at, "group", "proxy", "proxy", "failed_over")
			}
		}
	}
}

// A correlated outage comes from the same confirmed policy decision. An
// independent probe failure never implies that routing was changed.
func recordTransition(r *monitor.Report, at time.Time, source, from, to, reason string) {
	e := monitor.Event{ID: fmt.Sprintf("%s-%d", source, at.UnixNano()), At: at, Target: source, Path: from, To: to, Reason: reason, Kind: "outage"}
	if reason == "failed_over" || reason == "no_confirmed_path" {
		r.Events = append(r.Events, e)
	}
	e.Kind = "switch"
	r.Events = append(r.Events, e)
}
