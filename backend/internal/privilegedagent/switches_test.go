package privilegedagent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
)

func TestSwitchRedactionAndCorrelation(t *testing.T) {
	var r monitor.Report
	readSwitchLog(&r, `{"MESSAGE":"group=private-name switched_from=454545 switched_to=313131","_SYSTEMD_UNIT":"debian-router-recovery.service","__REALTIME_TIMESTAMP":"123456"}
{"MESSAGE":"mode=proxy primary_healthy=false proxy_healthy=true","_SYSTEMD_UNIT":"debian-router-failover.service","__REALTIME_TIMESTAMP":"123457"}
{"MESSAGE":"mode=proxy primary_healthy=false proxy_healthy=true","_SYSTEMD_UNIT":"other.service","__REALTIME_TIMESTAMP":"123458"}`)
	data, _ := json.Marshal(r.Events)
	if len(r.Events) != 4 || r.Events[0].ID != r.Events[1].ID || r.Events[2].ID != r.Events[3].ID || strings.Contains(string(data), "private-name") || strings.Contains(string(data), "454545") {
		t.Fatal(string(data))
	}
}
