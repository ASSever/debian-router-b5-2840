package sqm

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
)

// PresetPath is separate from the live IFB ownership token. A preset can
// be activated only by a subsequent, explicitly authorised SQM change.
const PresetPath = "/var/lib/debian-router-agent/sqm-profile.json"

func ParsePreset(raw []byte) (Profile, error) {
	var p Profile
	if json.Unmarshal(raw, &p) != nil || !p.Valid() {
		return p, os.ErrInvalid
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, raw) {
		return p, os.ErrInvalid
	}
	return p, nil
}
func CheckPreset(p Profile) bool {
	if _, err := os.Lstat(stateFile); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	if _, err := os.Stat(tc); err != nil || !p.Valid() || !modules("ifb", "sch_ingress", "cls_matchall", "act_mirred") {
		return false
	}
	if len(p.Clients) > 0 && !modules("cls_flower") {
		return false
	}
	return p.Mode == "cake" && modules("sch_cake") || p.Mode == "fq_codel" && modules("sch_htb", "sch_fq_codel")
}
