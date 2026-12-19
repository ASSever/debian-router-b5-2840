package network

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strconv"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
)

var ErrSQMConflict = errors.New("sqm_conflict")

func (m *StaticWANManager) SQM(ctx context.Context, change *sqm.Change) (sqm.Status, error) {
	var status sqm.Status
	err := withFileLock(wanLockPath(m.statePath), func() error {
		input, err := m.readWANProfileInput(ctx)
		if err != nil {
			return err
		}
		wan := observeWANProfile(roles.Active().WAN, input)
		dev := wan.EffectiveDevice
		if dev == "" || dev == roles.Active().Management || dev == roles.Active().LAN {
			return ErrSQMConflict
		}
		inspect := func() (sqm.Status, error) {
			var result sqm.Status
			raw, err := m.runNetAdmin(ctx, m.executable, "sqm-status", dev, roles.Active().LAN)
			if err != nil {
				return result, err
			}
			err = json.Unmarshal([]byte(raw), &result)
			return result, err
		}
		status, err = inspect()
		if err != nil {
			return err
		}
		routing, err := m.readRouting()
		if err != nil {
			return err
		}
		if routing.Backup != nil {
			status.Available = false
			status.ClientsAvailable = false
		}
		if change == nil {
			return nil
		}
		if !change.Valid() || change.Revision != status.Revision {
			return ErrSQMConflict
		}
		if change.Profile == nil {
			if status.Profile == nil {
				return nil
			}
			if _, err := m.run(ctx, "/usr/bin/systemctl", "--system", "stop", sqm.Unit); err != nil {
				return err
			}
		} else {
			if err := requireStableNetwork(m.statePath); err != nil {
				return err
			}
			p := *change.Profile
			if status.Active && reflect.DeepEqual(status.Profile, change.Profile) {
				return nil
			}
			if len(p.Clients) > 0 && !status.ClientsAvailable || !status.Available || status.Profile != nil || p.Mode == "cake" && !status.Cake || p.Mode == "fq_codel" && !status.FQ {
				return ErrSQMConflict
			}
			target := dev
			if len(p.Clients) > 0 {
				target = roles.Active().LAN
			}
			// Keep the profile out of unit descriptions, process arguments and journals.
			f, err := os.CreateTemp("/run/debian-router-agent", "sqm-*")
			if err != nil {
				return err
			}
			defer os.Remove(f.Name())
			_, writeErr := f.WriteString(sqm.Encoded(p))
			if closeErr := f.Close(); writeErr != nil || closeErr != nil {
				return errors.New("SQM profile write failed")
			}
			_, err = m.run(ctx, "/usr/bin/systemd-run", "--system", "--quiet", "--collect", "--unit="+sqm.Unit,
				"--property=Type=notify", "--property=KillMode=mixed", "--property=NotifyAccess=main", "--property=TimeoutStartSec=10s", "--property=TimeoutStopSec=15s",
				"--property=RuntimeDirectory=debian-router-sqm", "--property=RuntimeDirectoryMode=0700",
				"--property=CapabilityBoundingSet=CAP_NET_ADMIN", "--property=NoNewPrivileges=yes",
				"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK",
				// BindsTo propagates a restart too. Only this agent may start this profile.
				"--property=ConditionPathExists=/proc/"+strconv.Itoa(os.Getpid()),
				"--property=BindsTo=debian-router-agent.service", "--property=After=debian-router-agent.service",
				"--property=LoadCredential=profile:"+f.Name(),
				"--property=ExecStopPost="+m.executable+" sqm-cleanup", "--", m.executable, "sqm-run", target, "@profile")
			if err != nil {
				return err
			}
		}
		status, err = inspect()
		if err != nil || !reflect.DeepEqual(status.Profile, change.Profile) || status.Active != (change.Profile != nil) {
			if change.Profile != nil {
				_, _ = m.run(ctx, "/usr/bin/systemctl", "--system", "stop", sqm.Unit)
			}
			return errors.New("SQM readback failed")
		}
		return nil
	})
	return status, err
}
