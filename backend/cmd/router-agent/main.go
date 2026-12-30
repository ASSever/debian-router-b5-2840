package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/resolver"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/pathpolicy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/wifiap"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	if len(arguments) == 1 && arguments[0] == "igd-probe" {
		return network.IGDProbe()
	}
	if len(arguments) > 0 && arguments[0] == "igd-lease" {
		return network.IGDLease(arguments[1:], os.Stdin, os.Stdout)
	}
	if len(arguments) == 1 && arguments[0] == "flow-reserve" {
		return network.FlowReserve(os.Stdin, os.Stdout)
	}
	if len(arguments) == 1 && arguments[0] == "group-reserve-panel" {
		return network.GroupReservePanel(os.Stdin, os.Stdout)
	}
	if len(arguments) == 1 && arguments[0] == "group-reserve" {
		return network.GroupReserve(os.Stdin, os.Stdout)
	}
	if len(arguments) > 0 && arguments[0] == "path-health" {
		return network.PathHealth(arguments[1:], os.Stdin, os.Stdout)
	}
	if len(arguments) == 1 && arguments[0] == "path-editor" {
		return pathpolicy.RunEditor()
	}
	if len(arguments) == 1 && arguments[0] == "path-pair-batch" {
		s, err := pathpolicy.DecodeSnapshot(os.Stdin)
		if err != nil {
			return err
		}
		batch, err := network.SeparateBatch(s)
		if err != nil {
			return err
		}
		_, err = fmt.Print(batch)
		return err
	}
	if len(arguments) == 1 && (arguments[0] == "path-source-batch" || arguments[0] == "path-domain-batch") {
		s, err := pathpolicy.DecodeSnapshot(os.Stdin)
		if err != nil {
			return err
		}
		render := s.SourceBatch
		if arguments[0] == "path-domain-batch" {
			render = s.DomainBatch
		}
		batch, err := render(time.Now().Unix())
		if err != nil {
			return err
		}
		_, err = fmt.Print(batch)
		return err
	}
	if len(arguments) == 1 && arguments[0] == "path-simulate" {
		d, err := pathpolicy.Simulate(os.Stdin)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(d)
	}
	if len(arguments) == 2 && arguments[0] == "update-worker" {
		return privilegedagent.RunUpdateWorker(arguments[1])
	}
	if len(arguments) > 0 && arguments[0] == "wifi-ap" {
		return wifiap.Run(arguments[1:])
	}
	if (len(arguments) == 2 || len(arguments) == 3) && arguments[0] == "sqm-status" {
		lan := ""
		if len(arguments) == 3 {
			lan = arguments[2]
		}
		s, err := sqm.Inspect(arguments[1], lan)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(s)
	}
	if len(arguments) == 3 && arguments[0] == "sqm-run" {
		return sqm.Worker(arguments[1], arguments[2])
	}
	if len(arguments) == 1 && arguments[0] == "sqm-cleanup" {
		return sqm.Cleanup()
	}
	if len(arguments) == 1 && arguments[0] == "resolver-worker" {
		return resolver.Run()
	}
	if len(arguments) == 3 && arguments[0] == "check-wan-dns" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if !network.CheckWANResolver(ctx, arguments[1], arguments[2]) {
			return errors.New("DNS probe failed")
		}
		return nil
	}
	if len(arguments) == 1 && arguments[0] == "read-lan-dhcp-leases" {
		snapshot, err := network.ReadLANDHCPLeaseFile()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(snapshot)
	}
	if len(arguments) == 2 && arguments[0] == "roles-config" {
		assignment := roles.LegacyB5()
		if arguments[1] != "--legacy" {
			var err error
			assignment, err = roles.Load(arguments[1])
			if err != nil {
				return err
			}
		}
		return json.NewEncoder(os.Stdout).Encode(assignment)
	}
	assignment, err := roles.Runtime()
	if err != nil {
		return err
	}
	if len(arguments) > 0 && arguments[0] == "vpn-startup" {
		manager, err := network.NewStaticWANManager()
		if err != nil {
			return err
		}
		return vpn.Startup(arguments[1:], os.Stdout, assignment, manager.WithSystemMaintenance)
	}
	if len(arguments) == 2 && arguments[0] == "vpn-guard" {
		state, err := vpn.BootGuard(arguments[1], assignment)
		fmt.Fprintln(os.Stdout, state)
		return err
	}
	if len(arguments) == 1 && arguments[0] == "vpn" {
		return vpn.Run(os.Stdin, os.Stdout, assignment)
	}
	if len(arguments) == 1 && arguments[0] == "vpn-worker" {
		return privilegedagent.VPNWorker(os.Stdin, os.Stdout, assignment)
	}
	if len(arguments) > 0 && arguments[0] == "zapret-path" {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
		defer cancel()
		return privilegedagent.ZapretPath(ctx, arguments[1:], os.Stdin, assignment)
	}
	if len(arguments) == 1 && arguments[0] == "zapret-worker" {
		return privilegedagent.ZapretWorker(os.Stdin, os.Stdout, assignment)
	}
	if len(arguments) > 0 && arguments[0] == "transparent" {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
		defer cancel()
		return network.Transparent(ctx, arguments[1:], os.Stdin, assignment)
	}
	if len(arguments) == 1 && (arguments[0] == "roles" || arguments[0] == "management-roles") {
		var output any = assignment
		if arguments[0] == "management-roles" {
			if os.Geteuid() != 0 {
				return errors.New("management role check requires root")
			}
			manager, err := network.NewStaticWANManager()
			if err != nil {
				return err
			}
			state, err := manager.ManagementRoles(assignment)
			if err != nil {
				return err
			}
			if state.Restoring {
				return json.NewEncoder(os.Stdout).Encode(state)
			}
			output = state
		}
		for _, role := range []string{"wan", "lan", "management"} {
			device, err := assignment.Resolve(role)
			if err != nil {
				return err
			}
			if _, err := net.InterfaceByName(device); err != nil {
				return fmt.Errorf("%w: %s (%s)", roles.ErrMissingRole, role, device)
			}
		}
		return json.NewEncoder(os.Stdout).Encode(output)
	}
	if len(arguments) == 3 && arguments[0] == "role-worker" {
		if os.Geteuid() != 0 {
			return errors.New("network roles worker requires root")
		}
		manager, err := network.NewStaticWANManager()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
		defer cancel()
		return manager.RoleWorker(ctx, arguments[1], arguments[2])
	}
	if len(arguments) == 1 && arguments[0] == "snapshot-settings" {
		return privilegedagent.SnapshotSettings(os.Stdout)
	}
	if len(arguments) == 2 && arguments[0] == "restore-worker" {
		return privilegedagent.RestoreWorker(arguments[1], os.Stdin, os.Stdout)
	}
	if len(arguments) == 2 && arguments[0] == "reservation-revert" {
		if os.Geteuid() != 0 {
			return errors.New("reservation recovery requires root")
		}
		manager, err := network.NewStaticWANManager()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		return manager.RevertReservations(ctx, arguments[1])
	}
	if len(arguments) == 2 && arguments[0] == "restore-dhcp-wan" {
		if os.Geteuid() != 0 {
			return errors.New("DHCP WAN recovery requires root")
		}
		manager, err := network.NewStaticWANManager()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		return manager.RestoreDHCPWAN(ctx, arguments[1])
	}
	socketPath := os.Getenv("ROUTER_AGENT_SOCKET")
	if socketPath == "" {
		socketPath = privilegedagent.DefaultSocketPath()
	}
	if len(arguments) == 1 && arguments[0] == "proxy-ready" {
		deadline := time.Now().Add(3 * time.Second)
		ready := 0
		for time.Now().Before(deadline) {
			connection, err := net.DialTimeout("tcp4", "127.0.0.1:11080", 100*time.Millisecond)
			if err == nil {
				_ = connection.Close()
				ready++
				if ready == 3 {
					return nil
				}
			} else {
				ready = 0
			}
			time.Sleep(60 * time.Millisecond)
		}
		return errors.New("sing-box listener did not become ready")
	}

	if len(arguments) == 2 && arguments[0] == "request" {
		response, err := privilegedagent.SendRequest(
			context.Background(), socketPath, arguments[1],
		)
		if err != nil {
			return err
		}
		if err := json.NewEncoder(os.Stdout).Encode(response); err != nil {
			return fmt.Errorf("write agent response: %w", err)
		}
		if response.Error != "" {
			return errors.New("privileged agent rejected the request")
		}
		return nil
	}
	if len(arguments) == 2 && arguments[0] == "rollback" || len(arguments) == 1 && arguments[0] == "disable-firewall" {
		if os.Geteuid() != 0 {
			return errors.New("network recovery requires root")
		}
		manager, err := network.NewStaticWANManager()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if arguments[0] == "disable-firewall" {
			return manager.DisableFirewall(ctx)
		}
		return manager.RollbackFromTimer(ctx, arguments[1])
	}
	if len(arguments) == 2 && arguments[0] == "rollback-pppoe" {
		if os.Geteuid() != 0 {
			return errors.New("WAN rollback requires root")
		}
		manager, err := network.NewPPPoEManager()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return manager.RollbackFromTimer(ctx, arguments[1])
	}
	if len(arguments) != 0 {
		return errors.New("usage: router-agent [roles | request OPERATION | rollback TRANSACTION_ID | rollback-pppoe TRANSACTION_ID | disable-firewall]")
	}

	allowedGIDText := os.Getenv("ROUTER_AGENT_ALLOWED_GID")
	allowedGID, err := strconv.ParseUint(allowedGIDText, 10, 32)
	if err != nil || allowedGID == 0 {
		return errors.New("ROUTER_AGENT_ALLOWED_GID must be a non-root numeric group ID")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return privilegedagent.Serve(ctx, socketPath, uint32(allowedGID))
}
