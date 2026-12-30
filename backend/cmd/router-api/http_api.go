package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/authsession"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/configplan"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/metrics"
	networkinventory "github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const sessionCookieName = "__Host-router_session"

type api struct {
	archives              archivePermits
	previews              map[string]previewTicket
	scheduler             scheduler
	estimating            sync.Mutex
	lanTLS                *lanCertificates
	db                    *sql.DB
	devices               *devices.Registry
	deviceHistory         *metrics.Store
	plans                 *configplan.Planner
	vpnGrants             vpnGrants
	vpnDrafts             vpnDrafts
	passwords             passwordLimiter
	probes                probePool
	proxyImportLock       sync.Mutex
	writes                sync.RWMutex
	now                   func() time.Time
	readNetworkInterfaces func() ([]networkinventory.Interface, error)
	readNetworkDHCPStatus func(string) (networkinventory.DHCPStatus, error)
	applyStaticWAN        func(context.Context, networkinventory.StaticWANConfig, *uint64) (networkinventory.StaticWANTransaction, error)
	confirmStaticWAN      func(context.Context, string) error
	rollbackStaticWAN     func(context.Context, string) error
	applyPPPoE            func(context.Context, networkinventory.PPPoEConfig) (networkinventory.PPPoETransaction, error)
	readPPPoEStatus       func(context.Context) (networkinventory.PPPoEStatus, error)
	confirmPPPoE          func(context.Context, string) error
	rollbackPPPoE         func(context.Context, string) error
	reconnectPPPoE        func(context.Context, *uint64) error
}

type apiHandler struct {
	http.Handler
	owner *api
}

func newAPI(db *sql.DB) http.Handler {
	return newAPIWithUI(db, os.Getenv("ROUTER_UI_DIR"))
}

func newAPIWithRegistry(db *sql.DB, registry *devices.Registry) *apiHandler {
	return newAPIWithNetworkOperations(db, os.Getenv("ROUTER_UI_DIR"), networkinventory.ReadHardwareInterfaces,
		readDHCPStatusFromAgent, applyStaticWANToAgent, confirmStaticWANAtAgent, rollbackStaticWANAtAgent, registry)
}

func newAPIWithUI(db *sql.DB, uiDirectory string) http.Handler {
	return newAPIWithInterfaceReader(db, uiDirectory, networkinventory.ReadHardwareInterfaces)
}

func newAPIWithInterfaceReader(
	db *sql.DB,
	uiDirectory string,
	readNetworkInterfaces func() ([]networkinventory.Interface, error),
) http.Handler {
	return newAPIWithNetworkReaders(
		db,
		uiDirectory,
		readNetworkInterfaces,
		readDHCPStatusFromAgent,
	)
}

func readDHCPStatusFromAgent(interfaceName string) (networkinventory.DHCPStatus, error) {
	socketPath := os.Getenv("ROUTER_AGENT_SOCKET")
	if socketPath == "" {
		socketPath = privilegedagent.DefaultSocketPath()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	response, err := privilegedagent.SendDHCPStatus(ctx, socketPath, interfaceName)
	if err != nil || response.Error != "" || response.DHCPStatus == nil {
		return networkinventory.DHCPStatus{}, errors.New("read network status")
	}
	return *response.DHCPStatus, nil
}

func newAPIWithNetworkReaders(
	db *sql.DB,
	uiDirectory string,
	readNetworkInterfaces func() ([]networkinventory.Interface, error),
	readNetworkDHCPStatus func(string) (networkinventory.DHCPStatus, error),
) http.Handler {
	return newAPIWithNetworkOperations(
		db,
		uiDirectory,
		readNetworkInterfaces,
		readNetworkDHCPStatus,
		applyStaticWANToAgent,
		confirmStaticWANAtAgent,
		rollbackStaticWANAtAgent,
		nil,
	)
}

func newAPIWithNetworkOperations(
	db *sql.DB,
	uiDirectory string,
	readNetworkInterfaces func() ([]networkinventory.Interface, error),
	readNetworkDHCPStatus func(string) (networkinventory.DHCPStatus, error),
	applyStaticWAN func(context.Context, networkinventory.StaticWANConfig, *uint64) (networkinventory.StaticWANTransaction, error),
	confirmStaticWAN func(context.Context, string) error,
	rollbackStaticWAN func(context.Context, string) error,
	registry *devices.Registry,
) *apiHandler {
	if registry == nil {
		registry = devices.New(db)
	}
	a := &api{
		db:                    db,
		devices:               registry,
		plans:                 configplan.New(configplan.Observe),
		now:                   time.Now,
		readNetworkInterfaces: readNetworkInterfaces,
		readNetworkDHCPStatus: readNetworkDHCPStatus,
		applyStaticWAN:        applyStaticWAN,
		confirmStaticWAN:      confirmStaticWAN,
		rollbackStaticWAN:     rollbackStaticWAN,
		applyPPPoE:            applyPPPoEToAgent,
		readPPPoEStatus:       readPPPoEStatusFromAgent,
		confirmPPPoE:          confirmPPPoEAtAgent,
		rollbackPPPoE:         rollbackPPPoEAtAgent,
		reconnectPPPoE:        reconnectPPPoEAtAgent,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health)
	mux.HandleFunc("GET /api/system/update", a.applicationUpdate)
	mux.HandleFunc("POST /api/system/update", a.auditConfigAction("application-update", "update", a.applicationUpdate))
	mux.HandleFunc("GET /api/system", a.systemPanel)
	mux.HandleFunc("GET /api/lan-tls", a.lanCertificate)
	mux.HandleFunc("GET /api/lan-tls/certificate", a.lanCertificate)
	mux.HandleFunc("POST /api/lan-tls", a.auditConfigAction("rotate", "lan-tls", a.lanCertificate))
	mux.HandleFunc("POST /api/system", a.auditConfigAction("system-change", "system", a.systemPanel))
	mux.HandleFunc("GET /api/diagnostics/lab", a.measurement)
	mux.HandleFunc("POST /api/diagnostics/lab", a.auditConfigAction("measure", "diagnostics", a.measurement))
	mux.HandleFunc("POST /api/diagnostics/pcap", a.auditConfigAction("download", "diagnostics", a.captureFile))
	mux.HandleFunc("GET /api/diagnostics/rs232", a.serialDiagnostics)
	mux.HandleFunc("POST /api/diagnostics/rs232", a.auditConfigAction("loopback", "diagnostics", a.serialDiagnostics))
	mux.HandleFunc("GET /api/diagnostics/probe", a.interactive)
	mux.HandleFunc("POST /api/diagnostics/probe", a.auditConfigAction("probe", "diagnostics", a.interactive))
	mux.HandleFunc("GET /api/diagnostics/journal", a.journal)
	mux.HandleFunc("POST /api/diagnostics/journal", a.journal)
	mux.HandleFunc("GET /api/diagnostics/report", a.diagnosticReport(readAgentDiagnostics))
	mux.HandleFunc("GET /api/backup/estimate", a.estimateBackup)
	mux.HandleFunc("GET "+scheduleRoute, a.schedulePanel)
	mux.HandleFunc("PUT "+scheduleRoute, a.auditConfigAction("schedule", "backup", a.schedulePanel))
	mux.HandleFunc("POST "+encryptedRoute, a.auditConfigAction("encrypted", "backup", a.backupDownload()))
	mux.HandleFunc("POST /api/backup", a.auditConfigAction("download", "backup", a.backupDownload()))
	mux.HandleFunc("POST "+previewRoute, a.auditConfigAction("preview", "backup", a.restoreDownload))
	mux.HandleFunc("POST "+restoreRoute, a.auditConfigAction("restore", "backup", a.restoreDownload))
	mux.HandleFunc("GET /api/config/draft-projection", a.draftProjection)
	mux.HandleFunc("GET /api/config/export", a.exportConfiguration)
	mux.HandleFunc("GET /api/config/network-projection", a.networkProjection)
	mux.HandleFunc("GET /api/config/desired", a.administratorRead(a.readDesired))
	mux.HandleFunc("PUT /api/config/desired", a.saveDesired)
	mux.HandleFunc("POST /api/config/desired/rollback", a.rollbackDesired)
	mux.HandleFunc("GET /api/config/audit", a.administratorRead(a.listConfigAudit))
	mux.HandleFunc("GET /api/config/audit/export", a.administratorRead(a.exportConfigAudit))
	mux.HandleFunc("POST /api/config/plan", a.previewConfigPlan)
	mux.HandleFunc("POST /api/config/compare", a.compareConfiguration)
	mux.HandleFunc("POST "+fileApplyRoute, a.configurationOperation)
	mux.HandleFunc("GET "+fileStatusRoute, a.configurationOperation)
	mux.HandleFunc("POST "+fileConfirmRoute, a.configurationOperation)
	mux.HandleFunc("POST "+fileCancelRoute, a.configurationOperation)
	mux.HandleFunc("POST /api/config/validate", a.validateConfiguration)
	mux.HandleFunc("GET /api/network/interfaces", a.administratorRead(a.networkInterfaces))
	mux.HandleFunc("GET /api/network/dhcp", a.administratorRead(a.networkDHCPStatus))
	mux.HandleFunc("GET /api/network/transaction", a.administratorRead(networkTransactionStatus))
	mux.HandleFunc("GET /api/network/roles", a.administratorRead(a.networkRoleStatus))
	mux.HandleFunc("POST /api/network/roles/preview", a.networkRoleChange("preview"))
	mux.HandleFunc("POST /api/network/roles/apply", a.auditConfigAction("apply", "roles", a.networkRoleChange("apply")))
	mux.HandleFunc("POST /api/network/roles/confirm", a.auditConfigAction("confirm", "roles", a.networkRoleChange("confirm")))
	mux.HandleFunc("POST /api/network/roles/rollback", a.auditConfigAction("rollback", "roles", a.networkRoleChange("rollback")))
	mux.HandleFunc("POST /api/network/roles/resume", a.auditConfigAction("resume", "roles", a.networkRoleChange("resume")))
	mux.HandleFunc("POST /api/network/wan/static", a.auditConfigAction("apply", "static-wan", a.applyStaticWANSettings))
	mux.HandleFunc("POST /api/network/wan/static/confirm", a.auditConfigAction("confirm", "static-wan", a.confirmStaticWANSettings))
	mux.HandleFunc("POST /api/network/wan/static/rollback", a.auditConfigAction("rollback", "static-wan", a.rollbackStaticWANSettings))
	mux.HandleFunc("GET /api/network/wan/line", a.administratorRead(a.wanLineStatus))
	mux.HandleFunc("GET /api/network/wan/profile", a.administratorRead(a.wanProfile))
	mux.HandleFunc("POST /api/network/wan/dhcp/select", a.auditConfigAction("select", "wan-dhcp", a.wanDHCP("select")))
	mux.HandleFunc("POST /api/network/wan/dhcp/provider", a.auditConfigAction("apply", "wan-dhcp", a.applyWANProvider))
	mux.HandleFunc("POST /api/network/wan/dhcp/renew", a.auditConfigAction("renew", "wan-dhcp", a.wanDHCP("renew")))
	mux.HandleFunc("POST /api/network/wan/dhcp/release", a.auditConfigAction("release", "wan-dhcp", a.wanDHCP("release")))
	mux.HandleFunc("GET /api/network/wan/status", a.administratorRead(wanStatus))
	mux.HandleFunc("POST /api/network/wan/diagnostic", a.wanDiagnostic)
	mux.HandleFunc("POST /api/network/wan/line", a.auditConfigAction("apply", "wan-line", a.applyWANLineSettings))
	mux.HandleFunc("POST /api/network/wan/line/confirm", a.auditConfigAction("confirm", "wan-line", a.confirmStaticWANSettings))
	mux.HandleFunc("POST /api/network/wan/line/rollback", a.auditConfigAction("rollback", "wan-line", a.rollbackStaticWANSettings))
	mux.HandleFunc("GET /api/network/lan", a.administratorRead(a.readLANSettings))
	mux.HandleFunc("GET /api/network/sqm", a.administratorRead(a.sqm))
	mux.HandleFunc("PUT /api/network/sqm", a.auditConfigAction("save", "sqm", a.sqm))
	mux.HandleFunc("GET /api/network/lan/dns", a.administratorRead(a.readLANDNS))
	mux.HandleFunc("GET /api/network/firewall", a.administratorRead(a.firewallSettings))
	mux.HandleFunc("GET /api/network/traffic", a.administratorRead(a.trafficStatus))
	mux.HandleFunc("POST /api/network/firewall", a.auditConfigAction("apply", "firewall", a.firewallSettings))
	mux.HandleFunc("POST /api/network/firewall/zones", a.auditConfigAction("apply", "firewall", a.firewallSettings))
	mux.HandleFunc("GET /api/network/firewall/igd", a.administratorRead(a.igdPanel))
	mux.HandleFunc("POST /api/network/firewall/igd", a.auditConfigAction("apply", "firewall", a.igdPanel))
	mux.HandleFunc("GET /api/network/firewall/rules", a.administratorRead(a.firewallRuleSettings))
	mux.HandleFunc("PUT /api/network/firewall/rules", a.auditConfigAction("save", "firewall-rules", a.firewallRuleSettings))
	mux.HandleFunc("GET /api/network/routing", a.administratorRead(a.routingSettings))
	mux.HandleFunc("PUT /api/network/routing", a.auditConfigAction("save", "routing", a.routingSettings))
	mux.HandleFunc("POST /api/network/firewall/confirm", a.auditConfigAction("confirm", "firewall", a.confirmStaticWANSettings))
	mux.HandleFunc("POST /api/network/firewall/rollback", a.auditConfigAction("rollback", "firewall", a.rollbackStaticWANSettings))
	mux.HandleFunc("PUT /api/network/lan/dns", a.auditConfigAction("save", "lan-dns", a.changeLANDNS))
	mux.HandleFunc("POST /api/network/lan/dns/list-preview", a.previewDNSList)
	mux.HandleFunc("POST /api/network/lan/dns/probe", a.auditConfigAction("probe", "lan-dns", a.probeLANDNS))
	mux.HandleFunc("POST /api/network/lan/dns/clear-cache", a.auditConfigAction("clear-cache", "lan-dns", a.changeLANDNS))
	mux.HandleFunc("POST /api/network/lan/reservations/import", a.importReservations)
	mux.HandleFunc("POST /api/network/lan/reservations/preview", a.previewReservations)
	mux.HandleFunc("POST /api/network/lan/reservations/batch", a.auditConfigAction("apply", "dhcp-reservation", a.commitReservations))
	mux.HandleFunc("GET /api/network/lan/reservations/batch", a.administratorRead(a.reservationResult))
	mux.HandleFunc("GET /api/network/lan/reservations", a.administratorRead(a.readDHCPReservations))
	mux.HandleFunc("GET /api/network/lan/segments", a.administratorRead(a.lanSegments))
	mux.HandleFunc("POST /api/network/lan/segments/plan", a.lanSegments)
	mux.HandleFunc("GET /api/network/lan/leases", a.administratorRead(a.readLANDHCPLeases))
	mux.HandleFunc("GET /api/network/lan/neighbors", a.administratorRead(a.readLANNeighbors))
	mux.HandleFunc("GET /api/network/lan/devices", a.administratorRead(a.readDevices))
	mux.HandleFunc("GET /api/network/lan/device-detail", a.administratorRead(a.readDeviceDetail))
	mux.HandleFunc("PATCH /api/network/lan/devices", a.auditConfigAction("update", "device-profile", a.saveDevice))
	mux.HandleFunc("POST /api/network/lan/reservations", a.auditConfigAction("apply", "dhcp-reservation", a.changeDHCPReservation))
	mux.HandleFunc("PATCH /api/network/lan/reservations", a.auditConfigAction("update", "dhcp-reservation", a.changeDHCPReservation))
	mux.HandleFunc("DELETE /api/network/lan/reservations", a.auditConfigAction("delete", "dhcp-reservation", a.changeDHCPReservation))
	mux.HandleFunc("POST /api/network/lan", a.auditConfigAction("apply", "lan", a.applyLANSettings))
	mux.HandleFunc("POST /api/network/lan/preview", a.previewLANSettings)
	mux.HandleFunc("POST /api/network/lan/confirm", a.auditConfigAction("confirm", "lan", a.confirmLANSettings))
	mux.HandleFunc("POST /api/network/lan/rollback", a.auditConfigAction("rollback", "lan", a.rollbackStaticWANSettings))
	mux.HandleFunc("GET /api/network/wan/pppoe", a.administratorRead(a.pppoeStatus))
	mux.HandleFunc("POST /api/network/wan/pppoe", a.auditConfigAction("apply", "pppoe", a.applyPPPoESettings))
	mux.HandleFunc("POST /api/network/wan/pppoe/confirm", a.auditConfigAction("confirm", "pppoe", a.confirmPPPoESettings))
	mux.HandleFunc("POST /api/network/wan/pppoe/rollback", a.auditConfigAction("rollback", "pppoe", a.rollbackPPPoESettings))
	mux.HandleFunc("POST /api/network/wan/pppoe/disconnect", a.auditConfigAction("disconnect", "pppoe", a.disconnectPPPoE))
	mux.HandleFunc("POST /api/network/wan/pppoe/reconnect", a.auditConfigAction("reconnect", "pppoe", a.reconnectPPPoESettings))
	mux.HandleFunc("GET /api/proxy/subscription", a.readProxySubscription)
	mux.HandleFunc("POST /api/proxy/subscription", a.auditConfigAction("import", "proxy-subscription", a.importProxySubscription))
	mux.HandleFunc("POST /api/proxy/subscription/batch", a.batchChecks)
	mux.HandleFunc("GET /api/proxy/subscription/batch", a.batchChecks)
	mux.HandleFunc("POST /api/proxy/subscription/check", a.checkProxyServer)
	mux.HandleFunc("POST /api/network/path/simulate", a.simulatePath)
	mux.HandleFunc("POST /api/network/path/reserve", a.reservePanel)
	mux.HandleFunc("PUT /api/network/path/reserve", a.auditConfigAction("save", "routing", a.reservePanel))
	mux.HandleFunc("POST /api/network/path/editor", a.editPath)
	mux.HandleFunc("PUT /api/network/path/editor", a.auditConfigAction("save", "routing", a.editPath))
	mux.HandleFunc("GET /api/vpn/status", a.vpnPanel("status"))
	for _, action := range []string{"check", "prepare", "cancel", "apply", "probe"} {
		mux.HandleFunc("POST /api/vpn/"+action, a.auditConfigAction(action, "vpn", a.vpnControl(action)))
	}
	for _, action := range []string{"configure", "add", "revoke", "confirm", "export", "qr"} {
		mux.HandleFunc("POST /api/vpn/"+action, a.auditConfigAction(action, "vpn", a.vpnPanel(action)))
	}
	mux.HandleFunc("GET /api/zapret/status", a.zapret("status"))
	for _, action := range []string{"enable", "disable", "profile", "exceptions"} {
		mux.HandleFunc("POST /api/zapret/"+action, a.auditConfigAction(action, "zapret", a.zapret(action)))
	}
	mux.HandleFunc("GET /api/proxy/profile", a.proxyProfile)
	mux.HandleFunc("PUT /api/proxy/profile", a.auditConfigAction("save", "proxy-profile", a.proxyProfile))
	mux.HandleFunc("POST /api/auth/login", a.auditConfigAction("login", "access", a.login))
	mux.HandleFunc("GET /api/auth/session", a.sessionStatus)
	mux.HandleFunc("GET /api/auth/sessions", a.sessions)
	mux.HandleFunc("POST /api/auth/sessions", a.auditConfigAction("manage", "sessions", a.sessions))
	mux.HandleFunc("POST /api/auth/archive-permit", a.auditConfigAction("reauth", "archive", a.archivePermit))
	mux.HandleFunc("DELETE /api/auth/session", a.logout)
	mux.HandleFunc("PUT /api/auth/password", a.auditConfigAction("change", "password", a.changePassword))
	ui := newUIHandler(uiDirectory)
	mux.Handle("GET /{$}", ui)
	for _, path := range []string{
		"/internet", "/lan", "/devices", "/firewall", "/routing", "/proxy", "/vpn",
		"/monitoring", "/services", "/ddns", "/mqtt", "/containers", "/diagnostics", "/system",
	} {
		mux.Handle("GET "+path, ui)
		mux.Handle("GET "+path+"/{$}", ui)
	}
	mux.Handle("GET /assets/", ui)
	return &apiHandler{requireHTTPS(securityHeaders(guardRestoreWithLock(mux, &a.writes))), a}
}

func applyStaticWANToAgent(ctx context.Context, config networkinventory.StaticWANConfig, revision *uint64) (networkinventory.StaticWANTransaction, error) {
	socketPath := agentSocketPath()
	response, err := privilegedagent.SendApplyStaticWAN(ctx, socketPath, config, revision)
	if err == nil && response.Error == "network_change_conflict" {
		return networkinventory.StaticWANTransaction{}, networkinventory.ErrStaticWANPending
	}
	if err == nil {
		for _, known := range []error{networkinventory.ErrDHCPWANRevision, networkinventory.ErrDHCPWANControl, networkinventory.ErrWANMode, networkinventory.ErrStaticWANOverlap} {
			if response.Error == known.Error() {
				return networkinventory.StaticWANTransaction{}, known
			}
		}
		if response.Error == "link_down" {
			return networkinventory.StaticWANTransaction{}, networkinventory.ErrStaticWANLinkDown
		}
	}
	if err != nil || response.Error != "" || response.StaticWANTransaction == nil {
		return networkinventory.StaticWANTransaction{}, errors.New("apply static WAN configuration")
	}
	return *response.StaticWANTransaction, nil
}

func confirmStaticWANAtAgent(ctx context.Context, transactionID string) error {
	response, err := privilegedagent.SendConfirmStaticWAN(ctx, agentSocketPath(), transactionID)
	if err != nil || response.Error != "" || response.Status != "confirmed" {
		return errors.New("confirm static WAN configuration")
	}
	return nil
}

func rollbackStaticWANAtAgent(ctx context.Context, transactionID string) error {
	response, err := privilegedagent.SendRollbackStaticWAN(ctx, agentSocketPath(), transactionID)
	if err != nil || response.Error != "" || response.Status != "rolled_back" {
		return errors.New("roll back static WAN configuration")
	}
	return nil
}

func agentSocketPath() string {
	if socketPath := os.Getenv("ROUTER_AGENT_SOCKET"); socketPath != "" {
		return socketPath
	}
	return privilegedagent.DefaultSocketPath()
}

func (a *api) networkDHCPStatus(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	interfaceName := query.Get("interface")
	if query.Has("role") {
		if query.Get("role") != "wan" || query.Has("interface") || len(query["role"]) != 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_interface"})
			return
		}
		device, err := roles.Active().Resolve("wan")
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_role_missing"})
			return
		}
		interfaceName = device
	}
	if !networkinventory.ValidInterfaceName(interfaceName) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_interface"})
		return
	}
	status, err := a.readNetworkDHCPStatus(interfaceName)
	if err != nil {
		log.Printf("read DHCP status for interface %s: %v", interfaceName, err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "wan_dhcp_status_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"interface":   status.Interface,
		"link_state":  status.LinkState,
		"lease_state": status.LeaseState,
		"addresses":   status.Addresses,
		"gateway":     status.Gateway,
		"dns":         status.DNS,
	})
}

func (a *api) applyStaticWANSettings(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var request struct {
		networkinventory.StaticWANConfig
		Mask     string  `json:"mask,omitempty"`
		Revision *uint64 `json:"revision,omitempty"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	config, err := networkinventory.NormalizeStaticWAN(request.StaticWANConfig, request.Mask)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": staticWANInputCode(err)})
		return
	}
	if a.applyStaticWAN == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "static_wan_unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	transaction, err := a.applyStaticWAN(ctx, config, request.Revision)
	switch {
	case errors.Is(err, networkinventory.ErrStaticWANPending):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "network_change_conflict"})
		return
	case errors.Is(err, networkinventory.ErrDHCPWANRevision), errors.Is(err, networkinventory.ErrStaticWANOverlap), errors.Is(err, networkinventory.ErrWANMode):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	case errors.Is(err, networkinventory.ErrStaticWANLinkDown):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "link_down"})
		return
	case errors.Is(err, networkinventory.ErrDHCPWANControl):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		log.Printf("apply static WAN configuration: %v", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "static_wan_apply_failed"})
		return
	}
	writeJSON(w, http.StatusAccepted, transaction)
}

func staticWANInputCode(err error) string {
	switch {
	case errors.Is(err, networkinventory.ErrStaticWANAddress):
		return "invalid_static_address"
	case errors.Is(err, networkinventory.ErrStaticWANGateway):
		return "invalid_static_gateway"
	case errors.Is(err, networkinventory.ErrStaticWANDNS):
		return "invalid_static_dns"
	default:
		return "invalid_static_config"
	}
}

func (a *api) confirmStaticWANSettings(w http.ResponseWriter, r *http.Request) {
	a.finishStaticWANSettings(w, r, true)
}

func (a *api) rollbackStaticWANSettings(w http.ResponseWriter, r *http.Request) {
	a.finishStaticWANSettings(w, r, false)
}

func (a *api) finishStaticWANSettings(w http.ResponseWriter, r *http.Request, confirm bool) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	var request struct {
		TransactionID string `json:"transaction_id"`
	}
	if err := decodeJSON(w, r, &request); err != nil || !validStaticWANTransactionID(request.TransactionID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	operation := a.rollbackStaticWAN
	result := "rolled_back"
	if confirm {
		operation = a.confirmStaticWAN
		result = "confirmed"
	}
	if operation == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "static_wan_unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	if err := operation(ctx, request.TransactionID); err != nil {
		log.Printf("%s static WAN configuration: %v", result, err)
		writeJSON(w, http.StatusConflict, map[string]string{"error": "static_wan_transaction_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": result})
}

func (a *api) authorizeNetworkMutation(w http.ResponseWriter, r *http.Request) bool {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_rejected"})
		return false
	}
	return a.authorizeAdministrator(w, r)
}

func (a *api) administratorRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.authorizeAdministrator(w, r) {
			next(w, r)
		}
	}
}

func (a *api) authorizeAdministrator(w http.ResponseWriter, r *http.Request) bool {
	_, ok, err := a.validSession(r)
	if err != nil {
		log.Printf("read administrator session: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return false
	}
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	mustChange, err := admin.MustChange(r.Context(), a.db)
	if err != nil {
		log.Printf("read administrator password state: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return false
	}
	if mustChange {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "password_change_required"})
		return false
	}
	if event, ok := r.Context().Value(configAuditKey{}).(*auditedResponse); ok {
		event.authorized = true
	}
	return true
}

func validStaticWANTransactionID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, value := range id {
		if !(value >= '0' && value <= '9') && !(value >= 'a' && value <= 'f') {
			return false
		}
	}
	return true
}

func (a *api) networkInterfaces(w http.ResponseWriter, _ *http.Request) {
	interfaces, err := a.readNetworkInterfaces()
	if err != nil {
		log.Printf("read network interfaces: %v", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_interfaces_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Interfaces []networkinventory.Interface `json:"interfaces"`
	}{Interfaces: interfaces})
}

func newUIHandler(directory string) http.Handler {
	if directory == "" {
		return http.NotFoundHandler()
	}
	files := http.FileServer(http.Dir(directory))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		// The API mux only sends the registered UI pages and the assets tree here.
		if !strings.HasPrefix(r.URL.Path, "/assets/") {
			http.ServeFile(w, r, filepath.Join(directory, "index.html"))
			return
		}
		files.ServeHTTP(w, r)
	})
}

func requireHTTPS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "https_required"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_rejected"})
		return
	}
	var request struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if !a.admitPasswordCheck(w, r, 1) {
		return
	}
	defer a.passwords.release()
	if audit, ok := r.Context().Value(configAuditKey{}).(*auditedResponse); ok {
		audit.authorized = true
	}
	token, mustChange, err := a.authenticateLogin(r.Context(), request.Password)
	if err != nil {
		if errors.Is(err, authsession.ErrConflict) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "session_limit_or_policy"})
			return
		}
		if errors.Is(err, admin.ErrInvalidCredentials) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_credentials"})
			return
		}
		log.Printf("authenticate administrator: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	setSessionCookie(w, token, a.now())
	writeJSON(w, http.StatusOK, map[string]bool{"must_change_password": mustChange})
}

func (a *api) authenticateLogin(ctx context.Context, password string) (string, bool, error) {
	verified, err := admin.Verify(ctx, a.db, password)
	if err != nil {
		return "", false, err
	}
	return a.createLoginSession(ctx, verified)
}

func (a *api) createLoginSession(ctx context.Context, verified admin.VerifiedAccount) (string, bool, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	mustChange, err := verified.Recheck(ctx, tx)
	if err != nil {
		return "", false, err
	}
	token, err := authsession.CreateTx(ctx, tx, a.now())
	if err != nil {
		return "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return token, mustChange, nil
}

func (a *api) sessionStatus(w http.ResponseWriter, r *http.Request) {
	_, ok, err := a.validSession(r)
	if err != nil {
		log.Printf("read administrator session: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	mustChange, err := admin.MustChange(r.Context(), a.db)
	if err != nil {
		log.Printf("read administrator password state: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true, "must_change_password": mustChange})
}

func (a *api) logout(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_rejected"})
		return
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		if err := authsession.Revoke(r.Context(), a.db, cookie.Value); err != nil {
			log.Printf("revoke administrator session: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
			return
		}
		a.revokeVPN(cookie.Value)
	}
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) changePassword(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_rejected"})
		return
	}
	_, ok, err := a.validSession(r)
	if err != nil {
		log.Printf("read administrator session: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if audit, ok := r.Context().Value(configAuditKey{}).(*auditedResponse); ok {
		audit.authorized = true
	}
	var request struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	// A password change verifies the current password and hashes a replacement.
	if !a.admitPasswordCheck(w, r, 2) {
		return
	}
	defer a.passwords.release()
	if err := admin.ChangePassword(r.Context(), a.db, request.CurrentPassword, request.NewPassword); err != nil {
		switch {
		case errors.Is(err, admin.ErrInvalidCredentials):
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_credentials"})
		case errors.Is(err, admin.ErrPasswordLength), errors.Is(err, admin.ErrPasswordUnchanged):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_new_password"})
		default:
			log.Printf("change administrator password: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		}
		return
	}
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) validSession(r *http.Request) (string, bool, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return "", false, nil
	}
	valid, err := authsession.Check(r.Context(), a.db, cookie.Value, a.now(), r.Header.Get("X-Router-Passive") != "1")
	if err != nil || !valid {
		return "", false, err
	}
	return cookie.Value, true, nil
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	parsed, err := url.Parse(origin)
	return err == nil && parsed.Scheme == "https" && strings.EqualFold(parsed.Host, r.Host) &&
		parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == ""
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	return decodeLimitedJSON(w, r, target, 8192)
}

func decodeLimitedJSON(w http.ResponseWriter, r *http.Request, target any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func setSessionCookie(w http.ResponseWriter, token string, now time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  now.Add(authsession.Lifetime),
		MaxAge:   int(authsession.Lifetime.Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write API response: %v", err)
	}
}

func health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{Status: "ok"})
}
