package privilegedagent

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	networkinventory "github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const (
	defaultSocketPath = "/run/debian-router-agent/agent.sock"
	maxRequestBytes   = 16384
	maxResponseBytes  = 16384
	connectionTimeout = 20 * time.Second
)

// Request is the only message accepted by the privileged agent.
type Request struct {
	IGD                  *networkinventory.IGDChange          `json:"igd,omitempty"`
	File                 *FileCommand                         `json:"file,omitempty"`
	Serial               *SerialProbe                         `json:"serial,omitempty"`
	Update               *UpdateChange                        `json:"update,omitempty"`
	SystemChange         *SystemChange                        `json:"system_change,omitempty"`
	Journal              *JournalQuery                        `json:"journal,omitempty"`
	MQTTChange           *mqtt.Change                         `json:"mqtt_change,omitempty"`
	DDNSChange           *ddns.Change                         `json:"ddns_change,omitempty"`
	ServiceChange        *ServiceChange                       `json:"service_change,omitempty"`
	MonitorChange        *monitor.Change                      `json:"monitor_change,omitempty"`
	SQM                  *sqm.Change                          `json:"sqm,omitempty"`
	VPN                  *vpn.Request                         `json:"vpn,omitempty"`
	Zapret               *ZapretChange                        `json:"zapret,omitempty"`
	RouteLookup          *networkinventory.RouteLookup        `json:"route_lookup,omitempty"`
	WANProvider          *networkinventory.WANProviderRequest `json:"wan_provider,omitempty"`
	PPPoELeave           *networkinventory.PPPoELeave         `json:"pppoe_leave,omitempty"`
	PPPoERevision        *uint64                              `json:"pppoe_revision,omitempty"`
	StaticWANRevision    *uint64                              `json:"static_wan_revision,omitempty"`
	WANDHCPAction        *networkinventory.WANDHCPAction      `json:"wan_dhcp_action,omitempty"`
	RoleChange           *RoleChangeRequest                   `json:"role_change,omitempty"`
	Restore              *RestoreRequest                      `json:"restore,omitempty"`
	ProxyProfile         *proxy.ProfileChange                 `json:"proxy_profile,omitempty"`
	RoutingConfig        *networkinventory.RoutingConfig      `json:"routing_config,omitempty"`
	FirewallRules        *networkinventory.FirewallRules      `json:"firewall_rules,omitempty"`
	FirewallZoneRevision *int                                 `json:"firewall_zone_revision,omitempty"`
	DNSConfig            *networkinventory.LANDNSConfig       `json:"dns_config,omitempty"`
	ReservationCommit    *networkinventory.ReservationCommit  `json:"reservation_commit,omitempty"`
	ReservationID        string                               `json:"reservation_id,omitempty"`
	ReservationBatch     *networkinventory.ReservationBatch   `json:"reservation_batch,omitempty"`
	ReservationChange    *networkinventory.ReservationChange  `json:"reservation_change,omitempty"`
	LANSegmentPlan       *networkinventory.LANSegmentPlan     `json:"lan_segment_plan,omitempty"`
	LANConfig            *networkinventory.LANConfig          `json:"lan_config,omitempty"`
	LANRevision          *string                              `json:"lan_revision,omitempty"`
	LANDestination       string                               `json:"lan_destination,omitempty"`
	WANLineConfig        *networkinventory.WANLineConfig      `json:"wan_line_config,omitempty"`
	Interface            string                               `json:"interface,omitempty"`
	Operation            string                               `json:"operation"`
	StaticWANConfig      *networkinventory.StaticWANConfig    `json:"static_wan_config,omitempty"`
	PPPoEConfig          *networkinventory.PPPoEConfig        `json:"pppoe_config,omitempty"`
	TransactionID        string                               `json:"transaction_id,omitempty"`

	LANConfirmDHCPDisabled bool `json:"lan_confirm_dhcp_disabled,omitempty"`
}

// Response carries operation-specific data. BackupConfigs can contain private credentials.
type Response struct {
	IGD                  *networkinventory.IGDView              `json:"igd,omitempty"`
	FileStatus           *FileStatus                            `json:"file_status,omitempty"`
	FileEpoch            string                                 `json:"file_epoch,omitempty"`
	ConfirmedNetwork     *networkinventory.ConfirmedNetwork     `json:"confirmed_network,omitempty"`
	Serial               *SerialReport                          `json:"serial,omitempty"`
	Update               *UpdateStatus                          `json:"update,omitempty"`
	System               *SystemInfo                            `json:"system,omitempty"`
	Journal              *JournalPage                           `json:"journal,omitempty"`
	MQTT                 *mqtt.Panel                            `json:"mqtt,omitempty"`
	DDNS                 *ddns.Panel                            `json:"ddns,omitempty"`
	Containers           *ContainerStatus                       `json:"containers,omitempty"`
	Registry             *[]RegistryEntry                       `json:"registry,omitempty"`
	ServiceResult        *RegistryEntry                         `json:"service_result,omitempty"`
	MonitorConfig        *monitor.Config                        `json:"monitor_config,omitempty"`
	Monitor              *monitor.Report                        `json:"monitor,omitempty"`
	SQM                  *sqm.Status                            `json:"sqm,omitempty"`
	VPN                  *vpn.Panel                             `json:"vpn,omitempty"`
	OverviewVPN          *TunnelObservation                     `json:"overview_vpn,omitempty"`
	VPNSecret            *[]byte                                `json:"vpn_secret,omitempty"`
	ZapretStatus         *ZapretStatus                          `json:"zapret_status,omitempty"`
	WANDHCPResult        *networkinventory.WANDHCPResult        `json:"wan_dhcp_result,omitempty"`
	RoleState            *networkinventory.RoleState            `json:"role_state,omitempty"`
	RolePlan             *networkinventory.RolePlan             `json:"role_plan,omitempty"`
	RestoreNetwork       bool                                   `json:"restore_network,omitempty"`
	BackupConfigs        *[]BackupConfig                        `json:"backup_configs,omitempty"`
	Diagnostic           *DiagnosticSnapshot                    `json:"diagnostic,omitempty"`
	ServiceStates        *[]ServiceState                        `json:"service_states,omitempty"`
	Traffic              *networkinventory.TrafficSnapshot      `json:"traffic,omitempty"`
	DeviceTraffic        *networkinventory.DeviceTraffic        `json:"device_traffic,omitempty"`
	ProxyProfile         *proxy.Profile                         `json:"proxy_profile,omitempty"`
	WANProbeState        *networkinventory.WANProbeState        `json:"wan_probe_state,omitempty"`
	WANStatus            *networkinventory.WANStatus            `json:"wan_status,omitempty"`
	RoutingStatus        *networkinventory.RoutingStatus        `json:"routing_status,omitempty"`
	RuleSettings         *networkinventory.FirewallRulesStatus  `json:"firewall_rules,omitempty"`
	Firewall             *networkinventory.FirewallStatus       `json:"firewall,omitempty"`
	DNSStatus            *networkinventory.LANDNSStatus         `json:"dns_status,omitempty"`
	ReservationOutcome   *networkinventory.ReservationOutcome   `json:"reservation_outcome,omitempty"`
	ReservationPreview   *networkinventory.ReservationPreview   `json:"reservation_preview,omitempty"`
	Reservations         *networkinventory.DHCPReservations     `json:"reservations,omitempty"`
	LANSegments          *networkinventory.LANSegmentInventory  `json:"lan_segments,omitempty"`
	DHCPLeases           *networkinventory.LANDHCPLeases        `json:"dhcp_leases,omitempty"`
	LANNeighbors         *networkinventory.LANNeighbors         `json:"lan_neighbors,omitempty"`
	LANStatus            *networkinventory.LANStatus            `json:"lan_status,omitempty"`
	LANPreview           *networkinventory.LANPreview           `json:"lan_preview,omitempty"`
	LANConflict          *networkinventory.LANConflict          `json:"lan_conflict,omitempty"`
	WANLineStatus        *networkinventory.WANLineStatus        `json:"wan_line_status,omitempty"`
	WANProfile           *networkinventory.WanProfile           `json:"wan_profile,omitempty"`
	DHCPStatus           *networkinventory.DHCPStatus           `json:"dhcp_status,omitempty"`
	StaticWANTransaction *networkinventory.StaticWANTransaction `json:"static_wan_transaction,omitempty"`
	PPPoETransaction     *networkinventory.PPPoETransaction     `json:"pppoe_transaction,omitempty"`
	PPPoEStatus          *networkinventory.PPPoEStatus          `json:"pppoe_status,omitempty"`
	TransactionStatus    *networkinventory.TransactionStatus    `json:"transaction_status,omitempty"`
	Status               string                                 `json:"status,omitempty"`
	Agent                string                                 `json:"agent,omitempty"`
	Error                string                                 `json:"error,omitempty"`
}

var proxyProfiles = proxy.NewProfileManager("/var/lib/debian-router-agent/proxy-routing")

type staticWANOperations interface {
	Apply(context.Context, networkinventory.StaticWANConfig) (networkinventory.StaticWANTransaction, error)
	Confirm(context.Context, string) error
	Rollback(context.Context, string) error
}

type pppoeOperations interface {
	Apply(context.Context, networkinventory.PPPoEConfig) (networkinventory.PPPoETransaction, error)
	Confirm(context.Context, string) error
	Rollback(context.Context, string) error
	Reconnect(context.Context, *uint64) error
	Leave(context.Context, networkinventory.PPPoELeave) (networkinventory.PPPoETransaction, error)
	Status() (networkinventory.PPPoEStatus, error)
}

// DefaultSocketPath returns the systemd-managed agent socket path.
func DefaultSocketPath() string {
	return defaultSocketPath
}

// Serve accepts bounded requests from peers whose primary GID is allowedGID.
func Serve(ctx context.Context, socketPath string, allowedGID uint32) error {
	manager, err := networkinventory.NewStaticWANManager()
	if err != nil {
		return err
	}
	if err := manager.RecoverPending(ctx); err != nil {
		return fmt.Errorf("recover pending WAN configuration: %w", err)
	}
	if err := manager.RecoverDHCPWAN(ctx); err != nil {
		return fmt.Errorf("recover temporarily disconnected WAN: %w", err)
	}
	pppoe, err := networkinventory.NewPPPoEManager()
	if err != nil {
		return err
	}
	if err := pppoe.RecoverPending(ctx); err != nil {
		return fmt.Errorf("recover pending PPPoE configuration: %w", err)
	}
	roleRecovery, err := manager.RecoverRoles(ctx)
	if err != nil {
		return fmt.Errorf("recover pending role change: %w", err)
	}
	if err := manager.RecoverRoleLANHold(ctx); err != nil {
		return fmt.Errorf("recover LAN isolation: %w", err)
	}
	if !roleRecovery {
		if _, err := os.Lstat("/" + restoreJournalFile); err == nil {
			// The API needs the agent socket to finish an interrupted restore.
			// Resolve its journal before starting services from a network profile.
			go resumeLANAfterRestore(ctx, manager)
		} else if !networkinventory.RestoredNetworkHeld() {
			if err := manager.RecoverLAN(ctx); err != nil {
				log.Printf("restore LAN services: %v", err)
			}
		}
	}
	if err := proxyProfiles.Recover(ctx); err != nil {
		log.Printf("restore proxy profile: %v", err)
	}
	go manager.MaintainFirewall(ctx)
	go watchVPNStartup(ctx, manager.VPNRefresh())
	trafficContext, stopTraffic := context.WithCancel(ctx)
	trafficDone := make(chan struct{})
	go func() {
		defer close(trafficDone)
		manager.MaintainTraffic(trafficContext)
	}()
	defer func() {
		stopTraffic()
		<-trafficDone
	}()
	return serveWithAllOperations(ctx, socketPath, allowedGID, networkinventory.ReadDHCPStatus, manager, pppoe)
}

func resumeLANAfterRestore(ctx context.Context, manager *networkinventory.StaticWANManager) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if _, err := os.Lstat("/" + restoreJournalFile); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if !networkinventory.RestoredNetworkHeld() {
			if err := manager.RecoverLAN(ctx); err != nil {
				log.Printf("resume LAN after restore: %v", err)
			}
		}
		return
	}
}

func serveWithDHCPReader(
	ctx context.Context,
	socketPath string,
	allowedGID uint32,
	readDHCPStatus func(string) (networkinventory.DHCPStatus, error),
) error {
	return serveWithOperations(ctx, socketPath, allowedGID, readDHCPStatus, nil)
}

func serveWithOperations(
	ctx context.Context,
	socketPath string,
	allowedGID uint32,
	readDHCPStatus func(string) (networkinventory.DHCPStatus, error),
	staticWAN staticWANOperations,
) error {
	return serveWithAllOperations(ctx, socketPath, allowedGID, readDHCPStatus, staticWAN, nil)
}

func serveWithAllOperations(
	ctx context.Context,
	socketPath string,
	allowedGID uint32,
	readDHCPStatus func(string) (networkinventory.DHCPStatus, error),
	staticWAN staticWANOperations,
	pppoe pppoeOperations,
) error {
	if socketPath == "" {
		return errors.New("agent socket path is empty")
	}
	if ctx.Err() != nil {
		return nil
	}

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen on privileged agent socket: %w", err)
	}
	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		listener.Close()
		return errors.New("privileged agent requires a Unix stream socket")
	}
	unixListener.SetUnlinkOnClose(true)
	if err := os.Chmod(socketPath, 0660); err != nil {
		listener.Close()
		return fmt.Errorf("set privileged agent socket mode: %w", err)
	}
	defer listener.Close()
	serveDone := make(chan struct{})
	defer close(serveDone)

	go func() {
		select {
		case <-ctx.Done():
			listener.Close()
		case <-serveDone:
		}
	}()

	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept privileged agent connection: %w", err)
		}
		handleConnectionWithAllOperations(connection, allowedGID, readDHCPStatus, staticWAN, pppoe)
	}
}

// SendRequest connects to the agent and sends one operation request.
func SendRequest(ctx context.Context, socketPath, operation string) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: operation})
}

// SendDHCPStatus requests a filtered, read-only DHCP view for one interface.
func SendDHCPStatus(ctx context.Context, socketPath, interfaceName string) (Response, error) {
	return sendRequest(ctx, socketPath, Request{
		Operation: "dhcp-status",
		Interface: interfaceName,
	})
}

// SendApplyStaticWAN sends a fully validated static profile to the privileged agent.
func SendApplyStaticWAN(ctx context.Context, socketPath string, config networkinventory.StaticWANConfig, revision *uint64) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "static-wan-apply", Interface: roles.Active().WAN, StaticWANConfig: &config, StaticWANRevision: revision})
}

// SendConfirmStaticWAN commits a verified static WAN transaction.
func SendConfirmStaticWAN(ctx context.Context, socketPath, transactionID string) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "static-wan-confirm", TransactionID: transactionID})
}

// SendRollbackStaticWAN restores the previous WAN configuration immediately.
func SendRollbackStaticWAN(ctx context.Context, socketPath, transactionID string) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "static-wan-rollback", TransactionID: transactionID})
}

func SendLAN(ctx context.Context, socketPath string, request Request) (Response, error) {
	return sendRequest(ctx, socketPath, request)
}

func SendWANLine(ctx context.Context, socketPath string, config *networkinventory.WANLineConfig) (Response, error) {
	operation := "wan-line-status"
	if config != nil {
		operation = "wan-line-apply"
	}
	return sendRequest(ctx, socketPath, Request{Operation: operation, WANLineConfig: config})
}

func SendApplyPPPoE(ctx context.Context, socketPath string, config networkinventory.PPPoEConfig) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "pppoe-apply", Interface: roles.Active().WAN, PPPoEConfig: &config})
}

func SendPPPoEStatus(ctx context.Context, socketPath string) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "pppoe-status"})
}

func SendWANProfile(ctx context.Context, socketPath string) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "wan-profile"})
}

func SendConfirmPPPoE(ctx context.Context, socketPath, transactionID string) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "pppoe-confirm", TransactionID: transactionID})
}

func SendRollbackPPPoE(ctx context.Context, socketPath, transactionID string) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "pppoe-rollback", TransactionID: transactionID})
}

func SendReconnectPPPoE(ctx context.Context, socketPath string, revision *uint64) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "pppoe-reconnect", PPPoERevision: revision})
}

func SendLeavePPPoE(ctx context.Context, socketPath string, change networkinventory.PPPoELeave) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "pppoe-leave", PPPoELeave: &change})
}

func SendWANProvider(ctx context.Context, socketPath string, config networkinventory.WANProviderRequest) (Response, error) {
	return sendRequest(ctx, socketPath, Request{Operation: "wan-provider-apply", WANProvider: &config})
}

func sendRequest(ctx context.Context, socketPath string, request Request) (Response, error) {
	var empty Response
	connection, err := dialAgent(ctx, socketPath)
	if err != nil {
		return empty, fmt.Errorf("connect to privileged agent: %w", err)
	}
	defer connection.Close()
	if request.Serial != nil {
		stop := context.AfterFunc(ctx, func() { connection.Close() })
		defer stop()
	}
	timeout := connectionTimeout
	if request.File != nil || request.Operation == "vpn-control" {
		timeout = 50 * time.Second
	}
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return empty, fmt.Errorf("set privileged agent deadline: %w", err)
	}

	encoder := json.NewEncoder(connection)
	if err := encoder.Encode(request); err != nil {
		return empty, fmt.Errorf("send privileged agent request: %w", err)
	}
	if unixConnection, ok := connection.(*net.UnixConn); ok {
		if err := unixConnection.CloseWrite(); err != nil {
			return empty, fmt.Errorf("finish privileged agent request: %w", err)
		}
	}

	responseLimit := int64(maxResponseBytes)
	if request.Operation == "lan-dns-status" || request.Operation == "lan-segments" {
		responseLimit = networkinventory.DNSWireLimit
	}
	if request.Operation == "vpn-panel" || request.Operation == "vpn-control" {
		responseLimit = 65536
	}
	if request.Operation == "firewall-rules-status" {
		responseLimit = networkinventory.FirewallRulesWireLimit
	}
	if request.Operation == "overview-sources" || request.Operation == "monitor-status" || request.Operation == "routing-status" || request.Operation == "traffic-status" || request.Operation == "device-traffic" {
		responseLimit = 1 << 20
	}
	if request.Operation == "reservation-preview" {
		responseLimit = 128 << 10
	}
	if request.Operation == "lan-dhcp-leases" {
		responseLimit = networkinventory.LANDHCPLeaseResponseLimit
	}
	if request.Operation == "lan-neighbors" {
		responseLimit = networkinventory.LANNeighborResponseLimit
	}
	if request.Operation == "network-projection" {
		responseLimit = 3 << 20
	}
	if request.Operation == "backup-configs" || request.Operation == "configuration-sources" {
		responseLimit = 2 * MaxBackupConfigBytes
	}
	decoder := json.NewDecoder(io.LimitReader(connection, responseLimit))
	decoder.DisallowUnknownFields()
	var response Response
	if err := decoder.Decode(&response); err != nil {
		return empty, fmt.Errorf("read privileged agent response: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return empty, errors.New("privileged agent returned multiple responses")
		}
		return empty, fmt.Errorf("read privileged agent response trailer: %w", err)
	}
	return response, nil
}

func dialAgent(ctx context.Context, socketPath string) (net.Conn, error) {
	deadline := time.Now().Add(connectionTimeout)
	dialer := net.Dialer{Timeout: 100 * time.Millisecond}
	var lastErr error
	for {
		connection, err := dialer.DialContext(ctx, "unix", socketPath)
		if err == nil {
			return connection, nil
		}
		lastErr = err
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		wait := time.Until(deadline)
		if wait <= 0 {
			return nil, lastErr
		}
		if wait > 25*time.Millisecond {
			wait = 25 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func handleConnection(
	connection net.Conn,
	allowedGID uint32,
	readDHCPStatus func(string) (networkinventory.DHCPStatus, error),
) {
	handleConnectionWithOperations(connection, allowedGID, readDHCPStatus, nil)
}

func handleConnectionWithOperations(
	connection net.Conn,
	allowedGID uint32,
	readDHCPStatus func(string) (networkinventory.DHCPStatus, error),
	staticWAN staticWANOperations,
) {
	handleConnectionWithAllOperations(connection, allowedGID, readDHCPStatus, staticWAN, nil)
}

func handleConnectionWithAllOperations(
	connection net.Conn,
	allowedGID uint32,
	readDHCPStatus func(string) (networkinventory.DHCPStatus, error),
	staticWAN staticWANOperations,
	pppoe pppoeOperations,
) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(connectionTimeout))

	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		writeResponse(connection, Response{Error: "unauthorized"})
		return
	}
	peerGID, err := unixPeerGID(unixConnection)
	if err != nil || peerGID != allowedGID {
		writeResponse(connection, Response{Error: "unauthorized"})
		return
	}

	request, err := decodeRequest(connection)
	if err != nil {
		writeResponse(connection, Response{Error: "invalid_request"})
		return
	}
	if request.IGD != nil || request.Operation == "igd-status" || request.Operation == "igd-change" {
		if request != (Request{Operation: "igd-status"}) && (request.IGD == nil || !request.IGD.Valid() || request != (Request{Operation: "igd-change", IGD: request.IGD})) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		view, err := networkinventory.IGDPanel(ctx, request.IGD)
		if err != nil {
			writeResponse(connection, Response{Error: "igd_unavailable"})
			return
		}
		writeResponse(connection, Response{IGD: &view})
		return
	}
	if request.Operation == "configuration-file" {
		_ = connection.SetDeadline(time.Now().Add(50 * time.Second))
		writeResponse(connection, runFileCommand(*request.File))
		return
	}
	if request.Operation == "network-projection" || request.Operation == "configuration-sources" {
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok || manager == nil || request != (Request{Operation: request.Operation}) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		writeResponse(connection, projectOwners(manager, request.Operation == "configuration-sources"))
		return
	}
	if request.Serial != nil || request.Operation == "serial-list" || request.Operation == "serial-loopback" {
		writeResponse(connection, serialRequest(unixConnection, request))
		return
	}
	if request.Update != nil || request.Operation == "update-status" || request.Operation == "update-request" {
		writeResponse(connection, updateRequest(request))
		return
	}
	if request.SystemChange != nil || request.Operation == "system-info" || request.Operation == "system-change" {
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok || manager == nil {
			writeResponse(connection, Response{Error: "unavailable"})
			return
		}
		if request == (Request{Operation: "system-info"}) || (request.SystemChange != nil && request == (Request{Operation: "system-change", SystemChange: request.SystemChange}) && request.SystemChange.Valid()) {
			writeResponse(connection, systemRequest(manager, request.SystemChange))
		} else {
			writeResponse(connection, Response{Error: "invalid_system_change"})
		}
		return
	}
	if request.Journal != nil || request.Operation == "journal-page" {
		if request != (Request{Operation: "journal-page", Journal: request.Journal}) || request.Journal == nil || !request.Journal.Valid() {
			writeResponse(connection, Response{Error: "invalid_journal"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		writeResponse(connection, readJournal(ctx, *request.Journal))
		return
	}
	if request.DDNSChange != nil || request.Operation == "ddns-panel" {
		if request != (Request{Operation: "ddns-panel", DDNSChange: request.DDNSChange}) {
			writeResponse(connection, Response{Error: "invalid_settings"})
			return
		}
		writeResponse(connection, ddnsPanel(request.DDNSChange))
		return
	}
	if request.MQTTChange != nil || request.Operation == "mqtt-panel" {
		if request != (Request{Operation: "mqtt-panel", MQTTChange: request.MQTTChange}) {
			writeResponse(connection, Response{Error: "invalid_settings"})
			return
		}
		writeResponse(connection, mqttPanel(request.MQTTChange))
		return
	}
	if request.Operation == "container-status" {
		if request != (Request{Operation: "container-status"}) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		writeResponse(connection, Response{Containers: containerStatus(ctx)})
		return
	}
	if request.ServiceChange != nil || request.Operation == "service-change" || request.Operation == "service-registry" {
		if request == (Request{Operation: "service-registry"}) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			entries := registry(ctx)
			writeResponse(connection, Response{Registry: &entries})
		} else if request.ServiceChange != nil && request == (Request{Operation: "service-change", ServiceChange: request.ServiceChange}) {
			writeResponse(connection, changeService(*request.ServiceChange))
		} else {
			writeResponse(connection, Response{Error: "invalid_service_request"})
		}
		return
	}
	if request.MonitorChange != nil || request.Operation == "monitor-save" {
		change := request.MonitorChange
		if request.Operation != "monitor-save" || change == nil || request != (Request{Operation: "monitor-save", MonitorChange: change}) || change.Validate() != nil {
			writeResponse(connection, Response{Error: "invalid_monitor"})
			return
		}
		writeResponse(connection, monitorRequest(change))
		return
	}
	if request.Operation == "vpn-panel" || request.Operation == "vpn-control" || request.VPN != nil {
		if request.Operation == "vpn-control" {
			_ = connection.SetDeadline(time.Now().Add(50 * time.Second))
		}
		writeResponse(connection, handleVPN(request))
		return
	}
	if strings.HasPrefix(request.Operation, "zapret-") || request.Zapret != nil {
		writeResponse(connection, handleZapret(request))
		return
	}
	if strings.HasPrefix(request.Operation, "restore-") || request.Restore != nil {
		writeResponse(connection, handleRestoreRequest(request))
		return
	}
	if strings.HasPrefix(request.Operation, "roles-") || request.RoleChange != nil {
		manager, _ := staticWAN.(*networkinventory.StaticWANManager)
		writeResponse(connection, handleRoleRequest(request, manager))
		return
	}
	if networkWriteOperation(request.Operation) && networkinventory.RestoredNetworkHeld() {
		writeResponse(connection, Response{Error: "restored_network_pending"})
		return
	}
	if (request.WANDHCPAction != nil && !strings.HasPrefix(request.Operation, "wan-dhcp-")) ||
		(request.StaticWANRevision != nil && request.Operation != "static-wan-apply") ||
		(request.PPPoELeave != nil && request.Operation != "pppoe-leave") ||
		(request.PPPoERevision != nil && request.Operation != "pppoe-reconnect") {
		writeResponse(connection, Response{Error: "invalid_request"})
		return
	}
	if request.WANLineConfig != nil && request.Operation != "wan-line-apply" ||
		request.WANProvider != nil && request.Operation != "wan-provider-apply" {
		writeResponse(connection, Response{Error: "invalid_request"})
		return
	}
	if request.SQM != nil && request.Operation != "sqm-change" || request.DNSConfig != nil && request.Operation != "lan-dns-save" ||
		request.ProxyProfile != nil && request.Operation != "proxy-profile-apply" ||
		request.RouteLookup != nil && (request.Operation != "routing-status" || !request.RouteLookup.Valid()) ||
		request.RoutingConfig != nil && request.Operation != "routing-apply" ||
		request.FirewallRules != nil && request.Operation != "firewall-rules-apply" ||
		request.ReservationChange != nil && request.Operation != "reservation-change" ||
		request.LANSegmentPlan != nil && request.Operation != "lan-segment-plan" ||
		(request.LANConfig != nil && request.Operation != "lan-apply" && request.Operation != "lan-preview") ||
		(request.LANConfirmDHCPDisabled && request.Operation != "lan-apply") ||
		(request.LANRevision != nil && (request.Operation != "lan-apply" || !networkinventory.ValidLANRevision(*request.LANRevision))) ||
		(request.LANDestination != "" && request.Operation != "lan-confirm") {
		writeResponse(connection, Response{Error: "invalid_request"})
		return
	}
	switch request.Operation {
	case "wan-provider-apply":
		config := request.WANProvider
		request.Operation, request.WANProvider = "", nil
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok || request != (Request{}) || config == nil || config.Revision == nil ||
			networkinventory.ValidateWANProvider(config.WANProviderConfig) != nil {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		transaction, err := manager.ApplyWANProvider(ctx, *config)
		if err != nil {
			writeResponse(connection, Response{Error: pppoeChangeError(err, "wan_provider_apply_failed")})
			return
		}
		writeResponse(connection, Response{StaticWANTransaction: &transaction})
	case "wan-dhcp-select", "wan-dhcp-renew", "wan-dhcp-release":
		manager, _ := staticWAN.(*networkinventory.StaticWANManager)
		writeResponse(connection, handleWANDHCPRequest(request, manager))
	case "lan-neighbors":
		request.Operation = ""
		if request != (Request{}) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		result, err := networkinventory.ReadLANNeighbors(context.Background())
		if err != nil {
			writeResponse(connection, Response{Error: networkinventory.ErrLANNeighborsUnavailable.Error()})
			return
		}
		writeResponse(connection, Response{LANNeighbors: &result})
	case "device-traffic":
		request.Operation = ""
		if request != (Request{}) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		result, err := manager.ObservedDeviceTraffic(ctx)
		if err != nil {
			writeResponse(connection, Response{Error: "traffic_unavailable"})
			return
		}
		writeResponse(connection, Response{DeviceTraffic: &result})
	case "network-transaction-status":
		request.Operation = ""
		if request != (Request{}) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		status, err := manager.TransactionStatus()
		if err != nil {
			writeResponse(connection, Response{Error: "network_transaction_unavailable"})
			return
		}
		if status.CanConfirm && status.Transaction.Kind == "pppoe" {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			manager, ok := pppoe.(*networkinventory.PPPoEManager)
			status.CanConfirm = ok && manager.CandidateReady(ctx, status.Transaction.ID)
		}
		if status.CanConfirm && status.Transaction.Kind == "wan-line" {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			status.CanConfirm = manager.LineCandidateReady(ctx, status.Transaction.ID)
		}
		if status.CanConfirm && status.Transaction.Kind == "static-wan" {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			status.CanConfirm = manager.ProviderCandidateReady(ctx, status.Transaction.ID)
		}
		writeResponse(connection, Response{TransactionStatus: &status})
	case "proxy-profile-status", "proxy-profile-apply":
		if (request.Operation == "proxy-profile-apply") != (request.ProxyProfile != nil) ||
			request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil ||
			request.TransactionID != "" {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		if request.ProxyProfile != nil {
			if err := proxyProfiles.Apply(ctx, *request.ProxyProfile); err != nil {
				writeResponse(connection, Response{Error: err.Error()})
				return
			}
		}
		profile, err := proxyProfiles.Status()
		if err != nil {
			writeResponse(connection, Response{Error: err.Error()})
			return
		}
		writeResponse(connection, Response{ProxyProfile: &profile})
		return
	case "sqm-change", "sqm-status", "lan-status", "lan-preview", "lan-apply", "lan-confirm", "lan-segments", "lan-segment-plan", "lan-dhcp-leases", "reservation-list", "reservation-preview", "reservation-commit", "reservation-result", "reservation-change", "lan-dns-status", "lan-dns-save", "lan-dns-clear",
		"firewall-status", "firewall-apply", "firewall-rules-status", "firewall-rules-apply", "routing-status", "routing-apply", "traffic-status":
		if request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil || request.WANLineConfig != nil ||
			(request.Operation == "lan-apply" || request.Operation == "lan-preview") != (request.LANConfig != nil) ||
			(request.Operation == "lan-apply") != (request.LANRevision != nil) ||
			(request.Operation == "sqm-change") != (request.SQM != nil) ||
			(request.Operation == "lan-dns-save") != (request.DNSConfig != nil) ||
			(request.Operation == "firewall-rules-apply") != (request.FirewallRules != nil) ||
			(request.Operation == "routing-apply") != (request.RoutingConfig != nil) ||
			(request.Operation == "reservation-change") != (request.ReservationChange != nil) ||
			(request.Operation == "lan-segment-plan") != (request.LANSegmentPlan != nil) ||
			(request.Operation == "lan-confirm") != (request.TransactionID != "" && request.LANDestination != "") ||
			(request.Operation != "lan-confirm" && request.TransactionID != "") {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		writeResponse(connection, handleLANRequest(ctx, manager, request))

	case "status", "service-status", "monitor-status", "diagnostic-report", "backup-configs":
		if request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil || request.TransactionID != "" {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		if request.Operation == "backup-configs" {
			manager, ok := staticWAN.(*networkinventory.StaticWANManager)
			if !ok {
				writeResponse(connection, Response{Error: "unsupported_operation"})
				return
			}
			var configs []BackupConfig
			err := manager.WithSystemMaintenance(func() error {
				if networkinventory.RestoredNetworkHeld() {
					return networkinventory.ErrStaticWANPending
				}
				var readErr error
				configs, readErr = captureConfiguration()
				return readErr
			})
			if err != nil {
				if errors.Is(err, networkinventory.ErrStaticWANPending) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, ErrGenerationChanged) || errors.Is(err, errNetworkChanged) {
					writeResponse(connection, Response{Error: "snapshot_busy"})
					return
				}
				writeResponse(connection, Response{Error: "backup_configs_unavailable"})
				return
			}
			writeResponse(connection, Response{Status: "ok", BackupConfigs: &configs})
			return
		}
		if request.Operation == "diagnostic-report" {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			diagnostic := readDiagnostics(ctx)
			writeResponse(connection, Response{Diagnostic: &diagnostic})
			return
		}
		if request.Operation == "monitor-status" {
			writeResponse(connection, monitorRequest(nil))
			return
		}
		if request.Operation == "service-status" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			states := readServiceStates(ctx)
			writeResponse(connection, Response{ServiceStates: &states})
			return
		}
		writeResponse(connection, Response{Status: "ok", Agent: "ready"})
	case "dhcp-status":
		if !networkinventory.ValidInterfaceName(request.Interface) || request.StaticWANConfig != nil || request.PPPoEConfig != nil || request.TransactionID != "" {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		status, err := readDHCPStatus(request.Interface)
		if err != nil {
			writeResponse(connection, Response{Error: "network_status_unavailable"})
			return
		}
		writeResponse(connection, Response{DHCPStatus: &status})
	case "overview-sources":
		if request != (Request{Operation: "overview-sources"}) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		manager, _ := staticWAN.(*networkinventory.StaticWANManager)
		writeResponse(connection, overviewSources(manager))
		return
	case "wan-profile":
		if request != (Request{Operation: "wan-profile"}) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		profile, err := manager.ReadWANProfile(ctx)
		if err != nil {
			writeResponse(connection, Response{Error: "wan_profile_unavailable"})
			return
		}
		writeResponse(connection, Response{WANProfile: &profile})
	case "wan-status":
		if request != (Request{Operation: "wan-status"}) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		status, err := manager.ReadWANStatus(ctx)
		if err != nil {
			writeResponse(connection, Response{Error: "network_status_unavailable"})
			return
		}
		writeResponse(connection, Response{WANStatus: &status})
	case "wan-probe-state":
		if request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil || request.TransactionID != "" {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		state, err := networkinventory.ReadWANProbeState(ctx)
		if err != nil {
			writeResponse(connection, Response{Error: "network_status_unavailable"})
			return
		}
		writeResponse(connection, Response{WANProbeState: &state})
	case "wan-line-status", "wan-line-apply":
		if request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil ||
			request.TransactionID != "" || (request.Operation == "wan-line-apply") != (request.WANLineConfig != nil) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		manager, ok := staticWAN.(*networkinventory.StaticWANManager)
		if !ok {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		if request.WANLineConfig == nil {
			status, err := manager.WANLineStatus()
			if err != nil {
				writeResponse(connection, Response{Error: "wan_line_status_unavailable"})
				return
			}
			writeResponse(connection, Response{WANLineStatus: &status})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		status, err := manager.WANLineStatus()
		if err != nil {
			writeResponse(connection, Response{Error: "wan_line_status_unavailable"})
			return
		}
		if status.Protocol == "pppoe" {
			manager, ok := pppoe.(*networkinventory.PPPoEManager)
			if !ok {
				writeResponse(connection, Response{Error: "unsupported_operation"})
				return
			}
			transaction, err := manager.ApplyLine(ctx, *request.WANLineConfig)
			if err != nil {
				writeResponse(connection, Response{Error: pppoeChangeError(err, "wan_line_apply_failed")})
				return
			}
			writeResponse(connection, Response{PPPoETransaction: &transaction})
			return
		}
		transaction, err := manager.ApplyWANLine(ctx, *request.WANLineConfig)
		if err != nil {
			writeResponse(connection, Response{Error: pppoeChangeError(err, "wan_line_apply_failed")})
			return
		}
		writeResponse(connection, Response{StaticWANTransaction: &transaction})
	case "static-wan-apply":
		if request.Interface != roles.Active().WAN || request.StaticWANConfig == nil || request.PPPoEConfig != nil || request.TransactionID != "" {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		if err := networkinventory.ValidateStaticWAN(*request.StaticWANConfig); err != nil {
			writeResponse(connection, Response{Error: "invalid_static_config"})
			return
		}
		if staticWAN == nil {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		var transaction networkinventory.StaticWANTransaction
		var err error
		if manager, ok := staticWAN.(*networkinventory.StaticWANManager); ok {
			transaction, err = manager.ApplyStaticProfile(ctx, *request.StaticWANConfig, request.StaticWANRevision)
		} else {
			transaction, err = staticWAN.Apply(ctx, *request.StaticWANConfig)
		}
		if errors.Is(err, networkinventory.ErrStaticWANPending) {
			writeResponse(connection, Response{Error: "network_change_conflict"})
			return
		}
		if err != nil {
			for _, known := range []error{networkinventory.ErrDHCPWANRevision, networkinventory.ErrDHCPWANControl, networkinventory.ErrWANMode, networkinventory.ErrStaticWANOverlap} {
				if errors.Is(err, known) {
					writeResponse(connection, Response{Error: known.Error()})
					return
				}
			}
			if errors.Is(err, networkinventory.ErrStaticWANLinkDown) {
				writeResponse(connection, Response{Error: "link_down"})
				return
			}
			writeResponse(connection, Response{Error: "static_wan_apply_failed"})
			return
		}
		writeResponse(connection, Response{StaticWANTransaction: &transaction})
	case "static-wan-confirm", "static-wan-rollback":
		if request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil || !validTransactionID(request.TransactionID) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		if staticWAN == nil {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		var err error
		result := "confirmed"
		if request.Operation == "static-wan-confirm" {
			err = staticWAN.Confirm(ctx, request.TransactionID)
		} else {
			result = "rolled_back"
			err = staticWAN.Rollback(ctx, request.TransactionID)
		}
		if err != nil {
			writeResponse(connection, Response{Error: "static_wan_transaction_failed"})
			return
		}
		writeResponse(connection, Response{Status: result})
	case "pppoe-status":
		if request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil || request.TransactionID != "" {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		if pppoe == nil {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		status, err := pppoe.Status()
		if err != nil {
			writeResponse(connection, Response{Error: "pppoe_status_unavailable"})
			return
		}
		writeResponse(connection, Response{PPPoEStatus: &status})
	case "pppoe-apply":
		if request.Interface != roles.Active().WAN || request.PPPoEConfig == nil || request.StaticWANConfig != nil || request.TransactionID != "" || networkinventory.ValidatePPPoEConfig(*request.PPPoEConfig) != nil {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		if pppoe == nil {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		transaction, err := pppoe.Apply(ctx, *request.PPPoEConfig)
		if err != nil {
			writeResponse(connection, Response{Error: pppoeChangeError(err, "pppoe_apply_failed")})
			return
		}
		writeResponse(connection, Response{PPPoETransaction: &transaction})
	case "pppoe-leave":
		change := request.PPPoELeave
		request.Operation, request.PPPoELeave = "", nil
		if request != (Request{}) || change == nil || networkinventory.ValidatePPPoELeave(*change) != nil {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		if pppoe == nil {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		transaction, err := pppoe.Leave(ctx, *change)
		if err != nil {
			writeResponse(connection, Response{Error: pppoeChangeError(err, "pppoe_leave_failed")})
			return
		}
		writeResponse(connection, Response{PPPoETransaction: &transaction})
	case "pppoe-confirm", "pppoe-rollback":
		if request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil || !validTransactionID(request.TransactionID) {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		if pppoe == nil {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		result := "rolled_back"
		var err error
		if request.Operation == "pppoe-confirm" {
			result = "confirmed"
			err = pppoe.Confirm(ctx, request.TransactionID)
		} else {
			err = pppoe.Rollback(ctx, request.TransactionID)
		}
		if err != nil {
			writeResponse(connection, Response{Error: "pppoe_transaction_failed"})
			return
		}
		writeResponse(connection, Response{Status: result})
	case "pppoe-reconnect":
		if request.Interface != "" || request.StaticWANConfig != nil || request.PPPoEConfig != nil || request.TransactionID != "" {
			writeResponse(connection, Response{Error: "invalid_request"})
			return
		}
		if pppoe == nil {
			writeResponse(connection, Response{Error: "unsupported_operation"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
		defer cancel()
		if err := pppoe.Reconnect(ctx, request.PPPoERevision); err != nil {
			writeResponse(connection, Response{Error: pppoeChangeError(err, "pppoe_reconnect_failed")})
			return
		}
		writeResponse(connection, Response{Status: "reconnecting"})
	default:
		writeResponse(connection, Response{Error: "unsupported_operation"})
	}
}

func pppoeChangeError(err error, fallback string) string {
	switch {
	case errors.Is(err, networkinventory.ErrStaticWANPending), errors.Is(err, networkinventory.ErrPPPoEPending):
		return "network_change_conflict"
	case errors.Is(err, networkinventory.ErrPPPoELinkDown), errors.Is(err, networkinventory.ErrStaticWANLinkDown):
		return "link_down"
	case errors.Is(err, networkinventory.ErrPPPoENotConnected):
		return "pppoe_not_configured"
	default:
		for _, known := range []error{networkinventory.ErrDHCPWANRevision, networkinventory.ErrDHCPWANControl,
			networkinventory.ErrWANMode, networkinventory.ErrPPPoENoSavedPassword,
			networkinventory.ErrPPPoERoutedIPv6, networkinventory.ErrPPPoELineSize, networkinventory.ErrStaticWANOverlap,
			networkinventory.ErrDHCPWANMode, networkinventory.ErrWANProviderMetric, networkinventory.ErrWANProvider} {
			if errors.Is(err, known) {
				return known.Error()
			}
		}
		return fallback
	}
}

func validTransactionID(id string) bool {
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

func decodeRequest(reader io.Reader) (Request, error) {
	payload, err := io.ReadAll(io.LimitReader(reader, restoreWireLimit+1))
	if err != nil || len(payload) == 0 || len(payload) > restoreWireLimit || payload[len(payload)-1] != '\n' {
		return Request{}, errors.New("request is incomplete or too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request Request
	if err := decoder.Decode(&request); err != nil {
		return Request{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return Request{}, errors.New("request contains multiple JSON values")
		}
		return Request{}, err
	}
	if request.Operation == "" {
		return Request{}, errors.New("request operation is empty")
	}
	if request.ReservationCommit != nil && request.Operation != "reservation-commit" ||
		request.ReservationID != "" && request.Operation != "reservation-result" ||
		request.ReservationBatch != nil && request.Operation != "reservation-preview" {
		return Request{}, errors.New("unexpected reservation batch")
	}
	if request.File != nil && request.Operation != "configuration-file" {
		return Request{}, errors.New("unexpected file command")
	}
	if request.Operation == "vpn-control" || request.Operation == "configuration-file" || request.Operation == "reservation-commit" || request.Operation == "reservation-result" {
		// These are machine-generated messages. Require exactly the fields
		// encoded by the typed client, without aliases, duplicates or nulls.
		raw := jsontext.Value(payload)
		encoded, err := json.Marshal(request)
		expected := jsontext.Value(encoded)
		if err != nil || raw.Canonicalize() != nil || expected.Canonicalize() != nil || !bytes.Equal(raw, expected) {
			return Request{}, errors.New("invalid typed request")
		}
	}
	limit := maxRequestBytes
	switch request.Operation {
	case "configuration-file":
		if request.File == nil || request != (Request{Operation: request.Operation, File: request.File}) || !request.File.Valid() {
			return Request{}, errors.New("invalid file command")
		}
		limit = (2 << 20) + 2048
	case "reservation-commit":
		c := request.ReservationCommit
		if c == nil || request != (Request{Operation: request.Operation, ReservationCommit: c}) || c.CheckShape() != nil {
			return Request{}, errors.New("invalid reservation commit")
		}
		limit = 256 << 10
	case "reservation-result":
		if request != (Request{Operation: request.Operation, ReservationID: request.ReservationID}) || !networkinventory.ValidReservationID(request.ReservationID) {
			return Request{}, errors.New("invalid reservation id")
		}
	case "reservation-preview":
		batch := request.ReservationBatch
		if batch == nil || request != (Request{Operation: "reservation-preview", ReservationBatch: batch}) || batch.CheckShape() != nil {
			return Request{}, errors.New("invalid reservation preview")
		}
		limit = 256 << 10
	case "serial-list", "serial-loopback":
		limit = 256
	case "restore-apply":
		limit = restoreWireLimit
	case "lan-dns-save":
		limit = networkinventory.DNSWireLimit
	case "firewall-rules-apply":
		limit = networkinventory.FirewallRulesWireLimit
	}
	if len(payload) > limit {
		return Request{}, errors.New("request is too large")
	}
	return request, nil
}

func handleRestoreRequest(request Request) Response {
	payload := request.Restore
	if payload == nil || !ValidRestoreID(payload.ID) {
		return Response{Error: "invalid_request"}
	}
	op := request.Operation
	request.Restore = nil
	request.Operation = ""
	if request != (Request{}) || (op != "restore-apply" && op != "restore-rollback" && op != "restore-finalize") ||
		(op != "restore-apply" && len(payload.Configs) != 0) {
		return Response{Error: "invalid_request"}
	}
	changed, err := runRestoreWorker(op, *payload)
	if err != nil {
		return Response{Error: "restore_config_failed"}
	}
	return Response{Status: "ok", RestoreNetwork: changed}
}

func networkWriteOperation(operation string) bool {
	switch operation {
	case "wan-dhcp-select", "wan-dhcp-renew", "wan-dhcp-release", "wan-provider-apply":
		return true
	case "sqm-change", "lan-apply", "lan-confirm", "reservation-change", "reservation-commit", "lan-dns-save", "lan-dns-clear",
		"firewall-apply", "firewall-confirm", "firewall-rollback", "firewall-rules-apply",
		"routing-apply", "wan-line-apply", "static-wan-apply", "static-wan-confirm", "static-wan-rollback",
		"pppoe-apply", "pppoe-leave", "pppoe-confirm", "pppoe-rollback", "pppoe-reconnect":
		return true
	}
	return false
}

func writeResponse(writer io.Writer, response Response) {
	_ = json.NewEncoder(writer).Encode(response)
}

func handleLANRequest(ctx context.Context, manager *networkinventory.StaticWANManager, request Request) Response {
	switch request.Operation {
	case "sqm-status", "sqm-change":
		result, err := manager.SQM(ctx, request.SQM)
		if errors.Is(err, networkinventory.ErrSQMConflict) {
			return Response{Error: "sqm_conflict"}
		}
		if err != nil {
			return Response{Error: "sqm_unavailable"}
		}
		return Response{SQM: &result}
	case "traffic-status":
		snapshot, err := manager.Traffic(ctx)
		if err != nil {
			log.Printf("read traffic accounting: %v", err)
			return Response{Error: "traffic_unavailable"}
		}
		return Response{Traffic: &snapshot}
	case "routing-status":
		result, err := manager.RoutingStatus(ctx)
		if err != nil {
			return Response{Error: "routing_unavailable"}
		}
		if request.RouteLookup != nil {
			result.Lookup = manager.LookupRoute(ctx, *request.RouteLookup)
		}
		return Response{RoutingStatus: &result}
	case "routing-apply":
		result, err := manager.ApplyRouting(ctx, *request.RoutingConfig)
		switch {
		case err == nil:
			return Response{StaticWANTransaction: &result}
		case errors.Is(err, networkinventory.ErrStaticWANPending):
			return Response{Error: "network_change_pending"}
		case errors.Is(err, networkinventory.ErrInvalidRouting),
			errors.Is(err, networkinventory.ErrRoutingOverlap), errors.Is(err, networkinventory.ErrRoutingRevision),
			errors.Is(err, networkinventory.ErrRoutingGateway),
			errors.Is(err, networkinventory.ErrRoutingWAN),
			errors.Is(err, networkinventory.ErrRoutingResources):
			return Response{Error: err.Error()}
		default:
			log.Printf("apply routing: %v", err)
			return Response{Error: "routing_unavailable"}
		}
	case "firewall-rules-status":
		result, err := manager.FirewallRulesStatus(ctx)
		if err != nil {
			return Response{Error: "firewall_unavailable"}
		}
		return Response{RuleSettings: &result}
	case "firewall-rules-apply":
		result, err := manager.ApplyFirewallRules(ctx, *request.FirewallRules)
		switch {
		case err == nil:
			return Response{StaticWANTransaction: &result}
		case errors.Is(err, networkinventory.ErrStaticWANPending):
			return Response{Error: "network_change_pending"}
		case errors.Is(err, networkinventory.ErrInvalidFirewallRules):
			return Response{Error: "invalid_firewall_rules"}
		case errors.Is(err, networkinventory.ErrFirewallRulesRevision):
			return Response{Error: err.Error()}
		default:
			log.Printf("apply firewall rules: %v", err)
			return Response{Error: "firewall_unavailable"}
		}
	case "firewall-status":
		result, err := manager.FirewallStatus(ctx)
		if err != nil {
			return Response{Error: "firewall_unavailable"}
		}
		return Response{Firewall: &result}
	case "firewall-apply":
		result, err := manager.ApplyFirewall(ctx, request.FirewallZoneRevision)
		if errors.Is(err, networkinventory.ErrStaticWANPending) {
			return Response{Error: "network_change_pending"}
		}
		if errors.Is(err, networkinventory.ErrFirewallZoneRevision) {
			return Response{Error: err.Error()}
		}
		if err != nil {
			log.Printf("apply firewall: %v", err)
			return Response{Error: "firewall_unavailable"}
		}
		return Response{StaticWANTransaction: &result}
	case "lan-dns-status":
		result, err := manager.LANDNSStatus()
		if err != nil {
			return Response{Error: "lan_dns_unavailable"}
		}
		return Response{DNSStatus: &result}
	case "lan-dns-save":
		return dnsChangeResponse(manager.ApplyLANDNS(ctx, *request.DNSConfig))
	case "lan-dns-clear":
		return dnsChangeResponse(manager.ClearLANDNSCache(ctx))
	case "reservation-commit", "reservation-result":
		var out networkinventory.ReservationOutcome
		var err error
		if request.Operation == "reservation-result" {
			out, err = manager.ReservationResult(request.ReservationID)
		} else {
			out, err = manager.CommitReservations(ctx, *request.ReservationCommit)
		}
		switch {
		case errors.Is(err, networkinventory.ErrReservationMissing):
			return Response{Error: "reservation_missing"}
		case errors.Is(err, networkinventory.ErrStaticWANPending), errors.Is(err, networkinventory.ErrReservationChanged), errors.Is(err, networkinventory.ErrReservationConflict):
			return Response{Error: "reservation_changed"}
		case err != nil:
			return Response{Error: "reservations_unavailable"}
		}
		return Response{ReservationOutcome: &out}
	case "reservation-preview":
		preview, err := manager.PreviewReservations(ctx, *request.ReservationBatch)
		switch {
		case errors.Is(err, networkinventory.ErrStaticWANPending), errors.Is(err, networkinventory.ErrReservationChanged):
			return Response{Error: "reservation_changed"}
		case err != nil:
			return Response{Error: "reservations_unavailable"}
		}
		return Response{ReservationPreview: &preview}
	case "reservation-list":
		result, err := manager.ListDHCPReservations()
		if err != nil {
			return Response{Error: "reservations_unavailable"}
		}
		return Response{Reservations: &result}
	case "reservation-change":
		err := manager.ChangeDHCPReservation(ctx, *request.ReservationChange)
		switch {
		case err == nil:
			return Response{Status: "saved"}
		case errors.Is(err, networkinventory.ErrStaticWANPending):
			return Response{Error: "network_change_pending"}
		case errors.Is(err, networkinventory.ErrReservationInvalid),
			errors.Is(err, networkinventory.ErrReservationConflict),
			errors.Is(err, networkinventory.ErrReservationChanged),
			errors.Is(err, networkinventory.ErrReservationLeaseConflict),
			errors.Is(err, networkinventory.ErrReservationUnconfirmed),
			errors.Is(err, networkinventory.ErrReservationMissing),
			errors.Is(err, networkinventory.ErrReservationLimit):
			return Response{Error: err.Error()}
		default:
			log.Printf("change DHCP reservation: %v", err)
			return Response{Error: "reservations_unavailable"}
		}
	case "lan-segments", "lan-segment-plan":
		result, err := manager.InspectLANSegments(ctx, request.LANSegmentPlan)
		switch {
		case err == nil:
			return Response{LANSegments: &result}
		case errors.Is(err, networkinventory.ErrLANSegmentInvalid),
			errors.Is(err, networkinventory.ErrLANSegmentReference),
			errors.Is(err, networkinventory.ErrLANSegmentOverlap),
			errors.Is(err, networkinventory.ErrLANSegmentActiveLimit),
			errors.Is(err, networkinventory.ErrLANSegmentDeleteBlocked):
			return Response{Error: err.Error()}
		default:
			return Response{Error: "lan_segments_unavailable"}
		}
	case "lan-status":
		status, err := manager.LANStatus(ctx)
		if err != nil {
			return Response{Error: "lan_status_unavailable"}
		}
		return Response{LANStatus: &status}
	case "lan-dhcp-leases":
		status, err := manager.LANDHCPLeases(ctx)
		if err != nil {
			return Response{Error: networkinventory.ErrLANDHCPLeasesUnavailable.Error()}
		}
		return Response{DHCPLeases: &status}
	case "lan-preview", "lan-apply":
		config, err := networkinventory.NormalizeLAN(*request.LANConfig)
		if err != nil {
			return Response{Error: err.Error()}
		}
		var result Response
		if request.Operation == "lan-preview" {
			preview, previewErr := manager.PreviewLAN(ctx, config)
			err = previewErr
			result.LANPreview = &preview
		} else {
			transaction, applyErr := manager.ApplyLAN(ctx, config, *request.LANRevision, request.LANConfirmDHCPDisabled)
			err = applyErr
			result.StaticWANTransaction = &transaction
		}
		if err != nil {
			var conflict *networkinventory.LANConflict
			if errors.As(err, &conflict) {
				return Response{Error: "lan_overlap", LANConflict: conflict}
			}
			if errors.Is(err, networkinventory.ErrInvalidLANDNS) {
				return Response{Error: "lan_dns_address_conflict"}
			}
			if errors.Is(err, networkinventory.ErrInvalidFirewallRules) {
				return Response{Error: "lan_firewall_target_conflict"}
			}
			if errors.Is(err, networkinventory.ErrRoutingOverlap) {
				return Response{Error: "lan_routing_conflict"}
			}
			if errors.Is(err, networkinventory.ErrReservationConflict) {
				return Response{Error: "lan_reservation_conflict"}
			}
			if errors.Is(err, networkinventory.ErrStaticWANPending) {
				return Response{Error: "network_change_pending"}
			}
			if errors.Is(err, networkinventory.ErrLANRevision) || errors.Is(err, networkinventory.ErrLANDHCPDisableConfirmation) ||
				errors.Is(err, networkinventory.ErrLANBridge) || errors.Is(err, networkinventory.ErrLANBridgeConflict) ||
				errors.Is(err, networkinventory.ErrLANVLAN) || errors.Is(err, networkinventory.ErrLANVLANConflict) ||
				errors.Is(err, networkinventory.ErrLANSegmentOverlap) {
				return Response{Error: err.Error()}
			}
			log.Printf("%s: %v", request.Operation, err)
			return Response{Error: "lan_apply_failed"}
		}
		return result
	case "lan-confirm":
		if err := manager.ConfirmLAN(ctx, request.TransactionID, request.LANDestination); err != nil {
			return Response{Error: "lan_confirmation_failed"}
		}
		return Response{Status: "confirmed"}
	default:
		return Response{Error: "invalid_request"}
	}
}

func dnsChangeResponse(err error) Response {
	switch {
	case err == nil:
		return Response{Status: "saved"}
	case errors.Is(err, networkinventory.ErrInvalidLANDNS), errors.Is(err, networkinventory.ErrDNSConflict):
		return Response{Error: err.Error()}
	case errors.Is(err, networkinventory.ErrStaticWANPending):
		return Response{Error: "network_change_pending"}
	default:
		log.Printf("change LAN DNS: %v", err)
		return Response{Error: "lan_dns_unavailable"}
	}
}
