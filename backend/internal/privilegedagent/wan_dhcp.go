package privilegedagent

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func SendWANDHCP(ctx context.Context, socket, operation string, action network.WANDHCPAction) (Response, error) {
	return sendRequest(ctx, socket, Request{Operation: "wan-dhcp-" + operation, WANDHCPAction: &action})
}

func handleWANDHCPRequest(request Request, manager *network.StaticWANManager) Response {
	operation := strings.TrimPrefix(request.Operation, "wan-dhcp-")
	action := request.WANDHCPAction
	request.Operation, request.WANDHCPAction = "", nil
	if request != (Request{}) || action == nil || network.ValidateWANDHCPAction(operation, *action) != nil {
		return Response{Error: "invalid_request"}
	}
	if manager == nil {
		return Response{Error: "unsupported_operation"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	result, err := manager.WANDHCP(ctx, operation, *action)
	switch {
	case err == nil:
		return Response{WANDHCPResult: &result}
	case errors.Is(err, network.ErrStaticWANPending):
		return Response{Error: "network_change_conflict"}
	case errors.Is(err, network.ErrDHCPWANRevision), errors.Is(err, network.ErrDHCPWANMode),
		errors.Is(err, network.ErrDHCPWANControl), errors.Is(err, network.ErrDHCPWANReadback),
		errors.Is(err, network.ErrWANMode), errors.Is(err, network.ErrStaticWANLinkDown):
		if errors.Is(err, network.ErrStaticWANLinkDown) {
			return Response{Error: "link_down"}
		}
		return Response{Error: err.Error()}
	default:
		return Response{Error: "dhcp_wan_action_failed"}
	}
}
