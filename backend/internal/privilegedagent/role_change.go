package privilegedagent

import (
	"context"
	"errors"
	"log"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

type RoleChangeRequest struct {
	Binding  network.RoleBinding `json:"binding"`
	Revision uint64              `json:"revision"`
}

func RoleRequest(ctx context.Context, socket string, request Request) (Response, error) {
	return sendRequest(ctx, socket, request)
}

func handleRoleRequest(request Request, manager *network.StaticWANManager) Response {
	operation, change, id := request.Operation, request.RoleChange, request.TransactionID
	request.Operation, request.RoleChange, request.TransactionID = "", nil, ""
	if request != (Request{}) {
		return Response{Error: "invalid_request"}
	}
	if manager == nil {
		return Response{Error: "unsupported_operation"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectionTimeout)
	defer cancel()
	var response Response
	var err error
	switch operation {
	case "roles-status":
		if change != nil || id != "" {
			return Response{Error: "invalid_request"}
		}
		value, readErr := manager.RoleState()
		response.RoleState, err = &value, readErr
	case "roles-preview", "roles-apply":
		if change == nil || id != "" {
			return Response{Error: "invalid_request"}
		}
		if operation == "roles-preview" {
			value, previewErr := manager.PreviewRoles(ctx, change.Binding, change.Revision)
			response.RolePlan, err = &value, previewErr
		} else {
			value, applyErr := manager.ApplyRoles(ctx, change.Binding, change.Revision)
			response.StaticWANTransaction, err = &value, applyErr
		}
	case "roles-resume":
		if change != nil || id != "" {
			return Response{Error: "invalid_request"}
		}
		err = manager.ResumeRoleLAN(ctx)
		response.Status = "resumed"
	case "roles-confirm", "roles-rollback":
		if change != nil || id == "" {
			return Response{Error: "invalid_request"}
		}
		if operation == "roles-confirm" {
			err = manager.ConfirmRoles(ctx, id)
			response.Status = "confirmed"
		} else {
			err = manager.RequestRoleRollback(ctx, id)
			response.Status = "rollback_scheduled"
		}
	default:
		return Response{Error: "invalid_request"}
	}
	if err == nil {
		return response
	}
	for _, known := range []error{
		network.ErrRoleSelection, network.ErrRoleManagement, network.ErrRoleDeviceChanged,
		network.ErrRoleExternalProfile, network.ErrRoleRevision, network.ErrRoleCables, network.ErrRoleReadback,
		network.ErrStaticWANPending, network.ErrStaticWANTransaction, network.ErrStaticWANNotConfirmed,
	} {
		if errors.Is(err, known) {
			return Response{Error: known.Error()}
		}
	}
	log.Printf("network roles operation %s failed: %v", operation, err)
	return Response{Error: "network_role_change_failed"}
}
