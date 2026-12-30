//go:build !linux

package network

import "context"

func openReservePanel() (<-chan reserveCall, func(), error) { return nil, nil, errGroup }
func SendReserve(context.Context, ReserveRequest) ReserveResponse {
	return ReserveResponse{Error: "reserve_offline"}
}
