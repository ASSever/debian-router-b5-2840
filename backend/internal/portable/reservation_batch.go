package portable

import "github.com/ASSever/debian-router-b5-2840/backend/internal/network"

// Use the file decoder's exact keys, duplicate rejection and null rules.
// Row values stay in source order until the network owner has examined them.
func DecodeReservationBatch(raw []byte) (network.ReservationBatch, error) {
	var b network.ReservationBatch
	if err := decodeStrict(raw, &b); err != nil {
		return network.ReservationBatch{}, err
	}
	return b, b.CheckShape()
}

func DecodeReservationCommit(raw []byte) (network.ReservationCommit, error) {
	var c network.ReservationCommit
	if err := decodeStrict(raw, &c); err != nil {
		return network.ReservationCommit{}, err
	}
	return c, c.CheckShape()
}
