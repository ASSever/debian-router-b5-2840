package portable

import (
	"encoding/json"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

// ExtractReservations reads the file shape, not a plan to apply the other
// sections. Preserve source order and invalid row values for the same
// reservation preview that handles manual edits. Never canonicalize here.
func ExtractReservations(raw []byte, format string) (network.ReservationBatch, error) {
	var empty network.ReservationBatch
	s := source{data: raw}
	if e := inputBound(raw); e != nil {
		return empty, e
	}
	switch format {
	case "yaml":
		parsed, e := yamlSource(raw)
		if e != nil {
			return empty, e
		}
		s = parsed
		defer clear(s.data)
	case "json":
	default:
		return empty, network.ErrReservationInvalid
	}
	if e := s.checkSyntax(); e != nil {
		return empty, e
	}
	if batch, err := DecodeReservationBatch(s.data); err == nil {
		if batch.Target != nil {
			return empty, network.ErrReservationInvalid
		}
		return batch, nil
	}
	var doc Document
	if decodeStrict(s.data, &doc) != nil || doc.Format != Format || doc.Schema != Schema || doc.Sections.Network == nil {
		return empty, network.ErrReservationInvalid
	}
	collection := doc.Sections.Network.Reservations
	if collection.Mode != "merge" && collection.Mode != "replace" {
		return empty, network.ErrReservationInvalid
	}
	data, err := json.Marshal(collection)
	if err != nil {
		return empty, err
	}
	return DecodeReservationBatch(data)
}
