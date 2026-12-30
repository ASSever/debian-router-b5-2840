package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

func collectDeviceRegistry(ctx context.Context, registry *devices.Registry) {
	ticker := time.NewTicker(devices.SampleInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		sample, cancel := context.WithTimeout(ctx, 14*time.Second)
		read := func(operation string) privilegedagent.Response {
			request, cancel := context.WithTimeout(sample, 3*time.Second)
			defer cancel()
			result, err := privilegedagent.SendRequest(request, agentSocketPath(), operation)
			if err != nil {
				return privilegedagent.Response{}
			}
			return result
		}
		source := devices.Sources{
			Zone: roles.Active().LAN, Leases: read("lan-dhcp-leases").DHCPLeases,
			Neighbors: read("lan-neighbors").LANNeighbors, Reservations: read("reservation-list").Reservations,
			Traffic: read("device-traffic").DeviceTraffic,
		}
		if source.Neighbors != nil && source.Neighbors.Interface == network.LANDevice() {
			// Profiles use the physical LAN role as their stable zone.
			source.Neighbors.Interface = source.Zone
		}
		if unlock, err := stateBarrier(false); err == nil {
			if err := registry.Observe(sample, source, time.Now()); err != nil && ctx.Err() == nil {
				log.Print("device registry could not record observations")
			}
			unlock()
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Shared editors also have standalone entry points. This additional card
// precondition never substitutes for the editor's revision or authorization.
func (a *api) confirmDeviceOrigin(w http.ResponseWriter, r *http.Request) bool {
	fields := r.Header.Values("X-Router-Device")
	if len(fields) == 0 {
		return true
	}
	if len(fields) == 1 && len(fields[0]) <= 3000 {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		zone := roles.Active().LAN
		socket := agentSocketPath()
		leases, e1 := privilegedagent.SendRequest(ctx, socket, "lan-dhcp-leases")
		neighbors, e2 := privilegedagent.SendRequest(ctx, socket, "lan-neighbors")
		reservations, e3 := privilegedagent.SendRequest(ctx, socket, "reservation-list")
		if e1 == nil && e2 == nil && e3 == nil && zone == roles.Active().LAN {
			s := devices.Sources{Zone: zone, Leases: leases.DHCPLeases, Neighbors: neighbors.LANNeighbors, Reservations: reservations.Reservations}
			if s.Neighbors != nil && s.Neighbors.Interface == network.LANDevice() {
				s.Neighbors.Interface = zone
			}
			if s.Confirms(fields[0], a.now()) {
				return true
			}
		}
	}
	w.Header().Set("X-Router-Device-Changed", "1")
	writeJSON(w, http.StatusConflict, map[string]string{"error": "device_binding_changed"})
	return false
}

func (a *api) readDevices(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	list, err := a.devices.List(ctx, a.now())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "device_registry_unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *api) saveDevice(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var request struct {
		devices.Key
		devices.Settings
		Revision *uint64 `json:"revision"`
	}
	if decodeJSON(w, r, &request) != nil || request.Revision == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": devices.ErrInvalid.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	profile, err := a.devices.Save(ctx, request.Key, request.Settings, *request.Revision)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, profile)
	case errors.Is(err, devices.ErrInvalid):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, devices.ErrMissing):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, devices.ErrConflict), errors.Is(err, devices.ErrLimit):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "device_registry_unavailable"})
	}
}
