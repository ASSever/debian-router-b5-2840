package main

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/metrics"
)

type deviceDetail struct {
	Device      devices.Device         `json:"device"`
	ObservedAt  *time.Time             `json:"observed_at"`
	Stale       bool                   `json:"stale"`
	Truncated   bool                   `json:"truncated"`
	Unavailable []string               `json:"unavailable"`
	History     *metrics.DeviceHistory `json:"history"`
}

func detailQuery(raw string) (string, int64, bool) {
	if len(raw) > 128 {
		return "", 0, false
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) != 2 || len(q["id"]) != 1 || len(q["step"]) != 1 {
		return "", 0, false
	}
	id := q.Get("id")
	if _, err := hex.DecodeString(id); err != nil || len(id) != 32 {
		return "", 0, false
	}
	switch q.Get("step") {
	case "30", "300", "1800", "21600", "86400":
		step, _ := strconv.ParseInt(q.Get("step"), 10, 64)
		return id, step, true
	}
	return "", 0, false
}

func (a *api) readDeviceDetail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, step, ok := detailQuery(r.URL.RawQuery)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_device_query"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	now := a.now()
	list, err := a.devices.List(ctx, now)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "device_registry_unavailable"})
		return
	}
	for _, d := range list.Devices {
		if d.ID != id {
			continue
		}
		if list.Stale || list.Truncated {
			d.Addresses = append([]devices.Address{}, d.Addresses...)
			for i := range d.Addresses {
				d.Addresses[i].Traffic = nil
			}
		}
		result := deviceDetail{Device: d, ObservedAt: list.ObservedAt, Stale: list.Stale, Truncated: list.Truncated, Unavailable: list.Unavailable}
		if a.deviceHistory != nil {
			if h, err := a.deviceHistory.DeviceHistory(ctx, id, now, step); err == nil {
				result.History = &h
			}
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": devices.ErrMissing.Error()})
}
