package main

import (
	"log"
	"net/http"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/ddns"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/mqtt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
)

func (a *api) ddnsPanel(w http.ResponseWriter, r *http.Request) {
	optionalRequest(a, w, r, "ddns-panel", func(c *ddns.Change) privilegedagent.Request {
		return privilegedagent.Request{Operation: "ddns-panel", DDNSChange: c}
	}, func(res privilegedagent.Response) any {
		if res.DDNS != nil {
			return res.DDNS
		}
		return nil
	})
}

func (a *api) mqttPanel(w http.ResponseWriter, r *http.Request) {
	optionalRequest(a, w, r, "mqtt-panel", func(c *mqtt.Change) privilegedagent.Request {
		return privilegedagent.Request{Operation: "mqtt-panel", MQTTChange: c}
	}, func(res privilegedagent.Response) any {
		if res.MQTT != nil {
			return res.MQTT
		}
		return nil
	})
}

func optionalRequest[T interface{ Valid() bool }](a *api, w http.ResponseWriter, r *http.Request, op string, build func(*T) privilegedagent.Request, view func(privilegedagent.Response) any) {
	w.Header().Set("Cache-Control", "no-store")
	var change *T
	if r.Method == http.MethodPut {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		var input struct {
			Change   *T     `json:"change"`
			Password string `json:"password"`
			Confirm  bool   `json:"confirm"`
		}

		if decodeLimitedJSON(w, r, &input, 8192) != nil || input.Change == nil || !input.Confirm || !(*input.Change).Valid() {
			log.Printf("optional_settings service=%s invalid", op)
			writeJSON(w, 400, map[string]string{"error": "invalid_settings"})
			return
		}
		if !a.admitPasswordCheck(w, r, 1) {
			return
		}
		defer a.passwords.release()
		if _, err := admin.Verify(r.Context(), a.db, input.Password); err != nil {
			log.Printf("optional_settings service=%s denied", op)
			writeJSON(w, 403, map[string]string{"error": "service_auth_failed"})
			return
		}
		change = input.Change
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	res, err := privilegedagent.SendLAN(r.Context(), agentSocketPath(), build(change))
	if body := view(res); err == nil && body != nil {
		writeJSON(w, 200, body)
		return
	}
	status := 503
	switch res.Error {
	case "invalid_settings", "credentials_required", "duplicate_record", "profile_limit":
		status = 400
	case "mqtt_test_failed":
		status = 422
	case "manual_config", "settings_changed", "service_busy":
		status = 409
	case "service_protected":
		status = 403
	default:
		res.Error = "service_unavailable"
	}
	writeJSON(w, status, map[string]string{"error": res.Error})
}
