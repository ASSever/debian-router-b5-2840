package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
)

func desiredImportPreview(args []string, output io.Writer) error {
	if len(args) != 1 || !filepath.IsAbs(args[0]) {
		return errors.New("usage: router-api desired-import-preview ABSOLUTE_SNAPSHOT_ROOT")
	}
	report, err := desiredstate.InspectLegacy(args[0])
	if err != nil {
		return errors.New("unable to open legacy snapshot root")
	}
	return json.NewEncoder(output).Encode(report)
}

func desiredETag(revision int64) string {
	return strconv.Quote(strconv.FormatInt(revision, 10))
}

func desiredError(w http.ResponseWriter, err error) {
	status, code := http.StatusServiceUnavailable, "desired_state_unavailable"
	switch {
	case errors.Is(err, desiredstate.ErrConflict):
		status, code = http.StatusPreconditionFailed, err.Error()
	case errors.Is(err, desiredstate.ErrVersion), errors.Is(err, desiredstate.ErrInvalid):
		status, code = http.StatusUnprocessableEntity, err.Error()
	case errors.Is(err, desiredstate.ErrRevisionUnavailable):
		status, code = http.StatusConflict, err.Error()
	}
	writeJSON(w, status, map[string]string{"error": code})
}

func (a *api) readDesired(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	saved, err := desiredstate.Read(r.Context(), a.db)
	if err != nil {
		desiredError(w, err)
		return
	}
	w.Header().Set("ETag", desiredETag(saved.Revision))
	writeJSON(w, http.StatusOK, saved)
}

func (a *api) saveDesired(w http.ResponseWriter, r *http.Request) {
	a.changeDesired(w, r, false)
}

func (a *api) rollbackDesired(w http.ResponseWriter, r *http.Request) {
	a.changeDesired(w, r, true)
}

func (a *api) changeDesired(w http.ResponseWriter, r *http.Request, rollback bool) {
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	preview := !rollback && r.URL.RawQuery == "dry_run=1"
	event := a.configAuditEvent(r, "save", "desired-config")
	if rollback {
		event.Action = "rollback"
	}
	if !preview {
		w.Header().Set("X-Correlation-ID", event.Correlation)
	}
	failure := func(status int, code string) {
		if !preview {
			a.recordConfigFailure(r, event, code)
		}
		writeJSON(w, status, map[string]string{"error": code})
	}
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		failure(http.StatusPreconditionRequired, "revision_required")
		return
	}
	tag, err := strconv.Unquote(values[0])
	expected, revisionErr := strconv.ParseInt(tag, 10, 64)
	if len(values) != 1 || err != nil || revisionErr != nil || expected < 0 || values[0] != desiredETag(expected) {
		failure(http.StatusBadRequest, "invalid_revision")
		return
	}
	if r.URL.RawQuery != "" && !preview {
		failure(http.StatusBadRequest, "invalid_desired_query")
		return
	}
	var document desiredstate.Document
	if rollback {
		var input struct {
			Revision *int64 `json:"revision"`
		}
		if err := decodeJSON(w, r, &input); err != nil || input.Revision == nil || *input.Revision < 0 {
			failure(http.StatusBadRequest, "invalid_revision")
			return
		}
		event.Source = input.Revision
	} else if err := decodeJSON(w, r, &document); err != nil {
		failure(http.StatusBadRequest, "invalid_desired_config")
		return
	}
	var saved desiredstate.Snapshot
	if preview {
		saved, err = desiredstate.Save(r.Context(), a.db, expected, document, true)
	} else {
		saved, err = desiredstate.Commit(r.Context(), a.db, expected, document, event)
	}
	if err != nil {
		if !preview {
			a.recordConfigFailure(r, event, desiredErrorCode(err))
		}
		desiredError(w, err)
		return
	}
	if !preview {
		event.Result = "success"
		event.Before, event.After = &expected, &saved.Revision
		logAuditEvent(event)
		w.Header().Set("ETag", desiredETag(saved.Revision))
	}
	writeJSON(w, http.StatusOK, saved)
}

func desiredErrorCode(err error) string {
	for _, known := range []error{desiredstate.ErrVersion, desiredstate.ErrInvalid, desiredstate.ErrConflict, desiredstate.ErrRevisionUnavailable} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "desired_state_unavailable"
}
