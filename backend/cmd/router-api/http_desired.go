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
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeNetworkMutation(w, r) {
		return
	}
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "revision_required"})
		return
	}
	tag, err := strconv.Unquote(values[0])
	expected, revisionErr := strconv.ParseInt(tag, 10, 64)
	if len(values) != 1 || err != nil || revisionErr != nil || expected < 0 || values[0] != desiredETag(expected) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_revision"})
		return
	}
	preview := r.URL.RawQuery == "dry_run=1"
	if r.URL.RawQuery != "" && !preview {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_desired_query"})
		return
	}
	var document desiredstate.Document
	if err := decodeJSON(w, r, &document); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_desired_config"})
		return
	}
	saved, err := desiredstate.Save(r.Context(), a.db, expected, document, preview)
	if err != nil {
		desiredError(w, err)
		return
	}
	if !preview {
		w.Header().Set("ETag", desiredETag(saved.Revision))
	}
	writeJSON(w, http.StatusOK, saved)
}
