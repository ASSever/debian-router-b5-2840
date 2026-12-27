package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

//go:embed yaml-LICENSE.txt
var yamlLicense string

//go:embed yaml-NOTICE.txt
var yamlNotice string

// No agent request, shell invocation or database open. Conversion accepts
// only the previous desired document, never a backup or revision envelope.
func portableCommand(args []string, src io.Reader, out io.Writer) error {
	usage := errors.New("usage: router-api config-document check|from-desired|reference|to-yaml|from-yaml|yaml-license")
	if len(args) != 1 {
		return usage
	}
	if args[0] == "reference" {
		_, err := io.WriteString(out, portable.Reference())
		return err
	}
	if args[0] == "yaml-license" {
		_, err := io.WriteString(out, yamlNotice+"\n"+yamlLicense)
		return err
	}
	if args[0] != "check" && args[0] != "from-desired" && args[0] != "to-yaml" && args[0] != "from-yaml" {
		return usage
	}
	raw, err := io.ReadAll(io.LimitReader(src, portable.Limit+1))
	if err != nil {
		return errors.New("configuration read failed")
	}
	defer clear(raw)
	if args[0] == "from-desired" {
		projection, err := portable.FromDesired(raw)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(projection)
	}
	decode, encode := portable.Decode, portable.Encode
	if args[0] == "from-yaml" {
		decode = portable.DecodeYAML
	}
	if args[0] == "to-yaml" {
		encode = portable.EncodeYAML
	}
	doc, err := decode(raw)
	if err != nil {
		return err
	}
	data, err := encode(doc)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}

func (a *api) draftProjection(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Header.Set("X-Router-Passive", "1")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if r.URL.RawQuery != "" {
		writeJSON(w, 400, map[string]string{"error": "invalid_projection_query"})
		return
	}
	saved, err := desiredstate.Read(r.Context(), a.db)
	if err != nil {
		desiredError(w, err)
		return
	}
	result, err := portable.Project(saved.Document)
	if err != nil {
		writeJSON(w, 422, map[string]string{"error": "invalid_draft_projection"})
		return
	}
	if saved.Revision == 0 {
		result.Unmapped = []string{"draft.absent"}
	}
	writeJSON(w, 200, struct {
		Source   string `json:"source"`
		Present  bool   `json:"present"`
		Revision string `json:"draft_revision"`
		portable.Projection
	}{"desired", saved.Revision != 0, strconv.FormatInt(saved.Revision, 10), result})
}
