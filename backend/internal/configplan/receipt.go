package configplan

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

// A file receipt is valid only for preview. It has no application path,
// shares no wire format with a draft plan and expires without stored state.
type FilePreview struct {
	Comparison
	Mode      string    `json:"mode"`
	ExpiresAt time.Time `json:"expires_at"`
	Receipt   string    `json:"receipt"`
}

// PreviewFile always derives the rows from the new readings. The submitted
// receipt can constrain the original expiry, never supply a row or a base.
func (p *Planner) PreviewFile(target, candidate portable.Document, generation [32]byte, session, receipt string, now time.Time) (FilePreview, error) {
	diff, err := Compare(target, candidate)
	if err != nil {
		return FilePreview{}, err
	}
	preview := FilePreview{Comparison: diff, Mode: "preview"}
	limit := now.Add(Lifetime).Unix()
	seal := func(expiry int64) (string, error) {
		preview.ExpiresAt = time.Unix(expiry, 0).UTC()
		mac := hmac.New(sha256.New, p.key[:])
		in := struct {
			Domain, Session string
			Generation      [32]byte
			Candidate       portable.Document
			Result          FilePreview
		}{"b5.configuration.preview.v1", session, generation, candidate.Canonical(), preview}
		if err := json.NewEncoder(mac).Encode(in); err != nil {
			return "", err
		}
		return "p1." + strconv.FormatInt(expiry, 10) + "." + hex.EncodeToString(mac.Sum(nil)), nil
	}
	if receipt != "" {
		stamp, _, _ := strings.Cut(strings.TrimPrefix(receipt, "p1."), ".")
		if n, err := strconv.ParseInt(stamp, 10, 64); err == nil && n > now.Unix() && n <= limit {
			tag, err := seal(n)
			if err != nil {
				return FilePreview{}, err
			}
			if hmac.Equal([]byte(tag), []byte(receipt)) {
				preview.Receipt = tag
				return preview, nil
			}
		}
	}
	preview.Receipt, err = seal(limit)
	if err == nil && receipt != "" {
		err = ErrStale
	}
	return preview, err
}
