package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
)

const encryptedRoute = "/api/backup/encrypted"
const workFactor = 17
const maxSealedBytes = maxRestoreBytes + (128 << 10)

var errInvalidArchive = errors.New("invalid or inaccessible archive")

func validPassphrase(p string) bool {
	return len(p) >= 14 && len(p) <= 512 && strings.TrimSpace(p) != "" && !strings.HasPrefix(p, "AGE-SECRET-KEY-")
}

func sealPassword(data []byte, p string) ([]byte, error) {
	if !validPassphrase(p) {
		return nil, errInvalidArchive
	}
	recipient, err := age.NewScryptRecipient(p)
	if err != nil {
		return nil, errInvalidArchive
	}
	recipient.SetWorkFactor(workFactor)
	return sealArchive(data, recipient)
}

func sealArchive(data []byte, recipient age.Recipient) ([]byte, error) {
	if len(data) == 0 || len(data) > maxRestoreBytes {
		return nil, errInvalidArchive
	}
	var out bytes.Buffer
	writer, err := age.Encrypt(&out, recipient)
	if err != nil {
		return nil, errInvalidArchive
	}
	if _, err = writer.Write(data); err != nil {
		return nil, errInvalidArchive
	}
	if err = writer.Close(); err != nil || out.Len() > maxSealedBytes {
		return nil, errInvalidArchive
	}
	return out.Bytes(), nil
}

func openArchive(data []byte, key string) ([]byte, error) {
	if len(data) > maxSealedBytes || len(key) == 0 || len(key) > 512 {
		return nil, errInvalidArchive
	}
	var identity age.Identity
	if strings.HasPrefix(key, "AGE-SECRET-KEY-") {
		id, err := age.ParseX25519Identity(key)
		if err != nil {
			return nil, errInvalidArchive
		}
		identity = id
	} else {
		id, err := age.NewScryptIdentity(key)
		if err != nil {
			return nil, errInvalidArchive
		}
		id.SetMaxWorkFactor(workFactor)
		identity = id
	}
	reader, err := age.Decrypt(bytes.NewReader(data), identity)
	if err != nil {
		return nil, errInvalidArchive
	}
	// Never pass a partial plaintext to the ZIP reader, even if the first
	// authenticated chunks are valid. Require the authenticated final chunk.
	plain, err := io.ReadAll(io.LimitReader(reader, maxRestoreBytes+1))
	if err != nil || len(plain) > maxRestoreBytes || len(plain) == 0 {
		clear(plain)
		return nil, errInvalidArchive
	}
	return plain, nil
}

func localPassphrase() (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return "", errInvalidArchive
	}
	data, err := os.ReadFile(filepath.Join(dir, "archive.pass"))
	if err != nil {
		return "", errInvalidArchive
	}
	defer clear(data)
	p := strings.TrimSuffix(string(data), "\n")
	if !validPassphrase(p) {
		return "", errInvalidArchive
	}
	return p, nil
}

// Offline verification does not require the API, agent or live database.
func checkEncryptedSnapshot(src io.Reader) error {
	p, err := localPassphrase()
	if err != nil {
		return err
	}
	sealed, err := io.ReadAll(io.LimitReader(src, maxSealedBytes+1))
	if err != nil {
		return err
	}
	plain, err := openArchive(sealed, p)
	if err != nil {
		return err
	}
	defer clear(plain)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = parseRestoreArchive(ctx, plain, "")
	return err
}

// Stream parts without ParseMultipartForm, which can spool uploads to disk.
func readArchiveUpload(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Header.Get("Content-Type") == "application/zip" {
		return io.ReadAll(http.MaxBytesReader(w, r.Body, maxRestoreBytes))
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSealedBytes+8192)
	parts, err := r.MultipartReader()
	if err != nil {
		return nil, errInvalidArchive
	}
	read := func(name string, max int64) ([]byte, error) {
		part, e := parts.NextPart()
		if e != nil || part.FormName() != name {
			return nil, errInvalidArchive
		}
		b, e := io.ReadAll(io.LimitReader(part, max+1))
		if e != nil || int64(len(b)) > max {
			return nil, errInvalidArchive
		}
		return b, nil
	}
	key, err := read("key", 512)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	sealed, err := read("archive", maxSealedBytes)
	if err != nil {
		return nil, err
	}
	if _, err = parts.NextPart(); err != io.EOF {
		return nil, errInvalidArchive
	}
	return openArchive(sealed, string(key))
}
