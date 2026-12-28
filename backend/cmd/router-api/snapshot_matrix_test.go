package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
	"testing"
)

// Use the writer's actual SQLite image and redacted files. Recompute the
// manifest after each deletion, so a ZIP or checksum failure cannot pass
// for a missing-capability check.
func checkSnapshotMatrix(t *testing.T, data []byte, baseline restoreArchive) {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	members := make(map[string][]byte)
	for _, file := range archive.File {
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		if r.Close() != nil || err != nil {
			t.Fatal("read synthetic member")
		}
		members[file.Name] = b
	}
	read := func(rows []snapshotClass) (restoreArchive, error) {
		header := baseline.format
		header.Coverage = rows
		members["format.json"], err = json.Marshal(header)
		if err != nil || !json.Valid(members["format.json"]) {
			t.Fatal("invalid fixture")
		}
		var sums bytes.Buffer
		for name, body := range members {
			if name != "SHA256SUMS" {
				fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(body), name)
			}
		}
		members["SHA256SUMS"] = sums.Bytes()
		if verifyRestoreManifest(members) != nil {
			t.Fatal("invalid fixture checksums")
		}
		return validateMembers(t.Context(), members)
	}
	rows := baseline.format.Coverage
	for i, row := range rows {
		t.Run(row.ID, func(t *testing.T) {
			if row.Use == "excluded" {
				if len(row.Members) != 0 || row.Absent == "" {
					t.Fatal("local data exported")
				}
			} else if len(row.Members) == 0 || row.Absent != "" {
				t.Fatal("filled fixture has no evidence")
			}
			broken := slices.Delete(slices.Clone(rows), i, i+1)
			if _, err := read(broken); err == nil {
				t.Fatal("missing adapter accepted")
			}
			restored, err := read(slices.Insert(broken, i, row))
			if err != nil || !reflect.DeepEqual(restored, baseline) {
				t.Fatal("reinstated adapter changed owner image or revision")
			}
		})
	}
}
