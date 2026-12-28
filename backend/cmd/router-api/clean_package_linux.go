package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"io/fs"
	"os"
	"syscall"
)

const restoreRelease = "/opt/debian-router-b5-2840/current"

// The independent verifier derives this credential from the signed package,
// never from the target itself or the incoming snapshot.
func verifiedRestorePackage() bool {
	manifest, err := transferCredential("transfer.package")
	var sums map[string]string
	if err != nil || !jsontext.Value(manifest).IsValid() || json.Unmarshal([]byte(manifest), &sums) != nil || len(sums) < 29 {
		return false
	}
	for _, name := range []string{"VERSION", "router-api", "router-agent", "web/index.html", "web/assets/app.js", "web/assets/app.css", "management_guard.py"} {
		if sums[name] == "" {
			return false
		}
	}
	root, err := os.OpenRoot(restoreRelease)
	if err != nil {
		return false
	}
	defer root.Close()
	api, err := os.Stat("/proc/self/exe")
	if err != nil {
		return false
	}
	agent, err := os.Stat("/opt/debian-router-b5-2840/agent-current/router-agent")
	if err != nil {
		return false
	}
	for name, want := range sums {
		if !fs.ValidPath(name) || !validDigest(want) {
			return false
		}
		st, err := root.Lstat(name)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 ||
			name == "router-api" && !os.SameFile(api, st) || name == "router-agent" && !os.SameFile(agent, st) {
			return false
		}
		f, err := root.Open(name)
		if err != nil {
			return false
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, 128<<20))
		f.Close()
		if err != nil || n >= 128<<20 || hex.EncodeToString(h.Sum(nil)) != want {
			return false
		}
	}
	return true
}
