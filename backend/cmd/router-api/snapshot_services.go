package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	agent "github.com/ASSever/debian-router-b5-2840/backend/internal/privilegedagent"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

var errBackupNeedsEncryption = errors.New("encrypted backup required")

// Compare the entire document, including duplicate fields. Arbitrary sing-box
// settings may embed credentials at any depth. Only the installer's direct
// template and the compiler's serverless output can be sent in a plain ZIP.
const directTemplate = `{"log":{"level":"warn"},"inbounds":[{"type":"mixed","tag":"local-proxy","listen":"127.0.0.1","listen_port":11080}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`

func requiresEncryption(configs []agent.BackupConfig) bool {
	const active = agentDir + "proxy-routing/active/"
	var profile proxy.Profile
	for _, cfg := range configs {
		switch cfg.Name {
		case agent.APIBackupSubscription, agentDir + "pppoe-active/options", managedDir + "ddns.json", managedDir + "mqtt.json":
			return true
		case active + "profile.json":
			if json.Unmarshal(cfg.Data, &profile) != nil {
				return true
			}
			standard, err := json.Marshal(profile)
			if err != nil || !bytes.Equal(bytes.TrimSpace(cfg.Data), standard) || len(profile.Groups) > 0 {
				return true
			}
		}
	}
	for _, cfg := range configs {
		if cfg.Name != "etc/debian-router-sing-box.json" && cfg.Name != active+"config.json" {
			continue
		}
		var compact bytes.Buffer
		if json.Compact(&compact, cfg.Data) != nil {
			return true
		}
		if compact.String() == directTemplate {
			continue
		}
		compiled, err := proxy.CompileProfile(proxy.ProfileChange{Profile: profile})
		if err != nil || cfg.Name != active+"config.json" || !bytes.Equal(compiled, compact.Bytes()) {
			return true
		}
	}
	return false
}

type archivedCertificate struct {
	Source      string `json:"source"`
	Subject     string `json:"subject,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Expires     string `json:"expires,omitempty"`
}

func certificateRecord(raw []byte, source string) (archivedCertificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return archivedCertificate{}, errInvalidArchive
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return archivedCertificate{}, errInvalidArchive
	}
	return archivedCertificate{source, cert.Subject.String(), fmt.Sprintf("%x", sha256.Sum256(cert.Raw)), cert.NotAfter.UTC().Format(time.RFC3339)}, nil
}

func apiReferences(root *os.Root, dir string) ([]agent.BackupConfig, error) {
	schedule, err := snapshotSchedule(dir)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(schedule)
	if err != nil {
		return nil, err
	}
	result := []agent.BackupConfig{{Name: "reference/schedule.json", Data: data}}
	certs := map[string]archivedCertificate{}
	for _, name := range []string{"tls", "tls-lan"} {
		if name == "tls" {
			if _, external := os.LookupEnv(tlsCertEnvironment); external {
				// Do not open arbitrary paths supplied by the process environment.
				certs[name] = archivedCertificate{Source: "external-reissue"}
				continue
			}
		}
		raw, err := agent.ReadBackupFile(root, name+"/server.crt", 128<<10)
		if errors.Is(err, os.ErrNotExist) {
			certs[name] = archivedCertificate{Source: "absent"}
			continue
		}
		if err != nil {
			return nil, err
		}
		cert, err := certificateRecord(raw, "local-reissue")
		if err != nil {
			return nil, err
		}
		certs[name] = cert
	}
	raw, err := agent.ReadBackupFile(root, "tls-lan/active.json", 300000)
	if err == nil {
		defer clear(raw)
		// Never deserialize a private key into the comparison result.
		var public struct{ Chain []byte }
		if json.Unmarshal(raw, &public) != nil {
			return nil, errInvalidArchive
		}
		active, err := certificateRecord(public.Chain, "installed-reissue")
		if err != nil {
			return nil, err
		}
		certs["tls-lan"] = active
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	data, err = json.Marshal(certs)
	if err != nil {
		return nil, err
	}
	return append(result, agent.BackupConfig{Name: "reference/tls.json", Data: data}), nil
}
