package network

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (m *StaticWANManager) checkedHosts() ([]byte, os.FileInfo, error) {
	data, exists, info, err := readStaticWANFile(m.reservationPath())
	if err != nil || !exists || !validHostsMode(info.Mode()) || !hostsOwner(info) {
		return nil, nil, ErrReservationsUnavailable
	}
	return data, info, nil
}

func (m *StaticWANManager) stagePath(id string) string {
	return filepath.Join(filepath.Dir(m.configPath), ".router-dhcp-"+id)
}
func (m *StaticWANManager) testPath(id string) string {
	return filepath.Join(filepath.Dir(m.statePath), ".dnsmasq-check-"+id)
}

func writeReservationStage(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	content, exists, info, err := readStaticWANFile(path)
	if err != nil || !exists || !hostsOwner(info) || info.Mode() != mode || !bytes.Equal(content, data) {
		return ErrReservationsUnavailable
	}
	return nil
}

// dnsmasq --test parses config options but can defer external hosts files.
// Also feed every candidate row through its dhcp-host option parser in a
// private file. Never put client addresses on a command line.
func (m *StaticWANManager) testReservations(ctx context.Context, id string, data []byte) error {
	path := filepath.Join(filepath.Dir(m.statePath), "lan-dnsmasq.conf")
	conf, ok, _, err := readStaticWANFile(path)
	hosts := []byte("\ndhcp-hostsfile=" + m.reservationPath() + "\n")
	if err != nil || !ok || bytes.Count(conf, hosts) != 1 {
		return ErrReservationsUnavailable
	}
	conf = bytes.Replace(conf, hosts, []byte("\ndhcp-hostsfile="+m.stagePath(id)+"\n"), 1)
	for line := range bytes.Lines(data) {
		conf = append(conf, "dhcp-host="...)
		conf = append(conf, line...)
	}
	tmp := m.testPath(id)
	if err = writeReservationStage(tmp, conf, 0600); err != nil {
		return err
	}
	_, err = m.run(ctx, "/usr/sbin/dnsmasq", "--test", "--conf-file="+tmp)
	if err != nil {
		return err
	}
	return removeRegularFile(tmp)
}

// A successful signal and a file read by an unrelated process are not
// evidence of a reload. Require a new read report from this unit and PID.
func (m *StaticWANManager) reloadReservations(ctx context.Context, restoring bool) error {
	pid, err := m.dnsmasqPID(ctx)
	if err != nil {
		return err
	}
	const journal = "/usr/bin/journalctl"
	raw, err := m.run(ctx, journal, "--boot", "--quiet", "--no-pager", "-n1", "-o", "json", "--output-fields=__CURSOR")
	var cursor struct {
		Position string `json:"__CURSOR"`
	}
	if err != nil || json.Unmarshal([]byte(raw), &cursor) != nil || cursor.Position == "" {
		if restoring {
			// Recover service content even if the journal is unavailable.
			// Keep the pending record until an acknowledged read succeeds.
			_ = m.reloadLANDNS(ctx)
		}
		return ErrReservationsUnavailable
	}
	if err = m.reloadLANDNS(ctx); err != nil {
		return err
	}
	expected := "read " + m.reservationPath()
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		line, err := m.run(wait, journal, "--boot", "--quiet", "--no-pager", "-o", "cat", "--after-cursor="+cursor.Position,
			"_SYSTEMD_UNIT="+lanDNSUnit, "_PID="+pid, "--grep=^"+regexp.QuoteMeta(expected)+"$")
		if err == nil && line == expected {
			return nil
		}
		select {
		case <-wait.Done():
			return ErrReservationsUnavailable
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (m *StaticWANManager) dnsmasqPID(ctx context.Context) (string, error) {
	pid, err := m.run(ctx, "/usr/bin/systemctl", "--system", "show", "--property=MainPID", "--value", lanDNSUnit)
	n, parse := strconv.Atoi(pid)
	if err != nil || parse != nil || n <= 1 {
		return "", ErrReservationsUnavailable
	}
	return pid, nil
}

func (m *StaticWANManager) reservationService(ctx context.Context, lan LANConfig) (string, error) {
	return m.lanServiceSockets(ctx, lan, true)
}

func (m *StaticWANManager) lanServiceSockets(ctx context.Context, lan LANConfig, wantDHCP bool) (string, error) {
	pid, err := m.dnsmasqPID(ctx)
	if err != nil {
		return "", err
	}
	sockets, err := m.run(ctx, "/usr/bin/ss", "-H", "-lnut4", "( sport = :53 or sport = :67 )")
	if err != nil {
		return "", err
	}
	dns := netip.MustParsePrefix(lan.Address).Addr().String() + ":53"
	dhcp := "0.0.0.0%" + lanDevice(&lan) + ":67"
	var udp, tcp, server bool
	for line := range strings.Lines(sockets) {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		switch fields[4] {
		case dns:
			udp = udp || fields[0] == "udp" && fields[1] == "UNCONN"
			tcp = tcp || fields[0] == "tcp" && fields[1] == "LISTEN"
		case dhcp:
			server = server || fields[0] == "udp" && fields[1] == "UNCONN"
		}
	}
	if !udp || !tcp || server != wantDHCP {
		return "", ErrReservationsUnavailable
	}
	return pid, nil
}
