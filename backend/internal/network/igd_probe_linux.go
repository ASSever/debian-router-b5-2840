package network

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/netutil"
	"golang.org/x/sys/unix"
)

var errIGDScope = errors.New("IGD probe requires the isolated Debian 13 amd64 test network")

func igdInterface(name, prefix string) (*net.Interface, error) {
	device, err := net.InterfaceByName(name)
	if err != nil || device.Flags&net.FlagUp == 0 {
		return nil, errIGDScope
	}
	addresses, err := device.Addrs()
	if err != nil {
		return nil, errIGDScope
	}
	found := false
	for _, a := range addresses {
		ip, _, err := net.ParseCIDR(a.String())
		if err != nil {
			return nil, errIGDScope
		}
		if (ip.IsLinkLocalUnicast() && ip.To4() == nil) || (name == "lan0" && a.String() == "2001:db8:1::1/64") {
			continue
		}
		if a.String() != prefix {
			return nil, errIGDScope
		}
		found = true
	}
	if !found {
		return nil, errIGDScope
	}
	return device, nil
}

// The launcher is a standalone CLI process, never the running agent. Drop
// privileges on all threads before the first UDP or TCP socket is opened.
func igdSandbox() (*net.Interface, error) {
	if runtime.GOARCH != "amd64" || os.Geteuid() != 0 || !healthNamespace("b5-igd") {
		return nil, errIGDScope
	}
	release, err := os.ReadFile("/etc/os-release")
	if err != nil || !strings.Contains(string(release), "\nID=debian\n") || !strings.Contains(string(release), "\nVERSION_ID=\"13\"\n") {
		return nil, errIGDScope
	}
	lan, err := igdInterface("lan0", igdLAN+"/24")
	if err != nil {
		return nil, err
	}
	if _, err := igdInterface("wan0", igdExternal+"/24"); err != nil {
		return nil, err
	}
	if syscall.Setgroups(nil) != nil || syscall.Setresgid(65534, 65534, 65534) != nil ||
		syscall.Setresuid(65534, 65534, 65534) != nil || os.Geteuid() != 65534 || os.Getegid() != 65534 {
		return nil, errIGDScope
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil, errIGDScope
	}
	for _, cap := range []string{"CapEff", "CapPrm", "CapAmb"} {
		if !strings.Contains(string(status), "\n"+cap+":\t0000000000000000\n") {
			return nil, errIGDScope
		}
	}
	return lan, nil
}

func igdBind(network, _ string, raw syscall.RawConn) error {
	var bindErr error
	err := raw.Control(func(fd uintptr) {
		bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "lan0")
		if bindErr == nil && network == "udp4" {
			bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_ALL, 0)
		}
	})
	if err != nil {
		return err
	}
	return bindErr
}

func (ep igdEndpoint) discover(socket net.PacketConn) error {
	var buf [1025]byte
	var next time.Time
	for {
		n, src, err := socket.ReadFrom(buf[:])
		if err != nil {
			return err
		}
		if !ep.allowed(src) || time.Now().Before(next) {
			continue
		}
		target := igdSearch(buf[:n])
		if target == "" {
			continue
		}
		next = time.Now().Add(50 * time.Millisecond)
		if _, err := socket.WriteTo([]byte(igdReply(target)), src); err != nil {
			return err
		}
	}
}

type igdListener struct {
	net.Listener
	igdEndpoint
}

func (l igdListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if peer, ok := c.RemoteAddr().(*net.TCPAddr); ok && l.clients[peer.IP.String()] {
			return c, nil
		}
		c.Close()
	}
}

// IGDProbe exposes only the fixed compatibility probe for up to 90 seconds.
// Discovery never advertises a failed HTTP listener.
func IGDProbe() error { return igdReadOnly.serve(context.Background(), 90*time.Second) }

func (ep igdEndpoint) serve(parent context.Context, limit time.Duration) error {
	lan, err := igdSandbox()
	if err != nil {
		return err
	}
	stop, unsubscribe := signal.NotifyContext(parent, syscall.SIGTERM, os.Interrupt)
	defer unsubscribe()
	ctx, cancel := context.WithTimeout(stop, limit)
	defer cancel()
	config := net.ListenConfig{Control: igdBind}
	tcp, err := config.Listen(ctx, "tcp4", igdHTTP)
	if err != nil {
		return err
	}
	defer tcp.Close()
	udp, err := config.ListenPacket(ctx, "udp4", igdSSDP)
	if err != nil {
		return err
	}
	defer udp.Close()
	if err := ipv4.NewPacketConn(udp).JoinGroup(lan, &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250)}); err != nil {
		return err
	}
	if ep.ready != nil {
		if err := ep.ready(); err != nil {
			return err
		}
	}
	server := &http.Server{
		Handler: ep, MaxHeaderBytes: 4096,
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second,
		DisableGeneralOptionsHandler: true, ErrorLog: log.New(io.Discard, "", 0),
	}
	server.SetKeepAlivesEnabled(false)
	defer server.Close()
	done := make(chan error, 2)
	go func() { done <- server.Serve(netutil.LimitListener(igdListener{tcp, ep}, 4)) }()
	go func() { done <- ep.discover(udp) }()
	select {
	case <-ctx.Done():
		return nil
	case err := <-done:
		return err
	}
}
