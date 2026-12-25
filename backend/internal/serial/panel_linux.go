package serial

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type Port struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

var uartName = regexp.MustCompile("^ttyS[0-9]{1,3}$")

// Only the two dedicated 8250 resources tested on the B5 are candidates.
// A matching resource alone says nothing about the connector or voltage.
func Allowed(name string) bool { return name == "ttyS0" || name == "ttyS1" }

func attribute(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func matches(node *unix.Stat_t, minor uint32) bool {
	return node.Mode&unix.S_IFMT == unix.S_IFCHR && node.Rdev == unix.Mkdev(4, minor)
}

func status(name string) string {
	if !Allowed(name) {
		return "inventory"
	}
	address, irq, minor := "0x3F8", "4", uint32(64)
	if name == "ttyS1" {
		address, irq, minor = "0x2F8", "3", 65
	}
	base := "/sys/class/tty/" + name + "/"
	var node unix.Stat_t
	if unix.Lstat("/dev/"+name, &node) != nil || !matches(&node, minor) ||
		attribute(base+"type") != "4" || attribute(base+"port") != address || attribute(base+"irq") != irq ||
		attribute(base+"console") != "N" || attribute(base+"dev") != fmt.Sprintf("4:%d", minor) {
		return "inventory"
	}
	consoles := attribute("/sys/class/tty/console/active")
	if consoles == "" || strings.Contains(" "+consoles+" ", " "+name+" ") {
		return "busy"
	}
	if _, err := os.Lstat("/run/lock/LCK.." + name); !os.IsNotExist(err) {
		return "busy"
	}
	// Dedicated IRQs acquire an action while the UART is open, including
	// non-cooperative openers. Fail closed on shared or unreadable lines.
	actions, err := os.ReadFile("/sys/kernel/irq/" + irq + "/actions")
	if err != nil || len(bytes.TrimSpace(actions)) > 0 {
		return "busy"
	}
	return "ready"
}

func Inventory() ([]Port, error) {
	entries, err := os.ReadDir("/sys/class/tty")
	if err != nil {
		return nil, err
	}
	ports := []Port{}
	for _, entry := range entries {
		name := entry.Name()
		if !uartName.MatchString(name) {
			continue
		}
		kind := attribute(filepath.Join("/sys/class/tty", name, "type"))
		if kind != "" && kind != "0" {
			ports = append(ports, Port{name, status(name)})
		}
	}
	return ports, nil
}

var errReserved = errors.New("port reserved")

// Loopback accepts no device path, frame, line settings or timeout from the caller.
func Loopback(ctx context.Context, name string) string {
	if status(name) != "ready" {
		return "busy"
	}
	minor := uint32(64)
	if name == "ttyS1" {
		minor = 65
	}
	return probe(ctx, "/dev/"+name, func(fd int) error {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || !matches(&st, minor) {
			return errReserved
		}
		// Recheck visible open descriptors after TIOCEXCL closes the race for new users.
		owners, err := filepath.Glob("/proc/[0-9]*/fd/[0-9]*")
		if err != nil || len(owners) == 0 {
			return errReserved
		}
		self := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd)
		for _, file := range owners {
			if file != self && unix.Stat(file, &st) == nil && matches(&st, minor) {
				return errReserved
			}
		}
		return ctx.Err()
	})
}

func probe(ctx context.Context, path string, reserved func(int) error) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	frame := []byte{0x55, 0xaa, 0x33, 0xcc}
	reply := make([]byte, len(frame))
	err := exchange(ctx, path, unix.B9600, frame, reply, reserved)
	switch {
	case errors.Is(err, errRestore):
		return "failed"
	case errors.Is(err, errReserved), errors.Is(err, unix.EBUSY), errors.Is(err, unix.EWOULDBLOCK):
		return "busy"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case err != nil:
		return "failed"
	case !bytes.Equal(frame, reply):
		return "mismatch"
	default:
		return "matched"
	}
}
