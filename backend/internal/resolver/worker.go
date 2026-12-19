package resolver

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"
)

const Listen = "127.0.0.1:15353"

func notify(message string) error {
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: os.Getenv("NOTIFY_SOCKET"), Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	_, err = conn.Write([]byte(message))
	return err
}

// Run only consumes the copy staged by systemd. The worker has no access to
// agent storage. Unit status reports the last result, never the question.
func Run() error {
	data, err := os.ReadFile(filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "settings"))
	var s settings
	if err != nil || json.Unmarshal(data, &s) != nil || s.Resolver == nil || !s.Resolver.Valid(s.Primary, s.Backup) {
		return errors.New("invalid resolver profile")
	}
	s.policy, _ = s.Resolver.Filter.compile()
	s.counts = &counters{}
	udp, err := net.ListenPacket("udp4", Listen)
	if err != nil {
		return err
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp4", Listen)
	if err != nil {
		return err
	}
	defer tcp.Close()
	if err := notify("READY=1\nSTATUS=idle"); err != nil {
		return err
	}
	slots := make(chan struct{}, 64)
	done := make(chan error, 1)
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				done <- err
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { conn.Close(); <-slots }()
					conn.SetDeadline(time.Now().Add(5 * time.Second))
					if data := readFrame(conn, 4096); data != nil {
						if answer := s.answer(data); answer != nil {
							conn.Write(frame(answer))
						}
					}
				}()
			default:
				conn.Close()
			}
		}
	}()
	go func() {
		for {
			buf := make([]byte, 4097)
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				done <- err
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					if answer := s.answer(buf[:n]); answer != nil {
						udp.WriteTo(answer, addr)
					}
				}()
			default:
			}
		}
	}()
	return <-done
}

func (s settings) answer(packet []byte) []byte {
	answer, path := s.resolve(packet)
	if path != "" {
		s.counts.report(path)
	}
	return answer
}
