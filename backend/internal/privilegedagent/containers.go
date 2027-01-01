package privilegedagent

import (
	"context"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// Only expose the local systemd and listener observations. Never dial the
// Docker socket, including when a systemd socket could activate the daemon.
type ContainerStatus struct {
	Engine     string `json:"engine"`
	SocketUnit string `json:"socket_unit"`
	Socket     string `json:"socket"`
	Profile    string `json:"profile"`
	Portainer  string `json:"portainer"`
	DockerTCP  string `json:"docker_tcp"`
}

// An unknown or extended daemon configuration requires operator review.
const daemonProfile = `{
  "bridge": "none",
  "iptables": false,
  "ip6tables": false,
  "ip-forward": false,
  "ip-masq": false,
  "userland-proxy": false
}
`

func profileState(path string) string {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "absent"
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(daemonProfile)) {
		return "review"
	}
	file, err := os.Open(path)
	if err != nil {
		return "review"
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, int64(len(daemonProfile)+1)))
	if err != nil || string(body) != daemonProfile {
		return "review"
	}
	return "project"
}

func socketState(path string) string {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "absent"
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0007 != 0 {
		return "review"
	}
	return "present"
}

// ss -p hides foreign descriptors from the capability-free agent. Only use
// a local Docker systemd scope from the kernel, never a caller-supplied path.
var containerScope = regexp.MustCompile(`^cgroup:/system\.slice/docker-[0-9a-f]{64}\.scope$`)

func portainerScope(scope string) bool {
	if !containerScope.MatchString(scope) {
		return false
	}
	file, err := os.Open("/sys/fs/cgroup" + strings.TrimPrefix(scope, "cgroup:") + "/cgroup.procs")
	if err != nil {
		return false
	}
	defer file.Close()
	pids, err := io.ReadAll(io.LimitReader(file, 1024))
	if err != nil || len(pids) == 1024 {
		return false
	}
	for _, pid := range strings.Fields(string(pids)) {
		if _, err := strconv.ParseUint(pid, 10, 32); err != nil {
			return false
		}
		name, err := os.ReadFile("/proc/" + pid + "/comm")
		if err == nil && string(name) == "portainer\n" {
			return true
		}
	}
	return false
}

func listenerStates(data string, owns func(string) bool) (string, string) {
	ui, tcp := "absent", "absent"
	var httpsScope, tunnelScope string
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "LISTEN" {
			return "unavailable", "unavailable"
		}
		switch {
		case strings.HasSuffix(f[3], ":2375"), strings.HasSuffix(f[3], ":2376"):
			tcp = "review"
		case strings.HasSuffix(f[3], ":9443"):
			if ui == "absent" && f[3] == "127.0.0.1:9443" && len(f) == 6 && owns(f[5]) {
				ui = "local"
				httpsScope = f[5]
			} else {
				ui = "review"
			}
		case strings.HasSuffix(f[3], ":8000"):
			if f[3] != "127.0.0.1:8000" || len(f) != 6 || tunnelScope != "" {
				ui = "review"
			} else {
				tunnelScope = f[5]
			}
		default:
			ui = "review"
		}
	}
	if tunnelScope != "" && tunnelScope != httpsScope {
		ui = "review"
	}
	return ui, tcp
}

func containerStatus(ctx context.Context) *ContainerStatus {
	units := readUnitStates(ctx, []string{"docker.service", "docker.socket"})
	s := &ContainerStatus{Engine: units[0].State, SocketUnit: units[1].State, Socket: socketState("/run/docker.sock"), Profile: profileState("/etc/docker/daemon.json"), Portainer: "unavailable", DockerTCP: "unavailable"}
	cmd := exec.CommandContext(ctx, "/usr/bin/ss", "-H", "-ltn", "--cgroup", "( sport = :9443 or sport = :8000 or sport = :9000 or sport = :2375 or sport = :2376 )")
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return s
	}
	const limit = 32768
	data, err := io.ReadAll(io.LimitReader(out, limit+1))
	out.Close()
	if cmd.Wait() == nil && err == nil && len(data) <= limit {
		s.Portainer, s.DockerTCP = listenerStates(string(data), portainerScope)
	}
	return s
}
