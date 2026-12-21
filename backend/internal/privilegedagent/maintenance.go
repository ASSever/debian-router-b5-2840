package privilegedagent

import (
	"context"
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed debian_report.py
var debianReport string

type DebianMaintenance struct {
	Updates     *int  `json:"updates"`
	Available   *int  `json:"available"`
	Installed   *int  `json:"installed"`
	AgeHours    *int  `json:"age_hours"`
	Interrupted *bool `json:"interrupted"`
	LowSpace    *bool `json:"low_space"`
	Busy        *bool `json:"busy"`
	Reboot      *bool `json:"reboot"`
}

var updateCache struct {
	sync.Mutex
	until  time.Time
	report DebianMaintenance
}

func localMaintenance(ctx context.Context) DebianMaintenance {
	updateCache.Lock()
	defer updateCache.Unlock()
	if !time.Now().Before(updateCache.until) {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-")
		cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
		cmd.Stdin = strings.NewReader(debianReport)
		var report DebianMaintenance
		if data, err := cmd.Output(); err == nil && json.Unmarshal(data, &report) == nil {
			updateCache.report = report
		} else {
			updateCache.report = DebianMaintenance{Updates: legacyCount(ctx)}
		}
		updateCache.until = time.Now().Add(time.Minute)
	}
	report := updateCache.report
	report.Busy = packageLocks()
	if _, err := os.Stat("/run/reboot-required"); err == nil || os.IsNotExist(err) {
		marked := err == nil
		report.Reboot = &marked
	}
	return report
}

// Keep the previous total on minimal systems without python3-apt.
func legacyCount(ctx context.Context) *int {
	indexes, _ := filepath.Glob("/var/lib/apt/lists/*_Packages*")
	if len(indexes) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/apt", "list", "--upgradable")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	b, err := cmd.Output()
	if err != nil {
		return nil
	}
	count := strings.Count(string(b), "[upgradable from:")
	return &count
}
