//go:build !linux

package metrics

import (
	"errors"
	"os"
)

func lockCollector(string) (*os.File, error) { return nil, errors.New("collector requires Linux") }
