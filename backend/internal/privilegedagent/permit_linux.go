package privilegedagent

import (
	"os"
	"syscall"
)

func rootOwned(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == 0
}
