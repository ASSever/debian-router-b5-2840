package privilegedagent

import (
	"strings"
	"testing"
)

func TestSystemChangeValidation(t *testing.T) {
	for _, test := range []struct {
		action, value string
		ok            bool
	}{
		{"hostname", "router-1", true}, {"hostname", "-force", false}, {"hostname", "a.b", false}, {"hostname", "localhost", false}, {"hostname", "123", false}, {"hostname", "a\n", false}, {"hostname", strings.Repeat("x", 64), false},
		{"timezone", "Etc/UTC", true}, {"timezone", "Europe/Moscow", true}, {"timezone", "/etc/passwd", false}, {"timezone", "right/UTC", false}, {"timezone", "Europe/../UTC", false}, {"timezone", "Europe/Missing", false},
		{"ntp", "yes", true}, {"ntp", "no", true}, {"ntp", "true", false}, {"reboot", "", true}, {"reboot", "--force", false}, {"shutdown", "", false},
	} {
		c := SystemChange{Action: test.action, Value: test.value, Revision: strings.Repeat("a", 64)}
		if c.Valid() != test.ok {
			t.Errorf("%s %q", test.action, test.value)
		}
		c.Revision = ""
		if c.Valid() {
			t.Error("empty revision")
		}
	}
}
