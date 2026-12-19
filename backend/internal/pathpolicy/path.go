// Package pathpolicy names terminal decisions shared by the LAN selectors.
package pathpolicy

type Kind string

const (
	Direct   Kind = "direct"
	Proxy    Kind = "proxy"
	Assisted Kind = "zapret"
	Block    Kind = "block"
)

type Path struct {
	Kind  Kind   `json:"kind"`
	Group string `json:"group,omitempty"`
}
