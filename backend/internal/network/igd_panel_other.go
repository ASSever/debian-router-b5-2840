//go:build !linux

package network

import (
	"context"
	"errors"
)

func IGDPanel(context.Context, *IGDChange) (IGDView, error) {
	return IGDView{}, errors.New("isolated IGD requires Linux")
}
