//go:build !linux

package pathpolicy

import "context"

func RunEditor() error { return ErrEditOffline }
func SendEdit(context.Context, EditRequest) (EditorState, error) {
	return EditorState{}, ErrEditOffline
}
