//go:build !windows

package main

import (
	"context"
	"errors"
	"io"
)

func writeStartupFoldersInventory(context.Context, io.Writer) error {
	return errors.New("Startup Folder inventory requires Windows")
}
