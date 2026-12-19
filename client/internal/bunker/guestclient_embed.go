//go:build darwin && embedguest

package bunker

import (
	"bytes"
	"compress/gzip"
	"io"
)

// guestClient returns the client that runs inside a bunker: the Linux build for this machine's architecture that this
// build carries.
func guestClient(string) ([]byte, error) {
	packed, err := gzip.NewReader(bytes.NewReader(embeddedGuest))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(packed)
}
