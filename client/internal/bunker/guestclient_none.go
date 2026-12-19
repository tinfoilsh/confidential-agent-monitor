//go:build !linux && !(darwin && embedguest)

package bunker

import "errors"

func guestClient(string) ([]byte, error) {
	return nil, errors.New("this build carries no Linux client for bunkers; install a release build, or build with dev/build-client")
}
