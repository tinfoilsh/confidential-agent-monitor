//go:build darwin && arm64 && embedguest

package bunker

import _ "embed"

//go:embed guestclient/perimeter-linux-arm64.gz
var embeddedGuest []byte
