//go:build darwin && amd64 && embedguest

package bunker

import _ "embed"

//go:embed guestclient/perimeter-linux-amd64.gz
var embeddedGuest []byte
