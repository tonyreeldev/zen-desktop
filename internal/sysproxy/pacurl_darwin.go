package sysproxy

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework CoreFoundation -framework Security
#include "pacurl_darwin.h"
*/
import "C"

import "errors"

// ClearLeftoverPACURLs removes the PAC URLs that Zen leaves in the network settings, where they
// outlive Zen and break browsing if automatic proxy configuration is turned back on. It asks for
// an administrator password, but only when there is a URL to remove, so call it when the user
// is already removing Zen's traces and never while the proxy is running. It returns how many
// network services were cleared.
func ClearLeftoverPACURLs() (int, error) {
	var errBuf [256]C.char
	n := C.clear_zen_pac_urls(&errBuf[0], C.size_t(len(errBuf)))
	if n < 0 {
		return 0, errors.New(C.GoString(&errBuf[0]))
	}
	return int(n), nil
}
