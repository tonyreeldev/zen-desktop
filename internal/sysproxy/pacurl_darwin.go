package sysproxy

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework CoreFoundation
#include "pacurl_darwin.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// serviceIDRegex matches a network service ID. IDs end up in commands run as root, so anything
// else is rejected rather than escaped.
var serviceIDRegex = regexp.MustCompile(`^[0-9A-Fa-f-]{1,64}$`)

// LeftoverPACServices returns the IDs of the network services that still hold a PAC URL of Zen's.
// Turning automatic proxy configuration off, which is all networksetup can do, leaves the URL
// behind, where it outlives Zen and breaks browsing if the setting is turned back on.
func LeftoverPACServices() ([]string, error) {
	var buf [8192]C.char
	n := C.list_zen_pac_services(&buf[0], C.size_t(len(buf)))
	if n < 0 {
		return nil, errors.New(C.GoString(&buf[0]))
	}
	var ids []string
	for _, id := range strings.Fields(C.GoString(&buf[0])) {
		if !serviceIDRegex.MatchString(id) {
			return nil, fmt.Errorf("unexpected network service ID %q", id)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// PACCleanupPrefsCommands returns the scutil --prefs commands that remove the PAC URL from the
// given network services. Editing network settings needs an administrator, so the caller runs them
// as root, together with any other privileged cleanup, behind a single authorization prompt.
func PACCleanupPrefsCommands(serviceIDs []string) ([]string, error) {
	if len(serviceIDs) == 0 {
		return nil, nil
	}
	cmds := make([]string, 0, len(serviceIDs)*4+2)
	for _, id := range serviceIDs {
		if !serviceIDRegex.MatchString(id) {
			return nil, fmt.Errorf("invalid network service ID %q", id)
		}
		path := "/NetworkServices/" + id + "/Proxies"
		cmds = append(cmds,
			"get "+path,
			"d.remove ProxyAutoConfigURLString",
			"d.add ProxyAutoConfigEnable # 0",
			"set "+path,
		)
	}
	return append(cmds, "commit", "apply"), nil
}
