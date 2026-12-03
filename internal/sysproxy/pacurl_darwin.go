package sysproxy

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework CoreFoundation -framework Security
#include <stdlib.h>
#include "pacurl_darwin.h"
*/
import "C"

import (
	"errors"
	"unsafe"
)

// clearPACURL removes pacURL from the automatic proxy settings of the named network services.
// Services whose URL differs, such as one the user configured themselves, are left alone.
func clearPACURL(services []string, pacURL string) error {
	if len(services) == 0 || pacURL == "" {
		return nil
	}

	names := C.malloc(C.size_t(len(services)) * C.size_t(unsafe.Sizeof(uintptr(0))))
	defer C.free(names)
	nameSlice := unsafe.Slice((**C.char)(names), len(services))
	for i, svc := range services {
		nameSlice[i] = C.CString(svc)
		defer C.free(unsafe.Pointer(nameSlice[i]))
	}

	cURL := C.CString(pacURL)
	defer C.free(unsafe.Pointer(cURL))

	var errBuf [256]C.char
	if C.clear_pac_url((**C.char)(names), C.int(len(services)), cURL, &errBuf[0], C.size_t(len(errBuf))) != 0 {
		return errors.New(C.GoString(&errBuf[0]))
	}
	return nil
}
