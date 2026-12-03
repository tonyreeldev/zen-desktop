package certstore

/*
This file contains code from the mkcert project,
licensed under the BSD 3-Clause License:
Copyright (c) 2018 The mkcert Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:
- Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
- Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
- Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

import (
	"crypto/sha1" // #nosec G505 -- security delete-certificate selects certificates by SHA-1 hash
	"fmt"
	"os"

	"github.com/getlantern/elevate"
)

var firefoxProfiles = []string{os.Getenv("HOME") + "/Library/Application Support/Firefox/Profiles/*"}

// caFolderName defines the name of the folder where the root CA certificate and key are stored.
// It is capitalized to follow the general convention of using capitalized folder names on macOS.
const caFolderName = "Certs"

// hardwareKeyName is the keychain application tag of the root's hardware key. The bundle
// identifier is the natural namespace for it.
const hardwareKeyName = "net.zenprivacy.zen.rootca"

// systemTrustAvailable reports whether the system has a certificate trust store.
// On macOS the keychain always exists.
func systemTrustAvailable() bool {
	return true
}

// installCATrust installs the CA into the system trust store.
func (cs *DiskCertStore) installCATrust() error {
	// Set the trust settings explicitly (trusted as a root for SSL and basic X.509), as older Go
	// does not know the defaults: https://github.com/golang/go/issues/24652. Passing them to
	// add-trusted-cert, rather than importing them afterwards, keeps the install behind a single
	// authorization prompt.
	cmd := elevate.WithPrompt("Authorize Zen to install the root CA certificate").Command(
		"security", "add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-p", "basic", "-k", "/Library/Keychains/System.keychain", cs.certPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("add-trusted-cert: %w\n%s", err, out)
	}

	return nil
}

// uninstallCATrust removes the root CA certificate from the system trust store.
func (cs *DiskCertStore) uninstallCATrust() error {
	// Select the certificate by hash, not by name: every Zen CA has the same common name, and
	// delete-certificate -c refuses to delete anything once two of them are installed. The
	// elevation helper does not pass that failure on, so the CA would silently stay trusted.
	hash := fmt.Sprintf("%X", sha1.Sum(cs.cert.Raw)) // #nosec G401 -- identifies the certificate, as security expects
	cmd := elevate.WithPrompt("Authorize Zen to remove the root CA certificate").Command(
		"security", "delete-certificate", "-Z", hash, "-t", "/Library/Keychains/System.keychain")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("delete root CA certificate: %w\n%s", err, out)
	}

	return nil
}
