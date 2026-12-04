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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"

	"github.com/getlantern/elevate"
)

var firefoxProfiles = []string{os.Getenv("HOME") + "/Library/Application Support/Firefox/Profiles/*"}

// caFolderName defines the name of the folder where the root CA certificate and key are stored.
// It is capitalized to follow the general convention of using capitalized folder names on macOS.
const caFolderName = "Certs"

// hardwareKeyName is the keychain application tag of the root's hardware key. The bundle
// identifier is the natural namespace for it.
const hardwareKeyName = "net.zenprivacy.zen.rootca"

// systemKeychain is the keychain that holds the trusted root CA certificate.
const systemKeychain = "/Library/Keychains/System.keychain"

// errSecItemNotFoundExit is the exit status of security find-certificate when nothing matches
// (errSecItemNotFound, truncated to a byte). Some macOS versions exit 0 with empty output instead.
const errSecItemNotFoundExit = 44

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
		"security", "add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-p", "basic", "-k", systemKeychain, cs.certPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("add-trusted-cert: %w\n%s", err, out)
	}

	return nil
}

// canReplaceTrust reports that replaceCATrust is available.
const canReplaceTrust = true

// replaceCATrust trusts the certificate at newCertPath and removes oldCert, as root behind a single
// authorization prompt. The old certificate is only removed once the new one is added, so a failed
// or declined replacement leaves the old CA trusted.
func (cs *DiskCertStore) replaceCATrust(oldCert *x509.Certificate, newCertPath string) error {
	newCert, err := readPEMCertificate(newCertPath)
	if err != nil {
		return fmt.Errorf("read new CA certificate: %w", err)
	}
	oldHash, newHash := sha1Hash(oldCert), sha1Hash(newCert)

	// The paths and hashes are passed as arguments, never spliced into the script.
	cmd := elevate.WithPrompt("Authorize Zen to renew the root CA certificate").Command("/bin/sh",
		"-c", `k=$1; old=$2; new=$3; /usr/bin/security add-trusted-cert -d -r trustRoot -p ssl -p basic -k "$k" "$new" && /usr/bin/security delete-certificate -Z "$old" -t "$k"`,
		"sh", systemKeychain, oldHash, newCertPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("renew root CA certificate: %w\n%s", err, out)
	}

	// As in uninstallCATrust, the exit status of the elevation helper says nothing, so check
	// what the keychain holds.
	certs, err := listTrustedCAs()
	if err != nil {
		return fmt.Errorf("check renewal: %w", err)
	}
	var hasNew, hasOld bool
	for _, cert := range certs {
		switch sha1Hash(cert) {
		case newHash:
			hasNew = true
		case oldHash:
			hasOld = true
		}
	}
	if !hasNew {
		return fmt.Errorf("new certificate not in %s, the authorization may have been canceled\n%s", systemKeychain, out)
	}
	if hasOld {
		// The new CA is trusted, so go on with it. The old one shows up as a stale CA that the
		// user can remove from the settings.
		log.Printf("old root CA is still in %s after renewal\n%s", systemKeychain, out)
	}
	return nil
}

// readPEMCertificate reads the first certificate from the PEM file at path.
func readPEMCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path is the CA certificate path chosen by the store
	if err != nil {
		return nil, err
	}
	certs, err := parsePEMCertificates(data)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate found")
	}
	return certs[0], nil
}

// uninstallCATrust removes the root CA certificate from the system trust store. When
// cs.uninstallPrefsCommands is set, it also runs them through scutil --prefs as root, so that
// cleaning up the network settings needs no second authorization prompt.
func (cs *DiskCertStore) uninstallCATrust() error {
	// Select the certificate by hash, not by name: every Zen CA has the same common name, and
	// delete-certificate -c refuses to delete anything once two of them are installed.
	hash := sha1Hash(cs.cert)
	// The hash and the commands are passed as arguments, never spliced into the script. The
	// network settings are only edited once the certificate is gone.
	args := append([]string{
		"-c", `k=$1; h=$2; shift 2; /usr/bin/security delete-certificate -Z "$h" -t "$k" || exit; [ $# -eq 0 ] || printf '%s\n' "$@" | /usr/sbin/scutil --prefs`,
		"sh", systemKeychain, hash,
	}, cs.uninstallPrefsCommands...)
	cmd := elevate.WithPrompt("Authorize Zen to remove the root CA certificate").Command("/bin/sh", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("delete root CA certificate: %w\n%s", err, out)
	}

	// The elevation helper exits 0 even when the user cancels the prompt or delete-certificate
	// fails. Trusting that would let the caller delete the key and mark the CA uninstalled while
	// macOS keeps trusting it, with nothing left in Zen to remove it.
	if err := checkRemoved([]string{hash}); err != nil {
		return fmt.Errorf("delete root CA certificate: %w\n%s", err, out)
	}

	return nil
}

// listTrustedCAs returns the certificates named like the Zen CA in the system keychain. Reading
// the keychain does not need elevation.
func listTrustedCAs() ([]*x509.Certificate, error) {
	out, err := exec.Command("security", "find-certificate", "-a", "-p", "-c", certCommonName, systemKeychain).Output() // #nosec G204 -- args are not user-controlled
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == errSecItemNotFoundExit {
			return nil, nil
		}
		return nil, fmt.Errorf("find-certificate: %w", err)
	}
	return parsePEMCertificates(out)
}

// removeTrustedCAs removes the certificates with the given SHA-1 hashes from the system keychain,
// along with their trust settings, behind a single authorization prompt.
func removeTrustedCAs(sha1Hashes []string) error {
	// The hashes come from sha1Hash and are passed as arguments, never spliced into the script.
	args := append([]string{
		"-c", `k=$1; shift; for h do /usr/bin/security delete-certificate -Z "$h" -t "$k"; done`,
		"sh", systemKeychain,
	}, sha1Hashes...)
	cmd := elevate.WithPrompt("Authorize Zen to remove old Zen root CA certificates").Command("/bin/sh", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("delete-certificate: %w\n%s", err, out)
	}

	// As in uninstallCATrust, the exit status of the elevation helper says nothing.
	if err := checkRemoved(sha1Hashes); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
}

// checkRemoved returns an error if any of the certificates is still in the system keychain.
func checkRemoved(sha1Hashes []string) error {
	certs, err := listTrustedCAs()
	if err != nil {
		return fmt.Errorf("check removal: %w", err)
	}
	var left int
	for _, cert := range certs {
		if slices.Contains(sha1Hashes, sha1Hash(cert)) {
			left++
		}
	}
	if left > 0 {
		return fmt.Errorf("%d certificate(s) still in %s, the authorization may have been canceled", left, systemKeychain)
	}
	return nil
}

// parsePEMCertificates parses every CERTIFICATE block in data, as printed by security
// find-certificate -p.
func parsePEMCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return certs, nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, cert)
	}
}
