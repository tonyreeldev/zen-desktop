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
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"

	"github.com/getlantern/elevate"
	"howett.net/plist"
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

// https://github.com/golang/go/issues/24652#issuecomment-399826583
var trustSettings []interface{}
var _, _ = plist.Unmarshal(trustSettingsData, &trustSettings)
var trustSettingsData = []byte(`
<array>
	<dict>
		<key>kSecTrustSettingsPolicy</key>
		<data>
		KoZIhvdjZAED
		</data>
		<key>kSecTrustSettingsPolicyName</key>
		<string>sslServer</string>
		<key>kSecTrustSettingsResult</key>
		<integer>1</integer>
	</dict>
	<dict>
		<key>kSecTrustSettingsPolicy</key>
		<data>
		KoZIhvdjZAEC
		</data>
		<key>kSecTrustSettingsPolicyName</key>
		<string>basicX509</string>
		<key>kSecTrustSettingsResult</key>
		<integer>1</integer>
	</dict>
</array>
`)

// systemTrustAvailable reports whether the system has a certificate trust store.
// On macOS the keychain always exists.
func systemTrustAvailable() bool {
	return true
}

// installCATrust installs the CA into the system trust store.
func (cs *DiskCertStore) installCATrust() error {
	cmd := elevate.WithPrompt("Authorize Zen to install the root CA certificate").Command(
		"security", "add-trusted-cert", "-d", "-k", systemKeychain, cs.certPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("add-trusted-cert: %w\n%s", err, out)
	}

	// Make trustSettings explicit, as older Go does not know the defaults.
	// https://github.com/golang/go/issues/24652

	plistFile, err := os.CreateTemp("", "trust-settings")
	if err != nil {
		return fmt.Errorf("create temporary plist file: %w", err)
	}
	defer os.Remove(plistFile.Name())

	cmd = exec.Command("security", "trust-settings-export", "-d", plistFile.Name()) // #nosec G204 G702 -- args are not user-controlled
	out, err = cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("trust-settings-export: %w\n%s", err, out)
	}

	plistData, err := os.ReadFile(plistFile.Name()) // #nosec G703 -- path is from os.CreateTemp, not user input
	if err != nil {
		return fmt.Errorf("read plist file: %w", err)
	}
	var plistRoot map[string]interface{}
	_, err = plist.Unmarshal(plistData, &plistRoot)
	if err != nil {
		return fmt.Errorf("parse plist file: %w", err)
	}

	rootSubjectASN1, _ := asn1.Marshal(cs.cert.Subject.ToRDNSequence())

	if plistRoot["trustVersion"].(uint64) != 1 {
		return fmt.Errorf("unexpected trustVersion: %v", plistRoot["trustVersion"])
	}
	trustList := plistRoot["trustList"].(map[string]interface{})
	for key := range trustList {
		entry := trustList[key].(map[string]interface{})
		if _, ok := entry["issuerName"]; !ok {
			continue
		}
		issuerName := entry["issuerName"].([]byte)
		if !bytes.Equal(rootSubjectASN1, issuerName) {
			continue
		}
		entry["trustSettings"] = trustSettings
		break
	}

	plistData, err = plist.MarshalIndent(plistRoot, plist.XMLFormat, "\t")
	if err != nil {
		return fmt.Errorf("create plist data: %w", err)
	}
	err = os.WriteFile(plistFile.Name(), plistData, 0600) // #nosec G703 -- path is from os.CreateTemp, not user input
	if err != nil {
		return fmt.Errorf("write plist file: %w", err)
	}
	cmd = exec.Command("security", "trust-settings-import", "-d", plistFile.Name()) // #nosec G204 G702 -- args are not user-controlled
	out, err = cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("trust-settings-import: %w\n%s", err, out)
	}

	return nil
}

// uninstallCATrust removes the root CA certificate from the system trust store.
func (cs *DiskCertStore) uninstallCATrust() error {
	// Select the certificate by hash, not by name: every Zen CA has the same common name, and
	// delete-certificate -c refuses to delete anything once two of them are installed.
	hash := sha1Hash(cs.cert)
	cmd := elevate.WithPrompt("Authorize Zen to remove the root CA certificate").Command(
		"security", "delete-certificate", "-Z", hash, "-t", systemKeychain)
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
