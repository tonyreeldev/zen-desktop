// Package certstore implements a certificate store.
package certstore

import (
	"crypto"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- SHA-1 is used for certificate fingerprinting, not for hashing passwords or data.
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/hectane/go-acl"
	"github.com/irbis-sh/zen-desktop/internal/config"
)

// ErrNoSystemTrustStore signals that no system-wide certificate trust store exists
// on this device, e.g. on NixOS, where trust is configured declaratively, so the CA
// is only trusted through NSS databases.
var ErrNoSystemTrustStore = errors.New("system trust store not found")

const (
	// certFilename is the name of the file containing the root CA certificate.
	certFilename = "rootCA.pem"
	// keyFilename is the name of the file containing the root CA key.
	keyFilename = "rootCA-key.pem"
	// certCommonName is the common name for the root CA certificate.
	certCommonName = "Zen Personal CA"
)

const (
	// caLifetime is how long a root CA is valid. A stolen key can sign certificates that the
	// system trusts until the CA expires or is removed, so the CA is kept short-lived and renewed
	// rather than valid for decades.
	caLifetime = 365 * 24 * time.Hour
	// caRenewMargin is how close to expiry a root CA gets replaced when the proxy starts.
	caRenewMargin = 30 * 24 * time.Hour
)

type CAStatusManager interface {
	GetCAInstalled() bool
	SetCAInstalled(value bool)
	// GetKeyStorage returns where the installed CA's key is stored. With no CA installed, it is
	// where the next CA's key will be stored.
	GetKeyStorage() config.KeyStorageType
}

// CA is the root CA as loaded by the store.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	// HardwareBacked tells certgen to sign leaves through an intermediate.
	HardwareBacked bool
}

// DiskCertStore is a disk-based certificate store.
// It manages the creation, loading, and installation of the root CA.
type DiskCertStore struct {
	mu              sync.RWMutex
	caStatusManager CAStatusManager
	folderPath      string
	certData        []byte
	certPath        string
	cert            *x509.Certificate
	keyPath         string
	hardwareKeyName string
	// key is the loaded CA key. A hardware key holds an open handle, which the store closes
	// before replacing or deleting the key.
	key     crypto.Signer
	orgName string

	// Seams for the platform-specific trust operations, bound to the real
	// implementations in NewDiskCertStore and substituted in tests.
	installTrustFn         func() error
	uninstallTrustFn       func() error
	installNSSFn           func(systemTrustMissing bool) error
	refreshNSSFn           func() error
	uninstallNSSFn         func() error
	systemTrustAvailableFn func() bool
	caTrustedBySystemFn    func() bool
	listTrustedCAsFn       func() ([]*x509.Certificate, error)
	removeTrustedCAsFn     func(sha1Hashes []string) error
	// replaceTrustFn swaps the trusted CA for the certificate at newCertPath behind a single
	// authorization prompt. It is nil where the platform cannot, and renewal then uninstalls the
	// old CA and installs the new one separately.
	replaceTrustFn func(oldCert *x509.Certificate, newCertPath string) error

	// uninstallPrefsCommands are scutil --prefs commands that uninstallCATrust runs with the same
	// authorization as the certificate removal, so that uninstalling asks for a password once.
	uninstallPrefsCommands []string
}

func NewDiskCertStore(caStatusManager CAStatusManager, dataDir string, orgName string) (*DiskCertStore, error) {
	if caStatusManager == nil {
		return nil, errors.New("caStatusManager is nil")
	}
	if dataDir == "" {
		return nil, errors.New("dataDir is nil")
	}
	if orgName == "" {
		return nil, errors.New("orgName is nil")
	}

	cs := &DiskCertStore{}
	cs.caStatusManager = caStatusManager
	cs.folderPath = filepath.Join(dataDir, caFolderName)
	cs.certPath = filepath.Join(cs.folderPath, certFilename)
	cs.keyPath = filepath.Join(cs.folderPath, keyFilename)
	cs.hardwareKeyName = hardwareKeyName
	cs.orgName = orgName

	cs.installTrustFn = cs.installCATrust
	cs.uninstallTrustFn = cs.uninstallCATrust
	cs.installNSSFn = cs.installNSS
	cs.refreshNSSFn = cs.refreshNSS
	cs.uninstallNSSFn = cs.uninstallNSS
	cs.systemTrustAvailableFn = systemTrustAvailable
	cs.caTrustedBySystemFn = cs.caTrustedBySystem
	cs.listTrustedCAsFn = listTrustedCAs
	cs.removeTrustedCAsFn = removeTrustedCAs
	if canReplaceTrust {
		cs.replaceTrustFn = cs.replaceCATrust
	}

	return cs, nil
}

// GetCA returns the root CA loaded by the last successful Init.
func (cs *DiskCertStore) GetCA() (CA, error) {
	cs.mu.RLock()
	defer cs.mu.RUnlock()

	if cs.cert == nil || cs.key == nil {
		return CA{}, errors.New("CA not initialized")
	}

	return CA{Cert: cs.cert, Key: cs.key, HardwareBacked: isHardware(cs.key)}, nil
}

// Init loads the CA, creating and installing it into the trust stores first if needed.
// A non-nil error wrapping ErrNoSystemTrustStore signals success with a caveat:
// the store is fully initialized, but the CA is only trusted through NSS databases
// because the system has no trust store (e.g. NixOS). The caveat is reported on
// every call, not just the installing one, and clears once the CA shows up in the
// system certificate pool, e.g. after the user adds it to security.pki.certificateFiles.
func (cs *DiskCertStore) Init() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	systemTrustMissing := !cs.systemTrustAvailableFn()
	backend := cs.keyBackend()

	if cs.caStatusManager.GetCAInstalled() {
		if err := cs.loadCA(backend); err != nil {
			return fmt.Errorf("CA load: %w", err)
		}
		if needsRenewal(cs.cert, time.Now()) {
			log.Printf("renewing root CA expiring on %s", cs.cert.NotAfter.Format(time.DateOnly))
			if _, onDisk := backend.(diskKey); onDisk && cs.replaceTrustFn != nil && !systemTrustMissing {
				if err := cs.renewLocked(); err != nil {
					log.Printf("renew CA, keeping the current one: %v", err)
				}
			} else {
				// Remove the old CA first, so that a renewal the user declines leaves the old CA in
				// use rather than two trusted CAs. The new CA is created below, as on a first install.
				if err := cs.uninstallLocked(nil); err != nil {
					log.Printf("uninstall CA for renewal, keeping the current one: %v", err)
				} else {
					backend = cs.keyBackend()
				}
			}
		}
	}

	if cs.caStatusManager.GetCAInstalled() {
		if systemTrustMissing {
			// NSS databases are the CA's only trust path here, and they come and go:
			// Firefox creates one per profile on first launch. Without this, a browser
			// installed after the CA would never trust it.
			if err := cs.refreshNSSFn(); err != nil {
				log.Printf("refresh CA in NSS databases: %v", err)
			}
		}
		return cs.nssOnlyCaveat(systemTrustMissing)
	}

	// A CA on disk without the installed flag is left over from a failed install attempt.
	// Reuse it instead of regenerating, so trust established out of band
	// (e.g. NixOS security.pki.certificateFiles) survives retries.
	if err := cs.loadCA(backend); err != nil {
		if err := os.RemoveAll(cs.folderPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove existing CA folder: %v", err)
		}
		if err := os.MkdirAll(cs.folderPath, 0755); err != nil {
			return fmt.Errorf("create certs folder: %v", err)
		}
		if err := cs.newCA(backend); err != nil {
			return fmt.Errorf("create new CA: %w", err)
		}
		if err := cs.loadCA(backend); err != nil {
			return fmt.Errorf("CA load: %v", err)
		}
	}

	if !systemTrustMissing {
		if err := cs.installTrustFn(); err != nil {
			return fmt.Errorf("install CA to system trust store: %v", err)
		}
	}
	if err := cs.installNSSFn(systemTrustMissing); err != nil {
		if systemTrustMissing {
			// Without a system trust store, NSS is the only place the CA can be
			// installed; if that fails too, nothing on this system trusts it.
			// %v, not %w: wrapping ErrNoSystemTrustStore here would make total
			// failure look like the benign NSS-only fallback to callers.
			return fmt.Errorf("no system trust store found and NSS install failed: %v", err)
		}
		log.Printf("install CA to NSS database: %v", err)
	}
	cs.caStatusManager.SetCAInstalled(true)

	return cs.nssOnlyCaveat(systemTrustMissing)
}

// nssOnlyCaveat builds the "success with a caveat" error described on Init: the CA
// is trusted through NSS databases only. It is suppressed once the CA verifies
// against the system pool, i.e. the user established trust out of band.
func (cs *DiskCertStore) nssOnlyCaveat(systemTrustMissing bool) error {
	if !systemTrustMissing || cs.caTrustedBySystemFn() {
		return nil
	}
	return fmt.Errorf("CA installed to NSS databases only: %w", ErrNoSystemTrustStore)
}

// caTrustedBySystem reports whether the CA verifies against the system certificate
// pool, i.e. system-wide trust was established out of band, e.g. through
// security.pki.certificateFiles on NixOS. Go caches the pool per process, so a
// bundle updated mid-session is only noticed on the next app launch.
func (cs *DiskCertStore) caTrustedBySystem() bool {
	if cs.cert == nil {
		return false
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return false
	}
	_, err = cs.cert.Verify(x509.VerifyOptions{Roots: pool})
	return err == nil
}

// needsRenewal reports whether cert expires within caRenewMargin, or was made to last longer than
// caLifetime by an earlier version and should be replaced by a short-lived one.
func needsRenewal(cert *x509.Certificate, now time.Time) bool {
	if cert == nil {
		return false
	}
	if now.Add(caRenewMargin).After(cert.NotAfter) {
		return true
	}
	// Allow some slack for clock adjustments between NotBefore and NotAfter.
	return cert.NotAfter.Sub(cert.NotBefore) > caLifetime+7*24*time.Hour
}

// UninstallCA removes the CA from the trust stores and deletes it. On macOS, prefsCommands are
// scutil --prefs commands run as root together with the certificate removal, so that one
// authorization prompt covers both; they are ignored elsewhere.
func (cs *DiskCertStore) UninstallCA(prefsCommands ...string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.uninstallLocked(prefsCommands)
}

// renewLocked replaces the installed CA with a new one. The new CA is made in a staging folder
// and only takes the place of the old one once the system trusts it, so a renewal the user
// declines leaves the current CA in use. It is only used with a key on disk: a hardware key has
// a fixed name, so the old and the new key cannot both exist. cs.mu must be held.
func (cs *DiskCertStore) renewLocked() error {
	staging := cs.folderPath + ".new"
	if err := os.RemoveAll(staging); err != nil {
		return fmt.Errorf("clear staging folder: %w", err)
	}
	if err := os.MkdirAll(staging, 0755); err != nil {
		return fmt.Errorf("create staging folder: %w", err)
	}
	defer os.RemoveAll(staging)

	staged := &DiskCertStore{
		caStatusManager: cs.caStatusManager,
		folderPath:      staging,
		certPath:        filepath.Join(staging, certFilename),
		keyPath:         filepath.Join(staging, keyFilename),
		orgName:         cs.orgName,
	}
	if err := staged.newCA(diskKey{path: staged.keyPath}); err != nil {
		return fmt.Errorf("create new CA: %w", err)
	}
	if err := staged.loadCert(); err != nil {
		return fmt.Errorf("load new CA: %w", err)
	}

	if err := cs.replaceTrustFn(cs.cert, staged.certPath); err != nil {
		return fmt.Errorf("replace CA in system trust store: %w", err)
	}

	// The system now trusts the new CA only, so from here on the new CA must end up in place.
	if err := cs.uninstallNSSFn(); err != nil {
		log.Printf("uninstall old CA from NSS database: %v", err)
	}
	closeKey(cs.key)
	cs.key = nil
	if err := os.RemoveAll(cs.folderPath); err != nil {
		return fmt.Errorf("remove old CA folder: %w", err)
	}
	if err := os.Rename(staging, cs.folderPath); err != nil {
		return fmt.Errorf("move new CA into place: %w", err)
	}
	if err := cs.loadCA(diskKey{path: cs.keyPath}); err != nil {
		return fmt.Errorf("load new CA: %w", err)
	}
	if err := cs.installNSSFn(false); err != nil {
		log.Printf("install CA to NSS database: %v", err)
	}
	return nil
}

// uninstallLocked removes the CA from the trust stores and deletes it. cs.mu must be held.
func (cs *DiskCertStore) uninstallLocked(prefsCommands []string) error {
	if !cs.caStatusManager.GetCAInstalled() {
		return errors.New("CA not installed")
	}

	// Removing trust only needs the certificate. Not loading the key lets a CA whose hardware
	// key is already gone still be uninstalled.
	if cs.cert == nil {
		if err := cs.loadCert(); err != nil {
			return fmt.Errorf("CA load: %v", err)
		}
	}

	if cs.systemTrustAvailableFn() {
		cs.uninstallPrefsCommands = prefsCommands
		err := cs.uninstallTrustFn()
		cs.uninstallPrefsCommands = nil
		if err != nil {
			return fmt.Errorf("uninstall CA from system trust store: %w", err)
		}
	}
	if err := cs.uninstallNSSFn(); err != nil {
		log.Printf("uninstall CA from NSS database: %v", err)
	}
	closeKey(cs.key)
	cs.key = nil
	// Trust is already gone, so failing here would leave the CA marked installed but untrusted,
	// breaking HTTPS on the next proxy start. A leftover key is harmless: the next Create replaces it.
	if err := cs.keyBackend().Remove(); err != nil {
		log.Printf("remove CA key: %v", err)
	}
	if err := os.RemoveAll(cs.folderPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove CA folder: %w", err)
	}

	cs.cert, cs.certData = nil, nil
	cs.caStatusManager.SetCAInstalled(false)

	return nil
}

// StaleCAs returns the SHA-1 hashes of trusted Zen root CAs other than the installed one, such as
// CAs left behind when Zen was removed without uninstalling its CA first. Nothing uses them any
// more, yet the system keeps trusting them.
//
// The system trust store can be shared by every account on the device, so a stale CA may belong to
// another user's Zen. Callers should let the user decide whether to remove them.
//
// Only macOS is supported. Elsewhere it reports no stale CAs.
func (cs *DiskCertStore) StaleCAs() ([]string, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	return cs.staleCAs()
}

// RemoveStaleCAs removes the CAs that StaleCAs reports from the system trust store.
func (cs *DiskCertStore) RemoveStaleCAs() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	stale, err := cs.staleCAs()
	if err != nil {
		return err
	}
	if len(stale) == 0 {
		return nil
	}
	if err := cs.removeTrustedCAsFn(stale); err != nil {
		return fmt.Errorf("remove stale CAs: %w", err)
	}
	return nil
}

func (cs *DiskCertStore) staleCAs() ([]string, error) {
	var current string
	if cs.caStatusManager.GetCAInstalled() {
		if cs.cert == nil {
			if err := cs.loadCert(); err != nil {
				return nil, fmt.Errorf("CA load: %w", err)
			}
		}
		current = sha1Hash(cs.cert)
	}

	certs, err := cs.listTrustedCAsFn()
	if err != nil {
		return nil, fmt.Errorf("list trusted CAs: %w", err)
	}

	var stale []string
	for _, cert := range certs {
		if !cs.isZenCA(cert) {
			continue
		}
		if hash := sha1Hash(cert); hash != current && !slices.Contains(stale, hash) {
			stale = append(stale, hash)
		}
	}
	return stale, nil
}

// isZenCA reports whether cert is a root CA created by Zen, as opposed to another certificate that
// happens to share its common name.
func (cs *DiskCertStore) isZenCA(cert *x509.Certificate) bool {
	return cert.IsCA &&
		cert.Subject.CommonName == certCommonName &&
		slices.Contains(cert.Subject.Organization, cs.orgName)
}

// sha1Hash returns the certificate's SHA-1 fingerprint in upper-case hex, the form that the
// platform trust tools take.
func sha1Hash(cert *x509.Certificate) string {
	return fmt.Sprintf("%X", sha1.Sum(cert.Raw)) // #nosec G401 -- identifies the certificate, not a security boundary
}

// DiscardKey deletes the key of a CA that is not installed, such as one left behind by a failed
// trust install. UninstallCA refuses to touch it, and a hardware key would otherwise outlive the
// switch to another storage, since Init only wipes the CA folder. A missing key is not an error.
func (cs *DiskCertStore) DiscardKey() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	if cs.caStatusManager.GetCAInstalled() {
		return errors.New("CA installed")
	}

	closeKey(cs.key)
	cs.key = nil
	return cs.keyBackend().Remove()
}

// keyBackend returns the backend for the configured key storage. Linux has no hardware key
// support yet and ignores the setting.
func (cs *DiskCertStore) keyBackend() keyBackend {
	if cs.caStatusManager.GetKeyStorage() == config.KeyStorageHardware && runtime.GOOS != "linux" {
		return hardwareKey{name: cs.hardwareKeyName}
	}
	return diskKey{path: cs.keyPath}
}

// newCA creates a new CA key and certificate. The certificate is saved to disk; where the key
// goes is up to the backend.
func (cs *DiskCertStore) newCA(backend keyBackend) error {
	priv, err := backend.Generate()
	if err != nil {
		return err
	}
	// loadCA opens the key again for use.
	defer closeKey(priv)
	pub := priv.Public()

	spkiASN1, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshal public key: %v", err)
	}

	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	_, err = asn1.Unmarshal(spkiASN1, &spki)
	if err != nil {
		return fmt.Errorf("unmarshal public key: %v", err)
	}

	skid := sha1.Sum(spki.SubjectPublicKey.Bytes) // #nosec G401

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return fmt.Errorf("generate serial number: %v", err)
	}

	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{cs.orgName},
			CommonName:   certCommonName,
		},
		SubjectKeyId: skid[:],

		NotAfter:  now.Add(caLifetime),
		NotBefore: now,

		KeyUsage: x509.KeyUsageCertSign,

		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if isHardware(priv) {
		// A hardware root signs an intermediate, which signs the leaves.
		tpl.MaxPathLen = 1
	} else {
		tpl.MaxPathLenZero = true
	}

	cert, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}

	err = os.WriteFile(cs.certPath, pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0644)
	if err != nil {
		return fmt.Errorf("write certificate at %s: %v", cs.certPath, err)
	}
	if runtime.GOOS == "windows" {
		if err := acl.Chmod(cs.certPath, 0644); err != nil {
			return fmt.Errorf("chmod certificate at %s: %v", cs.certPath, err)
		}
	}

	return nil
}

// loadCA loads the existing CA certificate and key into memory.
func (cs *DiskCertStore) loadCA(backend keyBackend) error {
	closeKey(cs.key)
	cs.key = nil
	if err := cs.loadCert(); err != nil {
		return err
	}
	key, err := backend.Load()
	if err != nil {
		return err
	}
	// Catches a certificate and a key that were created separately, e.g. a stale certificate
	// left next to a newer hardware key.
	if pub, ok := cs.cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(key.Public()) {
		closeKey(key)
		return errors.New("CA key does not match the CA certificate")
	}
	cs.key = key
	return nil
}

// loadCert loads the existing CA certificate into memory.
func (cs *DiskCertStore) loadCert() error {
	certData, err := os.ReadFile(cs.certPath)
	if os.IsNotExist(err) {
		return fmt.Errorf("CA cert does not exist at %s", cs.certPath)
	}
	if err != nil {
		return fmt.Errorf("read CA cert: %v", err)
	}
	certDERBlock, _ := pem.Decode(certData)
	if certDERBlock == nil || certDERBlock.Type != "CERTIFICATE" {
		return errors.New("CA cert type mismatch")
	}
	cert, err := x509.ParseCertificate(certDERBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA cert: %v", err)
	}
	cs.cert, cs.certData = cert, certData
	return nil
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
