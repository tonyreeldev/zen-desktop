package certstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/config"
)

func TestInitInstallsCA(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	var nssArg *bool
	cs.installNSSFn = func(systemTrustMissing bool) error {
		nssArg = &systemTrustMissing
		return nil
	}

	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !mgr.installed {
		t.Error("CA should be marked installed")
	}
	if nssArg == nil || *nssArg {
		t.Errorf("installNSS should be called with systemTrustMissing=false, got %v", nssArg)
	}
}

func TestInitNSSOnlyWrapsSentinel(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	cs.systemTrustAvailableFn = func() bool { return false }
	trustInstallCalled := false
	cs.installTrustFn = func() error {
		trustInstallCalled = true
		return nil
	}
	var nssArg *bool
	cs.installNSSFn = func(systemTrustMissing bool) error {
		nssArg = &systemTrustMissing
		return nil
	}

	err := cs.Init()
	if !errors.Is(err, ErrNoSystemTrustStore) {
		t.Fatalf("Init should return an error wrapping ErrNoSystemTrustStore, got %v", err)
	}
	if !mgr.installed {
		t.Error("NSS-only install is a success: CA should be marked installed")
	}
	if trustInstallCalled {
		t.Error("system trust install should be skipped when no trust store exists")
	}
	if nssArg == nil || !*nssArg {
		t.Errorf("installNSS should be called with systemTrustMissing=true, got %v", nssArg)
	}
}

func TestInitNSSOnlySuppressedWhenSystemTrusted(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	cs.systemTrustAvailableFn = func() bool { return false }
	cs.caTrustedBySystemFn = func() bool { return true }

	if err := cs.Init(); err != nil {
		t.Fatalf("Init should not warn when the CA is in the system pool, got %v", err)
	}
	if !mgr.installed {
		t.Error("CA should be marked installed")
	}
}

func TestInitTotalFailureDoesNotWrapSentinel(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	cs.systemTrustAvailableFn = func() bool { return false }
	cs.installNSSFn = func(bool) error { return errors.New("no certutil found") }

	err := cs.Init()
	if err == nil {
		t.Fatal("Init should fail when both trust paths fail")
	}
	// Wrapping the sentinel here would make total failure look like the
	// benign NSS-only fallback to StartProxy, which would keep going.
	if errors.Is(err, ErrNoSystemTrustStore) {
		t.Fatalf("total failure must not wrap ErrNoSystemTrustStore, got %v", err)
	}
	if mgr.installed {
		t.Error("CA should not be marked installed")
	}
}

func TestInitTrustFailureIsFatal(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	cs.installTrustFn = func() error { return errors.New("pkexec: authorization could not be obtained") }

	err := cs.Init()
	if err == nil {
		t.Fatal("Init should fail when the trust store exists but the install fails")
	}
	if errors.Is(err, ErrNoSystemTrustStore) {
		t.Fatalf("unexpected sentinel in error: %v", err)
	}
	if mgr.installed {
		t.Error("CA should not be marked installed")
	}
}

func TestInitReusesCAAfterFailedInstall(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	cs.installTrustFn = func() error { return errors.New("install failed") }

	if err := cs.Init(); err == nil {
		t.Fatal("first Init should fail")
	}
	serial := cs.cert.SerialNumber

	cs.installTrustFn = func() error { return nil }
	if err := cs.Init(); err != nil {
		t.Fatalf("second Init: %v", err)
	}
	if cs.cert.SerialNumber.Cmp(serial) != 0 {
		t.Error("CA should be reused across a failed install, not regenerated")
	}
}

func TestInitReportsMissingTrustStoreWhenAlreadyInstalled(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}

	err := cs.Init()
	if err != nil {
		t.Fatalf("second Init with an available trust store: %v", err)
	}

	cs.systemTrustAvailableFn = func() bool { return false }
	err = cs.Init()
	if !errors.Is(err, ErrNoSystemTrustStore) {
		t.Fatalf("Init should re-report the missing trust store on every call, got %v", err)
	}

	cs.caTrustedBySystemFn = func() bool { return true }
	if err := cs.Init(); err != nil {
		t.Fatalf("Init should not warn once the CA is in the system pool, got %v", err)
	}
}

func TestInitRefreshesNSSWhenAlreadyInstalled(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	refreshCalls := 0
	cs.refreshNSSFn = func() error {
		refreshCalls++
		return errors.New("no certutil found")
	}
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := cs.Init(); err != nil {
		t.Fatalf("second Init with an available trust store: %v", err)
	}
	if refreshCalls != 0 {
		t.Errorf("NSS should not be refreshed when a system trust store exists, got %d calls", refreshCalls)
	}

	cs.systemTrustAvailableFn = func() bool { return false }
	err := cs.Init()
	if refreshCalls != 1 {
		t.Errorf("NSS should be refreshed when no system trust store exists, got %d calls", refreshCalls)
	}
	if !errors.Is(err, ErrNoSystemTrustStore) {
		t.Fatalf("a failed refresh should not be fatal, got %v", err)
	}
}

func TestUninstallCASkipsMissingTrustStore(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}

	cs.systemTrustAvailableFn = func() bool { return false }
	trustUninstallCalled := false
	cs.uninstallTrustFn = func() error {
		trustUninstallCalled = true
		return nil
	}
	if err := cs.UninstallCA(); err != nil {
		t.Fatalf("UninstallCA: %v", err)
	}
	if trustUninstallCalled {
		t.Error("system trust uninstall should be skipped when no trust store exists")
	}
	if mgr.installed {
		t.Error("CA should be marked uninstalled")
	}
	if _, err := os.Stat(cs.folderPath); !os.IsNotExist(err) {
		t.Errorf("certs folder should be removed, stat err: %v", err)
	}
}

func TestInitFailsWhenKeyIsReplaced(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}

	if _, err := (diskKey{path: cs.keyPath}).Generate(); err != nil {
		t.Fatalf("replace key: %v", err)
	}
	if err := cs.Init(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("Init should reject a key that does not match the certificate, got %v", err)
	}
	if _, err := cs.GetCA(); err == nil {
		t.Error("GetCA should fail after a failed load")
	}
}

func TestDiskKeyRoundTrip(t *testing.T) {
	t.Parallel()

	k := diskKey{path: filepath.Join(t.TempDir(), keyFilename)}
	generated, err := k.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	loaded, err := k.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !generated.Public().(*rsa.PublicKey).Equal(loaded.Public()) {
		t.Error("loaded key differs from the generated one")
	}

	if err := k.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := k.Load(); err == nil {
		t.Error("Load after Remove should fail")
	}
	if err := k.Remove(); err != nil {
		t.Errorf("Remove of a missing key should succeed, got %v", err)
	}
}

func TestStaleCAsSkipsInstalledAndForeignCertificates(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}

	stale := newTestCert(t, certCommonName, "Zen Test", true)
	otherOrg := newTestCert(t, certCommonName, "Someone Else", true)
	notCA := newTestCert(t, certCommonName, "Zen Test", false)
	cs.listTrustedCAsFn = func() ([]*x509.Certificate, error) {
		return []*x509.Certificate{cs.cert, stale, otherOrg, notCA, stale}, nil
	}

	got, err := cs.StaleCAs()
	if err != nil {
		t.Fatalf("StaleCAs: %v", err)
	}
	if want := []string{sha1Hash(stale)}; !slices.Equal(got, want) {
		t.Errorf("StaleCAs() = %v, want %v", got, want)
	}
}

func TestStaleCAsWithoutInstalledCAReportsEveryZenCA(t *testing.T) {
	t.Parallel()

	cs := newTestStore(t, &fakeCAStatusManager{})
	first := newTestCert(t, certCommonName, "Zen Test", true)
	second := newTestCert(t, certCommonName, "Zen Test", true)
	cs.listTrustedCAsFn = func() ([]*x509.Certificate, error) {
		return []*x509.Certificate{first, second}, nil
	}

	got, err := cs.StaleCAs()
	if err != nil {
		t.Fatalf("StaleCAs: %v", err)
	}
	if want := []string{sha1Hash(first), sha1Hash(second)}; !slices.Equal(got, want) {
		t.Errorf("StaleCAs() = %v, want %v", got, want)
	}
}

func TestRemoveStaleCAsRemovesOnlyStaleCAs(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	stale := newTestCert(t, certCommonName, "Zen Test", true)
	cs.listTrustedCAsFn = func() ([]*x509.Certificate, error) {
		return []*x509.Certificate{cs.cert, stale}, nil
	}
	var removed []string
	cs.removeTrustedCAsFn = func(hashes []string) error {
		removed = hashes
		return nil
	}

	if err := cs.RemoveStaleCAs(); err != nil {
		t.Fatalf("RemoveStaleCAs: %v", err)
	}
	if want := []string{sha1Hash(stale)}; !slices.Equal(removed, want) {
		t.Errorf("removed %v, want %v", removed, want)
	}
	if !mgr.installed {
		t.Error("the installed CA should stay installed")
	}
}

func TestRemoveStaleCAsSkipsRemovalWhenNothingIsStale(t *testing.T) {
	t.Parallel()

	cs := newTestStore(t, &fakeCAStatusManager{})
	cs.removeTrustedCAsFn = func([]string) error {
		t.Error("removeTrustedCAs should not run without stale CAs")
		return nil
	}

	if err := cs.RemoveStaleCAs(); err != nil {
		t.Fatalf("RemoveStaleCAs: %v", err)
	}
}

func TestRemoveStaleCAsReportsFailedRemoval(t *testing.T) {
	t.Parallel()

	cs := newTestStore(t, &fakeCAStatusManager{})
	stale := newTestCert(t, certCommonName, "Zen Test", true)
	cs.listTrustedCAsFn = func() ([]*x509.Certificate, error) {
		return []*x509.Certificate{stale}, nil
	}
	errCanceled := errors.New("authorization canceled")
	cs.removeTrustedCAsFn = func([]string) error { return errCanceled }

	if err := cs.RemoveStaleCAs(); !errors.Is(err, errCanceled) {
		t.Errorf("RemoveStaleCAs() = %v, want %v", err, errCanceled)
	}
}

type fakeCAStatusManager struct {
	installed bool
	storage   config.KeyStorageType
}

func (m *fakeCAStatusManager) GetCAInstalled() bool      { return m.installed }
func (m *fakeCAStatusManager) SetCAInstalled(value bool) { m.installed = value }
func (m *fakeCAStatusManager) GetKeyStorage() config.KeyStorageType {
	if m.storage == "" {
		return config.KeyStorageDisk
	}
	return m.storage
}

// newTestStore returns a store with all platform trust operations stubbed out
// as successful; tests override individual seams as needed.
func newTestStore(t *testing.T, mgr *fakeCAStatusManager) *DiskCertStore {
	t.Helper()

	cs, err := NewDiskCertStore(mgr, t.TempDir(), "Zen Test")
	if err != nil {
		t.Fatalf("NewDiskCertStore: %v", err)
	}
	cs.installTrustFn = func() error { return nil }
	cs.uninstallTrustFn = func() error { return nil }
	cs.installNSSFn = func(bool) error { return nil }
	cs.refreshNSSFn = func() error { return nil }
	cs.uninstallNSSFn = func() error { return nil }
	cs.systemTrustAvailableFn = func() bool { return true }
	cs.caTrustedBySystemFn = func() bool { return false }
	cs.listTrustedCAsFn = func() ([]*x509.Certificate, error) { return nil, nil }
	cs.removeTrustedCAsFn = func([]string) error { return nil }
	// Never reach the real trust store from a test: it runs as root after a password prompt.
	cs.replaceTrustFn = func(*x509.Certificate, string) error { return nil }
	return cs
}

// newTestCert returns a self-signed certificate with the given subject.
func newTestCert(t *testing.T, commonName, org string, isCA bool) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{org}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}
