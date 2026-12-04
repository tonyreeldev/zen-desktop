package certstore

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"
)

func TestNeedsRenewal(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		want      bool
	}{
		{"fresh", now, now.Add(caLifetime), false},
		{"outside margin", now.Add(-200 * 24 * time.Hour), now.Add(caRenewMargin + time.Hour), false},
		{"inside margin", now.Add(-340 * 24 * time.Hour), now.Add(caRenewMargin - time.Hour), true},
		{"expired", now.Add(-400 * 24 * time.Hour), now.Add(-time.Hour), true},
		{"legacy 32 years", now.Add(-24 * time.Hour), now.AddDate(32, 0, 0), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cert := &x509.Certificate{NotBefore: tt.notBefore, NotAfter: tt.notAfter}
			if got := needsRenewal(cert, now); got != tt.want {
				t.Errorf("needsRenewal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewCAIsShortLived(t *testing.T) {
	t.Parallel()

	cs := newTestStore(t, &fakeCAStatusManager{})
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if got := cs.cert.NotAfter.Sub(cs.cert.NotBefore); got != caLifetime {
		t.Errorf("CA lifetime = %v, want %v", got, caLifetime)
	}
}

func TestInitRenewsLegacyCA(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	old := writeLegacyCert(t, cs)

	replaced, separate := 0, 0
	var replacedOld *x509.Certificate
	cs.replaceTrustFn = func(oldCert *x509.Certificate, _ string) error {
		replaced++
		replacedOld = oldCert
		return nil
	}
	cs.uninstallTrustFn = func() error { separate++; return nil }
	cs.installTrustFn = func() error { separate++; return nil }
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}

	if replaced != 1 || separate != 0 {
		t.Errorf("trust replaced %d times and changed separately %d times, want one replacement", replaced, separate)
	}
	if replacedOld == nil || replacedOld.SerialNumber.Cmp(old.SerialNumber) != 0 {
		t.Error("the replacement did not remove the old CA")
	}
	if _, err := os.Stat(cs.folderPath + ".new"); !os.IsNotExist(err) {
		t.Errorf("staging folder left behind, stat err: %v", err)
	}
	if !mgr.installed {
		t.Error("CA should be marked installed")
	}
	if cs.cert.SerialNumber.Cmp(old.SerialNumber) == 0 {
		t.Error("CA was not replaced")
	}
	if needsRenewal(cs.cert, time.Now()) {
		t.Error("renewed CA still needs renewal")
	}
}

func TestInitKeepsCAWhenRenewalDeclined(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	old := writeLegacyCert(t, cs)

	cs.replaceTrustFn = func(*x509.Certificate, string) error { return errors.New("user canceled") }
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := cs.loadCA(cs.keyBackend()); err != nil {
		t.Fatalf("the current CA no longer loads: %v", err)
	}
	if !mgr.installed || cs.cert.SerialNumber.Cmp(old.SerialNumber) != 0 {
		t.Error("the current CA should stay in use")
	}
}

// writeLegacyCert replaces the store's CA certificate with one valid for 32 years, as earlier
// versions made, signed by the same key. It returns the new certificate.
func writeLegacyCert(t *testing.T, cs *DiskCertStore) *x509.Certificate {
	t.Helper()

	keyPEM, err := os.ReadFile(cs.keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	block, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	signer := key.(crypto.Signer)

	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: certCommonName},
		NotBefore:             now,
		NotAfter:              now.AddDate(32, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, signer.Public(), signer)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	if err := os.WriteFile(cs.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func TestInitRenewsSeparatelyWithoutReplace(t *testing.T) {
	t.Parallel()

	mgr := &fakeCAStatusManager{}
	cs := newTestStore(t, mgr)
	cs.replaceTrustFn = nil
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	old := writeLegacyCert(t, cs)

	uninstalled, installed := 0, 0
	cs.uninstallTrustFn = func() error { uninstalled++; return nil }
	cs.installTrustFn = func() error { installed++; return nil }
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}

	if uninstalled != 1 || installed != 1 {
		t.Errorf("trust uninstalled %d and installed %d times, want 1 each", uninstalled, installed)
	}
	if cs.cert.SerialNumber.Cmp(old.SerialNumber) == 0 {
		t.Error("CA was not replaced")
	}
}

func TestUninstallCAPassesPrefsCommands(t *testing.T) {
	t.Parallel()

	cs := newTestStore(t, &fakeCAStatusManager{})
	if err := cs.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	var got []string
	cs.uninstallTrustFn = func() error {
		got = cs.uninstallPrefsCommands
		return nil
	}
	if err := cs.UninstallCA("get /x", "commit"); err != nil {
		t.Fatalf("UninstallCA: %v", err)
	}
	if len(got) != 2 || got[0] != "get /x" || got[1] != "commit" {
		t.Errorf("uninstallCATrust saw commands %q", got)
	}
	if cs.uninstallPrefsCommands != nil {
		t.Error("commands were kept after the uninstall")
	}
}
