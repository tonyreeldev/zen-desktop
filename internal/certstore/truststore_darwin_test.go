package certstore

import (
	"bytes"
	"encoding/pem"
	"testing"
)

func TestParsePEMCertificatesReadsEveryCertificate(t *testing.T) {
	t.Parallel()

	first := newTestCert(t, certCommonName, "Zen Test", true)
	second := newTestCert(t, certCommonName, "Zen Test", true)
	var data bytes.Buffer
	for _, block := range []*pem.Block{
		{Type: "CERTIFICATE", Bytes: first.Raw},
		{Type: "PRIVATE KEY", Bytes: []byte("ignored")},
		{Type: "CERTIFICATE", Bytes: second.Raw},
	} {
		if err := pem.Encode(&data, block); err != nil {
			t.Fatalf("encode PEM: %v", err)
		}
	}

	certs, err := parsePEMCertificates(data.Bytes())
	if err != nil {
		t.Fatalf("parsePEMCertificates: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certificates, want 2", len(certs))
	}
	if !certs[0].Equal(first) || !certs[1].Equal(second) {
		t.Errorf("parsePEMCertificates returned other certificates than it was given")
	}
}

func TestParsePEMCertificatesEmptyOutput(t *testing.T) {
	t.Parallel()

	certs, err := parsePEMCertificates(nil)
	if err != nil {
		t.Fatalf("parsePEMCertificates: %v", err)
	}
	if len(certs) != 0 {
		t.Errorf("got %d certificates, want 0", len(certs))
	}
}
