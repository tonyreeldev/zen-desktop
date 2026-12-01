package certstore

import "testing"

func TestContainsSHA1Hash(t *testing.T) {
	t.Parallel()

	// Trimmed output of security find-certificate -a -Z with two Zen CAs installed.
	const twoCAs = `SHA-256 hash: F8CF1D44F4E5A4208D0AC04ABC3380AFD66A0AF38576F65CDBD31DE50B031FA3
SHA-1 hash: 0A1B2C3D4E5F60718293A4B5C6D7E8F901234567
keychain: "/Library/Keychains/System.keychain"
version: 512
class: 0x80001000
attributes:
    "alis"<blob>="Zen Personal CA"
    "labl"<blob>="Zen Personal CA"
SHA-256 hash: 1111111111111111111111111111111111111111111111111111111111111111
SHA-1 hash: 89ABCDEF0123456789ABCDEF0123456789ABCDEF
keychain: "/Library/Keychains/System.keychain"
`

	tests := []struct {
		name   string
		output string
		hash   string
		want   bool
	}{
		{name: "first certificate", output: twoCAs, hash: "0A1B2C3D4E5F60718293A4B5C6D7E8F901234567", want: true},
		{name: "second certificate", output: twoCAs, hash: "89ABCDEF0123456789ABCDEF0123456789ABCDEF", want: true},
		{name: "lowercase hash", output: twoCAs, hash: "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567", want: true},
		{name: "other certificate", output: twoCAs, hash: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", want: false},
		{name: "sha-256 prefix is not a match", output: twoCAs, hash: "F8CF1D44F4E5A4208D0AC04ABC3380AFD66A0AF38576F65CDBD31DE50B031FA3", want: false},
		{name: "empty output", output: "", hash: "0A1B2C3D4E5F60718293A4B5C6D7E8F901234567", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := containsSHA1Hash([]byte(tt.output), tt.hash); got != tt.want {
				t.Errorf("containsSHA1Hash(%q) = %v, want %v", tt.hash, got, tt.want)
			}
		})
	}
}
