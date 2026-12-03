//go:build !darwin

package sysproxy

// ClearLeftoverPACURLs is a no-op outside macOS: the leftover PAC URL is a macOS networksetup limitation.
func ClearLeftoverPACURLs() (int, error) {
	return 0, nil
}
