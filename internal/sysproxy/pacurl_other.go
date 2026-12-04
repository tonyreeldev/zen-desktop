//go:build !darwin

package sysproxy

// LeftoverPACServices returns nothing outside macOS: the leftover PAC URL is a limitation of
// macOS networksetup.
func LeftoverPACServices() ([]string, error) {
	return nil, nil
}

// PACCleanupPrefsCommands returns nothing outside macOS.
func PACCleanupPrefsCommands([]string) ([]string, error) {
	return nil, nil
}
