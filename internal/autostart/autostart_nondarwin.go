//go:build !darwin

package autostart

// StartEntryHidden does nothing: entries on these platforms have always opened
// Zen with its window hidden.
func StartEntryHidden() error {
	return nil
}
