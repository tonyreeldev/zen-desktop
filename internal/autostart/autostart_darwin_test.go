package autostart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnableStartsHidden(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	if err := (Manager{}).Enable(); err != nil {
		t.Fatalf("Enable() = %v, want nil", err)
	}

	plist := readEntry(t)
	for _, arg := range []string{"--start", "--hidden"} {
		if got := strings.Count(plist, "<string>"+arg+"</string>"); got != 1 {
			t.Errorf("got %d %s arguments, want 1", got, arg)
		}
	}
}

func TestStartEntryHiddenUpgradesOldEntry(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := (Manager{}).Enable(); err != nil {
		t.Fatalf("Enable() = %v, want nil", err)
	}
	current := readEntry(t)
	old := strings.Replace(current, "\t\t\t<string>--hidden</string>\n", "", 1)
	if old == current {
		t.Fatal("got an entry without --hidden, want one to remove it from")
	}
	writeEntry(t, old)

	// The second run checks that the flag isn't added twice.
	for range 2 {
		if err := StartEntryHidden(); err != nil {
			t.Fatalf("StartEntryHidden() = %v, want nil", err)
		}
		if got := readEntry(t); got != current {
			t.Fatalf("got entry %q, want %q", got, current)
		}
	}
}

func TestStartEntryHiddenLeavesAutostartDisabled(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	if err := StartEntryHidden(); err != nil {
		t.Fatalf("StartEntryHidden() = %v, want nil", err)
	}
	if enabled, err := (Manager{}).IsEnabled(); err != nil || enabled {
		t.Errorf("IsEnabled() = %v, %v, want false, nil", enabled, err)
	}
}

func readEntry(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(entryPath(t))
	if err != nil {
		t.Fatalf("read entry: %v", err)
	}
	return string(data)
}

func writeEntry(t *testing.T, plist string) {
	t.Helper()
	if err := os.WriteFile(entryPath(t), []byte(plist), 0600); err != nil {
		t.Fatalf("write entry: %v", err)
	}
}

func entryPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(os.Getenv("HOME"), "Library", "LaunchAgents", reverseDNSAppName+".plist")
}
