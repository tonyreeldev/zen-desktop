package sysproxy

import (
	"slices"
	"testing"
)

func TestPACCleanupPrefsCommands(t *testing.T) {
	t.Parallel()

	got, err := PACCleanupPrefsCommands([]string{"4D0A9A78-25D9-4BB7-9E84-61F52F24F129"})
	if err != nil {
		t.Fatalf("PACCleanupPrefsCommands: %v", err)
	}
	want := []string{
		"get /NetworkServices/4D0A9A78-25D9-4BB7-9E84-61F52F24F129/Proxies",
		"d.remove ProxyAutoConfigURLString",
		"d.add ProxyAutoConfigEnable # 0",
		"set /NetworkServices/4D0A9A78-25D9-4BB7-9E84-61F52F24F129/Proxies",
		"commit",
		"apply",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}

	if got, err := PACCleanupPrefsCommands(nil); err != nil || got != nil {
		t.Errorf("no services: got %q, %v; want nil, nil", got, err)
	}
}

func TestPACCleanupPrefsCommandsRejectsUnexpectedIDs(t *testing.T) {
	t.Parallel()

	for _, id := range []string{"", "a/b", "x\nquit", "id; rm", "../Sets"} {
		if _, err := PACCleanupPrefsCommands([]string{id}); err == nil {
			t.Errorf("ID %q was accepted", id)
		}
	}
}

func TestLeftoverPACServicesReadsWithoutAuthorization(t *testing.T) {
	t.Parallel()

	if _, err := LeftoverPACServices(); err != nil {
		t.Fatalf("LeftoverPACServices: %v", err)
	}
}
