// autostart_darwin.go provides autostart capabilities for macOS.
// To add the app to autostart, it creates a launchd daemon definition under ~/Library/LaunchAgents.
//
// References:
// - https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html
// - man launchd.plist

package autostart

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

const (
	reverseDNSAppName = "net.zenprivacy.zen"
	// plistTemplate is a template for defining a launchd daemon.
	plistTemplate = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
	<dict>
		<key>Label</key>
		<string>{{.ReverseDNSAppName}}</string>
		<key>AssociatedBundleIdentifiers</key>
		<array>
			<string>{{.ReverseDNSAppName}}</string>
		</array>
		<key>Program</key>
		<string>{{.Program}}</string>
		<key>ProgramArguments</key>
		<array>
			<string>{{.Program}}</string>
			<string>--start</string>
			<string>--hidden</string>
		</array>
		<key>RunAtLoad</key>
		<true/>
		<key>AbandonProcessGroup</key>
		<true/>
		<key>ProcessType</key>
		<string>Interactive</string>
	</dict>
</plist>`
)

type plistTemplateParameters struct {
	Program           string
	ReverseDNSAppName string
}

func (m Manager) IsEnabled() (enabled bool, err error) {
	defer func() {
		if err != nil {
			log.Printf("error checking registry key: %s", err)
		}
	}()

	plistPath, err := getPath()
	if err != nil {
		return false, fmt.Errorf("get launch plist path: %w", err)
	}

	_, err = os.Stat(plistPath)
	return err == nil, nil
}

func (m Manager) Enable() (err error) {
	defer func() {
		if err != nil {
			log.Printf("error enabling autostart: %s", err)
		}
	}()

	if enabled, err := m.IsEnabled(); err != nil {
		return fmt.Errorf("check enabled: %w", err)
	} else if enabled {
		return nil
	}

	execPath, err := getExecPath()
	if err != nil {
		return fmt.Errorf("get exec path: %w", err)
	}

	launchDir, err := getLaunchDir()
	if err != nil {
		return fmt.Errorf("get launch dir: %w", err)
	}
	plistPath, err := getPath()
	if err != nil {
		return fmt.Errorf("get launch plist path: %w", err)
	}

	if err := os.MkdirAll(launchDir, 0755); err != nil {
		return fmt.Errorf("create launch dir: %w", err)
	}
	f, err := os.Create(plistPath)
	if err != nil {
		return fmt.Errorf("create plist file: %w", err)
	}
	defer f.Close()

	t := template.Must(template.New("plist").Parse(plistTemplate))

	if err := t.Execute(f, plistTemplateParameters{
		ReverseDNSAppName: reverseDNSAppName,
		Program:           execPath,
	}); err != nil {
		return fmt.Errorf("execute template: %w", err)
	}

	return nil
}

func (m Manager) Disable() (err error) {
	defer func() {
		if err != nil {
			log.Printf("error disabling autostart: %s", err)
		}
	}()

	if enabled, err := m.IsEnabled(); err != nil {
		return fmt.Errorf("check enabled: %w", err)
	} else if !enabled {
		return nil
	}

	plistPath, err := getPath()
	if err != nil {
		return fmt.Errorf("get launch plist path: %w", err)
	}
	if err := os.Remove(plistPath); err != nil {
		return fmt.Errorf("remove plist: %w", err)
	}

	return nil
}

// StartEntryHidden makes an existing autostart entry open Zen with its window
// hidden. Entries created by earlier builds lack the flag, and Enable leaves an
// existing entry alone. The new entry takes effect on the next login.
func StartEntryHidden() error {
	plistPath, err := getPath()
	if err != nil {
		return fmt.Errorf("get launch plist path: %w", err)
	}
	data, err := os.ReadFile(plistPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read plist: %w", err)
	}

	const startArg, hiddenArg = "<string>--start</string>", "<string>--hidden</string>"
	plist := string(data)
	if strings.Contains(plist, hiddenArg) || !strings.Contains(plist, startArg) {
		return nil
	}
	plist = strings.Replace(plist, startArg, startArg+"\n\t\t\t"+hiddenArg, 1)
	if err := os.WriteFile(plistPath, []byte(plist), 0644); err != nil { // #nosec G306 -- launch agents are world-readable
		return fmt.Errorf("write plist: %w", err)
	}
	return nil
}

func getPath() (string, error) {
	launchDir, err := getLaunchDir()
	if err != nil {
		return "", fmt.Errorf("get launch dir: %w", err)
	}

	return filepath.Join(launchDir, reverseDNSAppName+".plist"), nil
}

func getLaunchDir() (string, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("get user home dir: %w", err)
	}

	return filepath.Join(homeDir, "Library", "LaunchAgents"), nil
}
