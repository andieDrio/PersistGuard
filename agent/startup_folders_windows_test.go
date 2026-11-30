package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestStartupFolderInventoryUsesHarmlessDirectoryFixture(t *testing.T) {
	dir := t.TempDir()
	for name, contents := range map[string]string{"fixture.EXE": "abc", "desktop.ini": "metadata"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "café fixture.lnk"), shellLinkFixture(`C:\Missing fixture\agent.exe`, "--stored", `C:\Missing fixture`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	location := startupFolderLocation{Scope: "current_user", FolderPath: dir, UserSID: "S-1-5-21-123"}
	entries, coverage := readStartupFolder(context.Background(), location, newExecutableHasher(), newShortcutReader())
	if coverage.Status != "collected" || len(entries) != 2 {
		t.Fatalf("unexpected folder collection: %d entries, %+v", len(entries), coverage)
	}
	if entries[0].FileType != ".lnk" || entries[0].ExecutableSHA256 != "" || entries[0].UserSID != location.UserSID {
		t.Fatalf("shortcut evidence was changed or resolved: %+v", entries[0])
	}
	if entries[0].Shortcut == nil || entries[0].Shortcut.Status != "parsed" || entries[0].Shortcut.TargetPath != `C:\Missing fixture\agent.exe` {
		t.Fatal("stored target was not collected without target access")
	}
	if entries[1].FileType != ".exe" || entries[1].ExecutableSHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("executable evidence missing: %+v", entries[1])
	}
	location.FolderPath = filepath.Join(dir, "missing")
	entries, coverage = readStartupFolder(context.Background(), location, newExecutableHasher(), newShortcutReader())
	if len(entries) != 0 || coverage.Status != "absent" {
		t.Fatalf("missing folder: %+v", coverage)
	}
	location.FolderPath = `\\example.invalid\share\Startup`
	_, coverage = readStartupFolder(context.Background(), location, newExecutableHasher(), newShortcutReader())
	if coverage.Status != "error" || coverage.Error == "" {
		t.Fatal("network folder was accepted")
	}
}

func TestShortcutReadLimitsAndMalformedFilesPreserveInventory(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "broken.lnk")
	if err := os.WriteFile(bad, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	entries, coverage := readStartupFolder(context.Background(), startupFolderLocation{Scope: "common", FolderPath: dir}, newExecutableHasher(), newShortcutReader())
	if len(entries) != 1 || entries[0].Path != bad || entries[0].Shortcut.Status != "error" || coverage.Status != "partial" || len(coverage.Issues) != 1 {
		t.Fatalf("malformed shortcut was hidden or appeared clean: %+v, %+v", entries, coverage)
	}
	reader := newShortcutReader()
	reader.remaining = 1
	if result := reader.read(context.Background(), bad); result.Error != "shortcut_budget_exhausted" {
		t.Fatalf("byte budget ignored: %+v", result)
	}
	reader = newShortcutReader()
	reader.files = 256
	if result := reader.read(context.Background(), bad); result.Error != "shortcut_budget_exhausted" {
		t.Fatalf("file budget ignored: %+v", result)
	}
	large, err := os.Create(filepath.Join(dir, "large.lnk"))
	if err != nil {
		t.Fatal(err)
	}
	if err := large.Truncate(maxShortcutBytes + 1); err != nil {
		large.Close()
		t.Fatal(err)
	}
	large.Close()
	if result := newShortcutReader().read(context.Background(), large.Name()); result.Error != "shortcut_too_large" {
		t.Fatalf("oversized shortcut was read: %+v", result)
	}
	if result := newShortcutReader().read(context.Background(), `\\example.invalid\share\fixture.lnk`); result.Status != "error" {
		t.Fatal("network shortcut file was opened")
	}
}

func TestShortcutParserReadsWindowsGeneratedFixtureWithoutTargetAccess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ordinary test fixture.lnk")
	target := filepath.Join(dir, "fixture.exe")
	if err := os.WriteFile(target, []byte("inert fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	// COM is used only to create an interoperability fixture outside Startup.
	// Remove the inert target before collection to prove it need not be accessed.
	script := `$shell = New-Object -ComObject WScript.Shell; $link = $shell.CreateShortcut($env:PERSISTGUARD_SHORTCUT_FIXTURE); $link.TargetPath = $env:PERSISTGUARD_SHORTCUT_TARGET; $link.Arguments = '--fixture-only'; $link.WorkingDirectory = [IO.Path]::GetDirectoryName($env:PERSISTGUARD_SHORTCUT_TARGET); $link.Save(); Write-Output $link.TargetPath`
	command := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	command.Env = append(os.Environ(), "PERSISTGUARD_SHORTCUT_FIXTURE="+path, "PERSISTGUARD_SHORTCUT_TARGET="+target)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("create Windows fixture: %v: %s", err, output)
	}
	storedTarget := strings.TrimSpace(string(output))
	if storedTarget == "" {
		t.Fatal("Windows Shell Link fixture did not report its stored target")
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	result := newShortcutReader().read(context.Background(), path)
	if result.Status != "parsed" || result.TargetPath != storedTarget || result.Arguments != "--fixture-only" || result.WorkingDirectory != dir {
		t.Fatalf("Windows-generated stored fields were not preserved: %+v", result)
	}
}

func TestStartupFolderRejectsJunctionsWithoutFollowingThem(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	link := filepath.Join(dir, "linked")
	if output, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target).CombinedOutput(); err != nil {
		t.Fatalf("create fixture junction: %v: %s", err, output)
	}
	t.Cleanup(func() {
		if err := os.Remove(link); err != nil {
			t.Error(err)
		}
	})
	entries, coverage := readStartupFolder(context.Background(), startupFolderLocation{Scope: "common", FolderPath: dir}, newExecutableHasher(), newShortcutReader())
	if len(entries) != 0 || coverage.Status != "partial" || len(coverage.Issues) != 1 {
		t.Fatalf("junction was not reported as a gap: %+v", coverage)
	}
	_, coverage = readStartupFolder(context.Background(), startupFolderLocation{Scope: "common", FolderPath: link}, newExecutableHasher(), newShortcutReader())
	if coverage.Status != "error" {
		t.Fatalf("junction root was followed: %+v", coverage)
	}
}

func TestFullWindowsScanIncludesStartupFoldersOnlyForFullScope(t *testing.T) {
	var output bytes.Buffer
	if err := writeWindowsScan(context.Background(), "", &output); err != nil {
		t.Fatal(err)
	}
	var report combinedInventory
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	result, ok := report.Collectors["startup_folders"]
	if !ok || len(report.Collectors) != 4 || len(result.Report) == 0 {
		t.Fatal("full scan omitted Startup Folders")
	}
	var folders startupFolderInventory
	if err := json.Unmarshal(result.Report, &folders); err != nil {
		t.Fatal(err)
	}
	if len(folders.Coverage) != 2 || folders.Coverage[0].Scope != "common" || folders.Coverage[1].Scope != "current_user" || folders.Coverage[1].UserSID == "" {
		t.Fatal("known-folder scope or user identity missing")
	}
	output.Reset()
	if err := writeWindowsScan(context.Background(), "registry", &output); err != nil {
		t.Fatal(err)
	}
	// Unmarshal into a fresh map because encoding/json retains preexisting keys.
	var targeted combinedInventory
	if err := json.Unmarshal(output.Bytes(), &targeted); err != nil {
		t.Fatal(err)
	}
	if len(targeted.Collectors) != 1 || targeted.Collectors["registry"].Status == "" {
		t.Fatal("targeted scan scope expanded")
	}
}

func TestStartupFolderEntryLimitReportsPartialAndCancellationStopsOutput(t *testing.T) {
	dir := t.TempDir()
	for index := 0; index <= maxStartupFolderEntries; index++ {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(index)+".lnk"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	entries, coverage := readStartupFolder(context.Background(), startupFolderLocation{Scope: "common", FolderPath: dir}, newExecutableHasher(), newShortcutReader())
	if len(entries) != maxStartupFolderEntries || coverage.Status != "partial" || coverage.Error != "entry_limit" {
		t.Fatalf("truncated inventory appeared complete: %d entries, %+v", len(entries), coverage)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var output bytes.Buffer
	if err := writeStartupFoldersInventory(ctx, &output); err != context.Canceled || output.Len() != 0 {
		t.Fatalf("canceled collection wrote output or lost cancellation: %v", err)
	}
}

func TestStartupFolderNetworkShortcutPreservesEvidenceAndCollectionGap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "network fixture.lnk")
	if err := os.WriteFile(path, shellLinkNetworkFixture(true, true), 0600); err != nil {
		t.Fatal(err)
	}
	entries, coverage := readStartupFolder(context.Background(), startupFolderLocation{Scope: "common", FolderPath: dir}, newExecutableHasher(), newShortcutReader())
	if len(entries) != 1 || coverage.Status != "partial" || len(coverage.Issues) != 1 || coverage.Issues[0].Code != "unresolved_network_target" {
		t.Fatalf("network shortcut collection appeared complete or lost its path: %+v, %+v", entries, coverage)
	}
	if entries[0].Path != path || entries[0].ExecutableSHA256 != "" || entries[0].Shortcut == nil ||
		entries[0].Shortcut.Status != "unsupported" || entries[0].Shortcut.NetworkShare != `\\files.example.invalid\café` {
		t.Fatalf("network target evidence was changed or hashed: %+v", entries[0])
	}
}
