package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const maxStartupFolderEntries = 4096

type startupFolderLocation struct {
	Scope      string `json:"scope"`
	FolderPath string `json:"folder_path"`
	UserSID    string `json:"user_sid,omitempty"`
}

type startupFolderEntry struct {
	startupFolderLocation
	Mechanism        string            `json:"mechanism"`
	Path             string            `json:"path"`
	FileType         string            `json:"file_type"`
	ExecutableSHA256 string            `json:"executable_sha256,omitempty"`
	Shortcut         *shortcutEvidence `json:"shortcut,omitempty"`
}

type startupFolderCoverage struct {
	startupFolderLocation
	Status string               `json:"status"`
	Error  string               `json:"error,omitempty"`
	Issues []startupFolderIssue `json:"issues,omitempty"`
}

type startupFolderIssue struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

type startupFolderInventory struct {
	OSFamily string                  `json:"os_family"`
	Entries  []startupFolderEntry    `json:"entries"`
	Coverage []startupFolderCoverage `json:"coverage"`
}

type shortcutReader struct {
	remaining int64
	files     int
	deadline  time.Time
}

func newShortcutReader() *shortcutReader {
	return &shortcutReader{remaining: 8 * maxShortcutBytes, deadline: time.Now().Add(10 * time.Second)}
}

func (reader *shortcutReader) read(ctx context.Context, path string) shortcutEvidence {
	failure := func(code string) shortcutEvidence { return shortcutEvidence{Status: "error", Error: code} }
	if ctx.Err() != nil || time.Now().After(reader.deadline) || reader.files >= 256 || reader.remaining <= 0 {
		return failure("shortcut_budget_exhausted")
	}
	reader.files++
	file, err := openLocalInventoryPath(path, false)
	if err != nil {
		return failure("shortcut_read_failed")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return failure("shortcut_read_failed")
	}
	if info.Size() > maxShortcutBytes {
		return failure("shortcut_too_large")
	}
	if info.Size() > reader.remaining {
		return failure("shortcut_budget_exhausted")
	}
	data := make([]byte, info.Size())
	for position := 0; position < len(data); {
		if ctx.Err() != nil || time.Now().After(reader.deadline) {
			return failure("shortcut_budget_exhausted")
		}
		size := min(64*1024, len(data)-position)
		n, err := io.ReadFull(file, data[position:position+size])
		reader.remaining -= int64(n)
		if err != nil {
			return failure("shortcut_read_failed")
		}
		position += n
	}
	return parseShellLink(data)
}

func startupFolderError(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND),
		errors.Is(err, windows.STATUS_OBJECT_PATH_NOT_FOUND):
		return "not_found"
	case errors.Is(err, os.ErrPermission), errors.Is(err, windows.STATUS_ACCESS_DENIED):
		return "access_denied"
	default:
		return "unavailable_local_folder"
	}
}

func readStartupFolder(ctx context.Context, location startupFolderLocation, hasher *executableHasher, shortcuts *shortcutReader) ([]startupFolderEntry, startupFolderCoverage) {
	coverage := startupFolderCoverage{startupFolderLocation: location, Status: "collected"}
	entries := []startupFolderEntry{}
	folder, err := openLocalInventoryPath(location.FolderPath, true)
	if err != nil {
		coverage.Error = startupFolderError(err)
		coverage.Status = "error"
		if coverage.Error == "not_found" {
			coverage.Status, coverage.Error = "absent", ""
		}
		return entries, coverage
	}
	defer folder.Close()
	// Bound output and memory. Do not recurse into directories or resolve links.
	files, err := folder.Readdir(maxStartupFolderEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		coverage.Status, coverage.Error = "partial", startupFolderError(err)
	}
	if len(files) > maxStartupFolderEntries {
		files = files[:maxStartupFolderEntries]
		coverage.Status, coverage.Error = "partial", "entry_limit"
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
	for _, file := range files {
		if ctx.Err() != nil {
			coverage.Status, coverage.Error = "partial", "canceled"
			break
		}
		if file.Mode()&os.ModeIrregular != 0 || file.Mode()&os.ModeSymlink != 0 {
			coverage.Status = "partial"
			coverage.Issues = append(coverage.Issues, startupFolderIssue{file.Name(), "reparse_point_skipped"})
			continue
		}
		if file.IsDir() || strings.EqualFold(file.Name(), "desktop.ini") {
			continue
		}
		entry := startupFolderEntry{startupFolderLocation: location, Mechanism: "startup_folder",
			Path: filepath.Join(location.FolderPath, file.Name()), FileType: strings.ToLower(filepath.Ext(file.Name()))}
		entry.ExecutableSHA256 = hasher.hashExecutable(ctx, entry.Path)
		if entry.FileType == ".lnk" {
			parsed := shortcuts.read(ctx, entry.Path)
			entry.Shortcut = &parsed
			if parsed.Status != "parsed" {
				coverage.Status = "partial"
				coverage.Issues = append(coverage.Issues, startupFolderIssue{file.Name(), parsed.Error})
			}
		}
		entries = append(entries, entry)
	}
	return entries, coverage
}

func writeStartupFoldersInventory(ctx context.Context, output io.Writer) error {
	report := startupFolderInventory{OSFamily: "windows", Entries: []startupFolderEntry{}, Coverage: []startupFolderCoverage{}}
	user, userErr := windows.GetCurrentProcessToken().GetTokenUser()
	hasher := newExecutableHasher()
	shortcuts := newShortcutReader()
	for _, item := range []struct {
		scope string
		id    *windows.KNOWNFOLDERID
	}{{"common", windows.FOLDERID_CommonStartup}, {"current_user", windows.FOLDERID_Startup}} {
		if err := ctx.Err(); err != nil {
			return err
		}
		location := startupFolderLocation{Scope: item.scope}
		if item.scope == "current_user" && userErr == nil {
			location.UserSID = user.User.Sid.String()
		}
		// DONT_VERIFY allows an absent folder to be reported; never use CREATE.
		path, err := windows.KnownFolderPath(item.id, windows.KF_FLAG_DONT_VERIFY)
		location.FolderPath = path
		if err != nil {
			report.Coverage = append(report.Coverage, startupFolderCoverage{startupFolderLocation: location,
				Status: "error", Error: "known_folder_unavailable"})
			continue
		}
		entries, coverage := readStartupFolder(ctx, location, hasher, shortcuts)
		report.Entries = append(report.Entries, entries...)
		report.Coverage = append(report.Coverage, coverage)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
