package main

import (
	"encoding/json"
	"testing"
)

func TestFullScanAcceptsOptionalStartupFoldersAndPreservesScope(t *testing.T) {
	collector := func(status string) map[string]any {
		return map[string]any{"status": status, "report": map[string]any{
			"os_family": "windows", "entries": []any{}, "coverage": []any{map[string]string{"status": status}},
		}}
	}
	for _, tc := range []struct {
		name                                        string
		sources                                     []string
		folderStatus, status, wantStatus, wantScope string
	}{
		{"legacy", []string{"registry", "scheduled_tasks", "services"}, "collected", "collected", "completed", "persistence_full_scan"},
		{"extended", []string{"registry", "scheduled_tasks", "services", "startup_folders"}, "collected", "collected", "completed", "persistence_full_scan"},
		{"folder gap", []string{"registry", "scheduled_tasks", "services", "startup_folders"}, "error", "partial", "partial", "persistence_full_scan"},
		{"incorrect aggregate", []string{"registry", "scheduled_tasks", "services", "startup_folders"}, "partial", "collected", "", ""},
		{"missing required", []string{"registry", "services", "startup_folders"}, "collected", "collected", "", ""},
		{"not targeted", []string{"startup_folders"}, "collected", "collected", "", ""},
		{"unknown source", []string{"registry", "scheduled_tasks", "services", "unknown"}, "collected", "collected", "", ""},
		{"registry target", []string{"registry"}, "collected", "collected", "completed", "persistence_registry_scan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			collectors := map[string]any{}
			for _, source := range tc.sources {
				status := "collected"
				if source == "startup_folders" {
					status = tc.folderStatus
				}
				collectors[source] = collector(status)
			}
			payload, err := json.Marshal(map[string]any{"schema_version": 1, "os_family": "windows", "status": tc.status, "collectors": collectors})
			if err != nil {
				t.Fatal(err)
			}
			status, scope := scanResultStatus(payload)
			if status != tc.wantStatus || scope != tc.wantScope {
				t.Fatalf("got (%q, %q); want (%q, %q)", status, scope, tc.wantStatus, tc.wantScope)
			}
		})
	}
}
