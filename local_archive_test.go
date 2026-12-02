package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalArchiveWorkflowWrites(t *testing.T) {
	rh := newRouteHandler(t)
	rh.Handle("GET", "/api/workflows/7/", jsonHandler(t, 200, map[string]any{
		"triggers": []any{}, "actions": []any{map[string]any{"type": 4, "webhook": map[string]any{"headers": map[string]string{"Authorization": "test-secret"}}}},
	}))
	rh.Handle("GET", "/api/workflows/8/", jsonHandler(t, 200, map[string]any{
		"triggers": []any{}, "actions": []any{map[string]any{
			"id": 4, "type": 1, "assign_tags": []int{9}, "ai_create_missing": false, "assign_view_users": []int{}, "webhook": nil,
		}},
	}))
	rh.Handle("PATCH", "/api/workflows/8/", jsonHandler(t, 200, map[string]any{"id": 8}))
	client := testClientAndServer(t, rh)
	client.localArchive = true
	srv := NewServer(client, nil)
	for _, tool := range []string{"workflow_run", "workflow_action_update", "document_email", "document_get"} {
		if srv.GetTool(tool) != nil {
			t.Fatalf("local archive exposed %s", tool)
		}
	}
	for _, tc := range []struct {
		action map[string]any
		want   string
	}{
		{map[string]any{"type": "webhook", "webhook": map[string]any{"url": "https://example.test", "include_document": true}}, "only assignment"},
		{map[string]any{"type": "assignment", "assign_owner": 4}, "disallows workflow action field assign_owner"},
		{map[string]any{"type": "assignment", "assign_view_groups": []any{4}}, "disallows workflow action field assign_view_groups"},
	} {
		assertErrorContains(t, callThroughMiddleware(t, client, "workflow_create", map[string]any{
			"name": "w", "triggers": []any{map[string]any{"type": 2}}, "actions": []any{tc.action},
		}), tc.want)
	}
	assertErrorContains(t, callThroughMiddleware(t, client, "workflow_update", map[string]any{
		"id": 7, "enabled": true,
	}), "stored workflow: local archive allows only assignment")
	read := callThroughMiddleware(t, client, "workflow_get", map[string]any{"id": 7})
	assertNotError(t, read)
	output, err := json.Marshal(read)
	if err != nil || strings.Contains(string(output), "test-secret") {
		t.Fatal("workflow_get exposed webhook credentials")
	}
	assertNotError(t, callThroughMiddleware(t, client, "workflow_update", map[string]any{
		"id": 8, "actions": []any{map[string]any{"id": 4, "type": 1, "assign_custom_fields": []any{3}}},
	}))
}

func TestLocalArchiveUploadChecksEnabledWorkflowPages(t *testing.T) {
	file := filepath.Join(t.TempDir(), "example.txt")
	if err := os.WriteFile(file, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		action map[string]any
		want   string
	}{
		{"webhook", map[string]any{"type": 4}, "allows only assignment"},
		{"permission grant", map[string]any{"type": 1, "assign_view_users": []int{3}}, "disallows workflow action field assign_view_users"},
		{"local metadata", map[string]any{"type": 1, "assign_tags": []int{3}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rh := newRouteHandler(t)
			rh.Handle("GET", "/api/workflows/", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("enabled") != "true" {
					t.Error("upload must check enabled workflows")
				}
				switch r.URL.Query().Get("page") {
				case "1":
					jsonHandler(t, 200, map[string]any{
						"next": "/api/workflows/?page=2",
						"results": []any{
							map[string]any{"id": 8, "triggers": []any{map[string]any{"type": 5}}, "actions": []any{map[string]any{"type": 4}}},
							map[string]any{"id": 9, "triggers": []any{map[string]any{"type": 1, "sources": []int{1}}}, "actions": []any{map[string]any{"type": 1, "assign_owner": 4}}},
						},
					})(w, r)
				case "2":
					jsonHandler(t, 200, map[string]any{
						"next": nil,
						"results": []any{map[string]any{
							"id": 10, "triggers": []any{map[string]any{"type": 2}}, "actions": []any{tc.action},
						}},
					})(w, r)
				default:
					t.Errorf("unexpected workflow page %s", r.URL.RawQuery)
					w.WriteHeader(400)
				}
			})
			if tc.want == "" {
				rh.Handle("POST", "/api/documents/post_document/", jsonHandler(t, 200, "ad63e6ad-b4e0-493e-8c72-541be648732a"))
			}
			client := testClientAndServer(t, rh)
			client.localArchive = true
			result := callThroughMiddleware(t, client, "document_upload", map[string]any{"file_path": file})
			if tc.want == "" {
				assertNotError(t, result)
			} else {
				assertErrorContains(t, result, "blocked by automatic workflow 10: local archive "+tc.want)
			}
		})
	}
}
