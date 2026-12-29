package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIsRelevantLogFile(t *testing.T) {
	allowed := []string{
		"2026.12.20_10-00-00_0.16.2.35392 application.log",
		"2026.12.20_10-00-00_0.16.2.35392 backend.log",
		"2026.12.20_10-00-00_0.16.2.35392 notifications.log",
		"2026.12.20_10-00-00_0.16.2.35392 push-notifications.log",
		"output.log",
		"application_000.log",
	}
	for _, name := range allowed {
		if !isRelevantLogFile(name) {
			t.Errorf("expected %q to be allowed", name)
		}
	}

	denied := []string{
		"2026.12.20_10-00-00_0.16.2.35392 traces.log",
		"2026.12.20_10-00-00_0.16.2.35392 network-messages.log",
		"2026.12.20_10-00-00_0.16.2.35392 errors.log",
		"2026.12.20_10-00-00_0.16.2.35392 inventory.log",
		"screenshot.png",
		"notifications.txt",
	}
	for _, name := range denied {
		if isRelevantLogFile(name) {
			t.Errorf("expected %q to be rejected", name)
		}
	}
}

func TestIsAllowedOrigin(t *testing.T) {
	extra := parseExtraOrigins("https://preview.example.com, invalid://bad, https://user:pass@evil.com, https://path.example.com/sub")

	allowed := []string{
		"https://eft.hanamiki.dev",
		"https://raidledger.hanamiki.dev",
		"http://localhost",
		"http://localhost:5173",
		"http://127.0.0.1",
		"http://127.0.0.1:47621",
		"https://preview.example.com",
	}
	for _, origin := range allowed {
		if !isAllowedOrigin(origin, extra) {
			t.Errorf("expected origin %q to be allowed", origin)
		}
	}

	denied := []string{
		"",
		"https://evil.example.com",
		"http://localhost.evil.com",
		"https://localhost:5173",
		"http://localhost:5173/extra",
		"http://user@localhost:5173",
		"http://localhost:99999",
		"https://path.example.com/sub",
		"https://user:pass@evil.com",
	}
	for _, origin := range denied {
		if isAllowedOrigin(origin, extra) {
			t.Errorf("expected origin %q to be denied", origin)
		}
	}
}

func setupTempLogs(t *testing.T) (string, string) {
	t.Helper()
	rawRoot := t.TempDir()
	root, err := resolveLogsRoot(rawRoot)
	if err != nil {
		t.Fatalf("resolveLogsRoot: %v", err)
	}

	sessionOld := filepath.Join(root, "log_2026.12.19_08-00-00_0.16.2.35392")
	sessionNew := filepath.Join(root, "log_2026.12.20_10-00-00_0.16.2.35392")
	if err := os.MkdirAll(sessionOld, 0o755); err != nil {
		t.Fatalf("mkdir old: %v", err)
	}
	if err := os.MkdirAll(sessionNew, 0o755); err != nil {
		t.Fatalf("mkdir new: %v", err)
	}

	oldFile := filepath.Join(sessionOld, "2026.12.19_08-00-00_0.16.2.35392 application.log")
	newFile := filepath.Join(sessionNew, "2026.12.20_10-00-00_0.16.2.35392 notifications.log")
	ignoredFile := filepath.Join(sessionNew, "2026.12.20_10-00-00_0.16.2.35392 traces.log")

	if err := os.WriteFile(oldFile, []byte("old-log-line\n"), 0o644); err != nil {
		t.Fatalf("write old: %v", err)
	}
	if err := os.WriteFile(newFile, []byte("abcdef123456\n"), 0o644); err != nil {
		t.Fatalf("write new: %v", err)
	}
	if err := os.WriteFile(ignoredFile, []byte("ignored\n"), 0o644); err != nil {
		t.Fatalf("write ignored: %v", err)
	}

	oldTime := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	newTime := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	_ = os.Chtimes(oldFile, oldTime, oldTime)
	_ = os.Chtimes(newFile, newTime, newTime)

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "notifications.log")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	return root, outsideFile
}

func TestResolveSafeLogPath(t *testing.T) {
	root, outsideFile := setupTempLogs(t)

	good := "log_2026.12.20_10-00-00_0.16.2.35392/2026.12.20_10-00-00_0.16.2.35392 notifications.log"
	if _, _, err := resolveSafeLogPath(root, good); err != nil {
		t.Fatalf("expected valid path to succeed, got %v", err)
	}

	badPaths := []string{
		"",
		"../notifications.log",
		"log_2026.12.20_10-00-00_0.16.2.35392/../../notifications.log",
		"/etc/passwd",
		`C:\Windows\notifications.log`,
		`log_a\notifications.log`,
		"log_2026.12.20_10-00-00_0.16.2.35392/2026.12.20_10-00-00_0.16.2.35392 traces.log",
		"notifications.log\x00.png",
	}
	for _, p := range badPaths {
		if _, _, err := resolveSafeLogPath(root, p); err == nil {
			t.Errorf("expected path %q to be rejected", p)
		}
	}

	linkPath := filepath.Join(root, "escape notifications.log")
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, _, err := resolveSafeLogPath(root, "escape notifications.log"); err == nil {
		t.Fatalf("expected symlink escaping logsRoot to be rejected")
	}
}

func TestHandlersEndToEnd(t *testing.T) {
	root, _ := setupTempLogs(t)
	token := "0123456789abcdef0123456789abcdef"
	handler := newHandler(config{
		logsRoot:     root,
		logsDirName:  filepath.Base(root),
		port:         defaultPort,
		token:        token,
		extraOrigins: map[string]struct{}{},
		maxFiles:     defaultMaxFiles,
	})

	// OPTIONS PNA preflight allowed for primary and legacy origins
	for _, allowedOrigin := range []string{"https://eft.hanamiki.dev", "https://raidledger.hanamiki.dev"} {
		req := httptest.NewRequest(http.MethodOptions, "/api/v1/logs", nil)
		req.Header.Set("Origin", allowedOrigin)
		req.Header.Set("Access-Control-Request-Private-Network", "true")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected 204 preflight for %s, got %d", allowedOrigin, rec.Code)
		}
		if rec.Header().Get("Access-Control-Allow-Private-Network") != "true" {
			t.Fatalf("expected PNA allow header for %s", allowedOrigin)
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != allowedOrigin {
			t.Fatalf("unexpected ACAO header for %s: %q", allowedOrigin, rec.Header().Get("Access-Control-Allow-Origin"))
		}
	}

	// Disallowed origin rejected with 403
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set(tokenHeaderName, token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin, got %d", rec.Code)
	}

	// POST rejected with 405
	req = httptest.NewRequest(http.MethodPost, "/api/v1/health", nil)
	req.Header.Set(tokenHeaderName, token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST, got %d", rec.Code)
	}

	// Missing/wrong token rejected with 401
	req = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Header.Set(tokenHeaderName, "wrong")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong token, got %d", rec.Code)
	}

	// Health endpoint does not leak full logsRoot path
	req = httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Header.Set(tokenHeaderName, token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 health, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), root) {
		t.Fatalf("health response leaked full root path: %s", rec.Body.String())
	}

	// Logs endpoint filters irrelevant channels and sorts newest-first
	req = httptest.NewRequest(http.MethodGet, "/api/v1/logs", nil)
	req.Header.Set(tokenHeaderName, token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 logs, got %d", rec.Code)
	}
	var list logsListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("unmarshal logs: %v", err)
	}
	if len(list.Files) != 2 {
		t.Fatalf("expected 2 relevant log files, got %d: %+v", len(list.Files), list.Files)
	}
	if !strings.Contains(list.Files[0].Path, "notifications.log") {
		t.Fatalf("expected newest notifications.log first, got %q", list.Files[0].Path)
	}

	// File endpoint full read
	target := list.Files[0].Path
	req = httptest.NewRequest(http.MethodGet, "/api/v1/logs/file?path="+strings.ReplaceAll(target, " ", "%20"), nil)
	req.Header.Set(tokenHeaderName, token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 file read, got %d", rec.Code)
	}
	bodyBytes, _ := io.ReadAll(rec.Body)
	if string(bodyBytes) != "abcdef123456\n" {
		t.Fatalf("unexpected file body: %q", string(bodyBytes))
	}

	// File endpoint offset read
	req = httptest.NewRequest(http.MethodGet, "/api/v1/logs/file?path="+strings.ReplaceAll(target, " ", "%20")+"&offset=6", nil)
	req.Header.Set(tokenHeaderName, token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 offset read, got %d", rec.Code)
	}
	if rec.Body.String() != "123456\n" {
		t.Fatalf("unexpected offset body: %q", rec.Body.String())
	}

	// Offset past EOF returns empty 200
	req = httptest.NewRequest(http.MethodGet, "/api/v1/logs/file?path="+strings.ReplaceAll(target, " ", "%20")+"&offset=999", nil)
	req.Header.Set(tokenHeaderName, token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("expected empty 200 past EOF, got %d (%q)", rec.Code, rec.Body.String())
	}

	// Logs limit query parameter truncates and reports metadata accurately
	req = httptest.NewRequest(http.MethodGet, "/api/v1/logs?limit=1", nil)
	req.Header.Set(tokenHeaderName, token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 logs?limit=1, got %d", rec.Code)
	}
	var limited logsListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &limited); err != nil {
		t.Fatalf("unmarshal limited logs: %v", err)
	}
	if len(limited.Files) != 1 || limited.TotalRelevant != 2 || !limited.Truncated || limited.MaxFiles != 1 {
		t.Fatalf("unexpected limited logs metadata: %+v", limited)
	}

	// Invalid limit falls back to default config maxFiles (5000) without truncating 2 files
	req = httptest.NewRequest(http.MethodGet, "/api/v1/logs?limit=invalid", nil)
	req.Header.Set(tokenHeaderName, token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var fallbackList logsListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &fallbackList); err != nil {
		t.Fatalf("unmarshal fallback logs: %v", err)
	}
	if len(fallbackList.Files) != 2 || fallbackList.TotalRelevant != 2 || fallbackList.Truncated || fallbackList.MaxFiles != defaultMaxFiles {
		t.Fatalf("unexpected fallback logs metadata: %+v", fallbackList)
	}
}

func TestListRelevantLogsExceeds500Default(t *testing.T) {
	rawRoot := t.TempDir()
	root, err := resolveLogsRoot(rawRoot)
	if err != nil {
		t.Fatalf("resolveLogsRoot: %v", err)
	}
	for i := 0; i < 650; i++ {
		name := "2026.12.20_10-00-00_" + strings.Repeat("0", 4-len(strconv.Itoa(i))) + strconv.Itoa(i) + " notifications.log"
		if err := os.WriteFile(filepath.Join(root, name), []byte("ok\n"), 0o644); err != nil {
			t.Fatalf("write file %d: %v", i, err)
		}
	}
	files, total, truncated, err := listRelevantLogs(root, defaultMaxFiles)
	if err != nil {
		t.Fatalf("listRelevantLogs: %v", err)
	}
	if len(files) != 650 || total != 650 || truncated {
		t.Fatalf("expected all 650 files with defaultMaxFiles=%d, got len=%d total=%d truncated=%v", defaultMaxFiles, len(files), total, truncated)
	}
}
