package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultPort         = 47621
	minPort             = 1024
	maxPort             = 65535
	defaultMaxFiles     = 5000
	maxAllowedFiles     = 20000
	maxWalkDepth        = 6
	maxWalkEntries      = 200000
	maxRelPathLen       = 512
	maxFileReadBytes    = 64 * 1024 * 1024 // 64 MiB per response cap
	tokenHeaderName     = "X-EFT-Bridge-Token"
	defaultProdOrigin   = "https://eft.hanamiki.dev"
	defaultLegacyOrigin = "https://raidledger.hanamiki.dev"
	bridgeModeLogsOnly  = "logs-only"
	maxOriginHeaderLen  = 256
)

var (
	version = "dev"

	relevantLogPattern = regexp.MustCompile(`(?i)(?:^|[\s_-])(?:application|backend|notifications|push-notifications|output)(?:[\s_-].*)?\.log$`)
)

type config struct {
	logsRoot     string
	logsDirName  string
	port         int
	token        string
	extraOrigins map[string]struct{}
	maxFiles     int
}

type logFileEntry struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	MtimeMs int64  `json:"mtimeMs"`
}

type healthResponse struct {
	OK          bool   `json:"ok"`
	Version     string `json:"version"`
	Mode        string `json:"mode"`
	LogsDirName string `json:"logsDirName"`
}

type logsListResponse struct {
	Version       string         `json:"version"`
	Mode          string         `json:"mode"`
	LogsDirName   string         `json:"logsDirName"`
	Files         []logFileEntry `json:"files"`
	TotalRelevant int            `json:"totalRelevant"`
	Truncated     bool           `json:"truncated"`
	MaxFiles      int            `json:"maxFiles"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func isRelevantLogFile(baseName string) bool {
	return relevantLogPattern.MatchString(baseName)
}

func generateRandomToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate pairing token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func parseExtraOrigins(raw string) map[string]struct{} {
	allowed := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		parsed, err := url.Parse(trimmed)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			continue
		}
		if parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			continue
		}
		origin := strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
		allowed[origin] = struct{}{}
	}
	return allowed
}

func isLoopbackOrigin(origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" {
		return false
	}
	if parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "localhost" && host != "127.0.0.1" {
		return false
	}
	portStr := parsed.Port()
	if portStr == "" {
		return true
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= maxPort
}

func isAllowedOrigin(origin string, extra map[string]struct{}) bool {
	if origin == "" || len(origin) > maxOriginHeaderLen {
		return false
	}
	normalized := strings.ToLower(strings.TrimSpace(origin))
	if normalized == defaultProdOrigin || normalized == defaultLegacyOrigin {
		return true
	}
	if isLoopbackOrigin(origin) {
		return true
	}
	if _, ok := extra[normalized]; ok {
		return true
	}
	return false
}

func isWithinDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." {
		return false
	}
	if strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

func resolveLogsRoot(rawPath string) (string, error) {
	cleaned := strings.TrimSpace(rawPath)
	if cleaned == "" {
		return "", errors.New("logs directory path is empty")
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return "", fmt.Errorf("resolve logs directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("access logs directory: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat logs directory: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("logs path is not a directory")
	}
	return resolved, nil
}

func resolveSafeLogPath(logsRoot, relPath string) (string, os.FileInfo, error) {
	if relPath == "" || len(relPath) > maxRelPathLen {
		return "", nil, errors.New("invalid log file path")
	}
	if strings.ContainsRune(relPath, 0) || strings.Contains(relPath, "\\") {
		return "", nil, errors.New("invalid characters in log file path")
	}
	if strings.HasPrefix(relPath, "/") || (len(relPath) >= 2 && relPath[1] == ':') {
		return "", nil, errors.New("log file path must be relative")
	}
	segments := strings.Split(relPath, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", nil, errors.New("unsafe log file path segment")
		}
	}
	baseName := segments[len(segments)-1]
	if !isRelevantLogFile(baseName) {
		return "", nil, errors.New("unsupported log channel")
	}

	candidate := filepath.Join(logsRoot, filepath.FromSlash(relPath))
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", nil, os.ErrNotExist
	}
	if !isWithinDir(logsRoot, resolved) {
		return "", nil, errors.New("path escapes logs directory")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, errors.New("target is not a regular file")
	}
	return resolved, info, nil
}

func listRelevantLogs(logsRoot string, maxFiles int) ([]logFileEntry, int, bool, error) {
	entries := make([]logFileEntry, 0, 64)
	visited := 0
	walkTruncated := false
	var walkErrLimit = errors.New("walk entry limit reached")

	err := filepath.WalkDir(logsRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		visited++
		if visited > maxWalkEntries {
			walkTruncated = true
			return walkErrLimit
		}
		if path == logsRoot {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		rel, relErr := filepath.Rel(logsRoot, path)
		if relErr != nil {
			return nil
		}
		depth := strings.Count(rel, string(os.PathSeparator)) + 1
		if d.IsDir() {
			if depth >= maxWalkDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if !isRelevantLogFile(d.Name()) {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		entries = append(entries, logFileEntry{
			Path:    filepath.ToSlash(rel),
			Size:    info.Size(),
			MtimeMs: info.ModTime().UnixMilli(),
		})
		return nil
	})
	if err != nil && !errors.Is(err, walkErrLimit) {
		return nil, 0, false, err
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].MtimeMs != entries[j].MtimeMs {
			return entries[i].MtimeMs > entries[j].MtimeMs
		}
		return entries[i].Path > entries[j].Path
	})
	totalRelevant := len(entries)
	truncated := walkTruncated
	if len(entries) > maxFiles {
		entries = entries[:maxFiles]
		truncated = true
	}
	return entries, totalRelevant, truncated, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func setCORSHeaders(w http.ResponseWriter, origin string, allowPNA bool) {
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", tokenHeaderName)
	w.Header().Set("Access-Control-Expose-Headers", "X-File-Size, X-File-Mtime-Ms")
	w.Header().Set("Access-Control-Max-Age", "600")
	w.Header().Add("Vary", "Origin")
	w.Header().Add("Vary", "Access-Control-Request-Private-Network")
	if allowPNA {
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
	}
}

func newHandler(cfg config) http.Handler {
	expectedToken := []byte(cfg.token)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		origin := r.Header.Get("Origin")

		if r.Method == http.MethodOptions {
			if !isAllowedOrigin(origin, cfg.extraOrigins) {
				writeJSON(w, http.StatusForbidden, errorResponse{Error: "origin not allowed"})
				return
			}
			allowPNA := strings.EqualFold(r.Header.Get("Access-Control-Request-Private-Network"), "true")
			setCORSHeaders(w, origin, allowPNA)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if origin != "" {
			if !isAllowedOrigin(origin, cfg.extraOrigins) {
				writeJSON(w, http.StatusForbidden, errorResponse{Error: "origin not allowed"})
				return
			}
			allowPNA := strings.EqualFold(r.Header.Get("Access-Control-Request-Private-Network"), "true")
			setCORSHeaders(w, origin, allowPNA)
		}

		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, errorResponse{Error: "method not allowed"})
			return
		}

		providedToken := []byte(strings.TrimSpace(r.Header.Get(tokenHeaderName)))
		if len(expectedToken) == 0 || subtle.ConstantTimeCompare(providedToken, expectedToken) != 1 {
			writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid or missing pairing token"})
			return
		}

		switch r.URL.Path {
		case "/api/v1/health":
			writeJSON(w, http.StatusOK, healthResponse{
				OK:          true,
				Version:     version,
				Mode:        bridgeModeLogsOnly,
				LogsDirName: cfg.logsDirName,
			})
		case "/api/v1/logs":
			effectiveLimit := cfg.maxFiles
			if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
				parsed, parseErr := strconv.Atoi(rawLimit)
				if parseErr == nil && parsed >= 1 {
					if parsed > maxAllowedFiles {
						effectiveLimit = maxAllowedFiles
					} else {
						effectiveLimit = parsed
					}
				}
			}
			files, totalRelevant, truncated, err := listRelevantLogs(cfg.logsRoot, effectiveLimit)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "failed to list logs"})
				return
			}
			writeJSON(w, http.StatusOK, logsListResponse{
				Version:       version,
				Mode:          bridgeModeLogsOnly,
				LogsDirName:   cfg.logsDirName,
				Files:         files,
				TotalRelevant: totalRelevant,
				Truncated:     truncated,
				MaxFiles:      effectiveLimit,
			})
		case "/api/v1/logs/file":
			handleLogFile(w, r, cfg.logsRoot)
		default:
			writeJSON(w, http.StatusNotFound, errorResponse{Error: "not found"})
		}
	})
}

func handleLogFile(w http.ResponseWriter, r *http.Request, logsRoot string) {
	relPath := r.URL.Query().Get("path")
	resolved, info, err := resolveSafeLogPath(logsRoot, relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusNotFound, errorResponse{Error: "log file not found"})
			return
		}
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "invalid log file request"})
		return
	}

	var offset int64
	if rawOffset := strings.TrimSpace(r.URL.Query().Get("offset")); rawOffset != "" {
		parsed, parseErr := strconv.ParseInt(rawOffset, 10, 64)
		if parseErr != nil || parsed < 0 || parsed > maxFileReadBytes {
			writeJSON(w, http.StatusBadRequest, errorResponse{Error: "invalid offset"})
			return
		}
		offset = parsed
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-File-Size", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("X-File-Mtime-Ms", strconv.FormatInt(info.ModTime().UnixMilli(), 10))

	if offset >= info.Size() {
		w.WriteHeader(http.StatusOK)
		return
	}

	file, err := os.Open(resolved)
	if err != nil {
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "unable to open log file"})
		return
	}
	defer file.Close()

	if offset > 0 {
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			writeJSON(w, http.StatusInternalServerError, errorResponse{Error: "unable to seek log file"})
			return
		}
	}

	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(file, maxFileReadBytes))
}

func detectDefaultLogsDir() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	candidates := []string{
		`C:\Battlestate Games\Escape From Tarkov\Logs`,
		`C:\Battlestate Games\EFT\Logs`,
		`C:\Program Files (x86)\Steam\steamapps\common\Escape from Tarkov\build\logs`,
		`C:\Program Files\Steam\steamapps\common\Escape from Tarkov\build\logs`,
	}
	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	return ""
}

func isInteractiveStdin() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func promptForLogsDir() (string, error) {
	fmt.Print("Enter path to your Escape from Tarkov Logs folder: ")
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.Trim(strings.TrimSpace(line), `"`), nil
}

func main() {
	var (
		logsDirFlag     = flag.String("logs-dir", "", "Path to the Escape from Tarkov Logs directory")
		portFlag        = flag.Int("port", defaultPort, "Local loopback port (1024-65535)")
		tokenFlag       = flag.String("token", "", "Optional pairing token (random 32-hex generated if omitted)")
		allowOriginFlag = flag.String("allow-origin", "", "Comma-separated extra allowed origins")
		maxFilesFlag    = flag.Int("max-files", defaultMaxFiles, "Maximum number of log files returned (1-20000)")
		versionFlag     = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *versionFlag {
		fmt.Printf("eft-bridge %s\n", version)
		return
	}

	if *portFlag < minPort || *portFlag > maxPort {
		fmt.Fprintf(os.Stderr, "error: --port must be between %d and %d\n", minPort, maxPort)
		os.Exit(1)
	}

	maxFiles := *maxFilesFlag
	if maxFiles < 1 {
		maxFiles = 1
	} else if maxFiles > maxAllowedFiles {
		maxFiles = maxAllowedFiles
	}

	rawLogsDir := strings.TrimSpace(*logsDirFlag)
	if rawLogsDir == "" {
		rawLogsDir = detectDefaultLogsDir()
	}
	if rawLogsDir == "" && isInteractiveStdin() {
		prompted, err := promptForLogsDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: reading path: %v\n", err)
			os.Exit(1)
		}
		rawLogsDir = prompted
	}
	if rawLogsDir == "" {
		fmt.Fprintln(os.Stderr, "error: could not detect EFT Logs folder; pass --logs-dir <path>")
		flag.Usage()
		os.Exit(1)
	}

	logsRoot, err := resolveLogsRoot(rawLogsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	token := strings.TrimSpace(*tokenFlag)
	if token == "" {
		generated, genErr := generateRandomToken()
		if genErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", genErr)
			os.Exit(1)
		}
		token = generated
	}

	cfg := config{
		logsRoot:     logsRoot,
		logsDirName:  filepath.Base(logsRoot),
		port:         *portFlag,
		token:        token,
		extraOrigins: parseExtraOrigins(*allowOriginFlag),
		maxFiles:     maxFiles,
	}

	addr := fmt.Sprintf("127.0.0.1:%d", cfg.port)
	server := &http.Server{
		Addr:              addr,
		Handler:           newHandler(cfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	fmt.Printf("eft-bridge %s (logs-only)\n", version)
	fmt.Printf("Listening: http://%s\n", addr)
	fmt.Printf("Logs dir:  %s\n", cfg.logsRoot)
	fmt.Printf("Token:     %s\n", cfg.token)
	fmt.Println("Paste the port and pairing token into eft track -> Import Logs -> EFT Bridge.")
	fmt.Println("Press Ctrl+C to stop.")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()

	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "error: server failed: %v\n", err)
		os.Exit(1)
	}
}
