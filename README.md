# eft-bridge

Zero-dependency local-only Escape from Tarkov log bridge for web browsers (Firefox, Safari, Chrome, Edge) that do not expose the File System Access `showDirectoryPicker` API.

## Security & Scope

- **Logs only**: serves only Escape from Tarkov `.log` files matching `application`, `backend`, `notifications`, `push-notifications`, or `output`. Zero screenshot access, zero game process/memory inspection, zero outbound network requests.
- **Loopback only**: binds strictly to `127.0.0.1:<port>` (default `47621`).
- **Pairing token**: generates a random 32-character hex token on startup required via `X-EFT-Bridge-Token` on every API call using constant-time comparison.
- **Strict CORS & Private Network Access**: allows `https://eft.hanamiki.dev` (plus legacy `https://raidledger.hanamiki.dev` during redirect transition), local `http://localhost` / `http://127.0.0.1` development origins, and any origin passed via `--allow-origin`. Rejects disallowed origins with `403`.
- **Path confinement**: rejects `..`, backslashes, absolute paths, drive letters, NUL bytes, unsupported channels, and symlinks/reparse points resolving outside the selected logs root.

## Quick Start

### Option A — Prebuilt Binary

1. Download the archive for your platform from [GitHub Releases](https://github.com/miki-weekly/eft-bridge/releases) and verify its checksum and build provenance (see [Verification & OS Warnings](#verification--os-warnings)).
2. Run the binary:

   ```bash
   ./eft-bridge --logs-dir "/path/to/Escape From Tarkov/Logs"
   ```

   On Windows, omit `--logs-dir` to auto-detect standard BSG and Steam installation folders, or enter the path when prompted.
3. Copy the printed **port** and **pairing token** into eft track → **Import Logs** → **EFT Bridge**.
4. Press `Ctrl+C` to stop the bridge.

### Option B — No-Binary Windows PowerShell Script (`eft-bridge.ps1`)

If you prefer not to run a compiled `.exe`, download and inspect the single-file script [`eft-bridge.ps1`](eft-bridge.ps1) in any text editor, then run it with built-in PowerShell (5.1 or 7+):

```powershell
powershell -ExecutionPolicy Bypass -File .\eft-bridge.ps1
```

Optional flags mirror the Go binary: `-LogsDir "C:\Path\To\Logs"`, `-Port 47621`, `-Token "..."`, `-AllowOrigin "https://..."`, `-MaxFiles 5000`.

### Option C — Build Locally with Go

Installing directly from source avoids browser download quarantine flags on macOS and Windows:

```bash
go install github.com/miki-weekly/eft-bridge@latest
eft-bridge --logs-dir "/path/to/Escape From Tarkov/Logs"
```

## Verification & OS Warnings

Prebuilt binaries are unsigned until official open-source code signing is configured, so operating systems may display standard unidentified-app warnings:

- **Windows SmartScreen**: Click **More info** → **Run anyway**, or right-click the downloaded `.zip`/`.exe` → **Properties** → check **Unblock** → **Apply**. (Or use Option B `eft-bridge.ps1`.)
- **macOS Gatekeeper**: Remove the browser quarantine attribute on the downloaded binary with `xattr -d com.apple.quarantine ./eft-bridge`, or install via Option C (`go install`).
- **Build provenance (free, built into every release)**: All release artifacts are attested by GitHub Actions using `actions/attest-build-provenance`:

  ```bash
  gh attestation verify eft-bridge_<version>_windows_amd64.zip --repo miki-weekly/eft-bridge
  ```

- **SHA-256 checksums**:

  ```bash
  # macOS / Linux
  sha256sum -c SHA256SUMS.txt

  # Windows PowerShell
  Get-FileHash .\eft-bridge_<version>_windows_amd64.zip -Algorithm SHA256
  ```

- **Future Windows signing**: This repository is MIT-licensed and structured to support free HSM-backed open-source code signing via [SignPath Foundation](https://signpath.org/).

## CLI Flags (Go Binary)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--logs-dir` | auto / prompt | Path to the Escape from Tarkov `Logs` directory |
| `--port` | `47621` | Loopback port (`1024`–`65535`) |
| `--token` | random 32-hex | Pairing token required in `X-EFT-Bridge-Token` |
| `--allow-origin` | none | Comma-separated additional allowed origins |
| `--max-files` | `5000` | Default maximum number of log entries returned (`1`–`20000`) |
| `--version` | `false` | Print version and exit |

## HTTP API

All endpoints require `X-EFT-Bridge-Token` and use `GET` (plus `OPTIONS` preflight).

- `GET /api/v1/health` — returns `{ ok, version, mode: "logs-only", logsDirName }` (never returns the full local path).
- `GET /api/v1/logs[?limit=<n>]` — lists relevant `.log` files sorted newest-first (`{ version, mode, logsDirName, files: [{ path, size, mtimeMs }], totalRelevant, truncated, maxFiles }`). Optional `limit` is clamped to `1`–`20000`.
- `GET /api/v1/logs/file?path=<relative>[&offset=<bytes>]` — streams UTF-8 log content starting at `offset` (up to `64 MiB` per response) with `X-File-Size` and `X-File-Mtime-Ms` headers.

## Building From Source

Requires Go 1.24 (zero external modules):

```bash
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o eft-bridge .
```

## License

MIT — see [LICENSE](LICENSE).
