<#
.SYNOPSIS
  Local-only Escape from Tarkov log bridge for web browsers (PowerShell 5.1 / 7+).
.DESCRIPTION
  Serves only relevant Escape from Tarkov .log files over http://127.0.0.1:<port>/
  with a per-run pairing token (X-EFT-Bridge-Token), strict CORS/PNA headers, and
  path traversal confinement. Zero screenshot access, zero game process access,
  zero outbound network calls.
#>
[CmdletBinding()]
param(
  [string]$LogsDir = '',
  [int]$Port = 47621,
  [string]$Token = '',
  [string]$AllowOrigin = '',
  [int]$MaxFiles = 5000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:BridgeVersion = '0.1.2-ps1'
$script:BridgeMode = 'logs-only'
$script:DefaultProdOrigin = 'https://eft.hanamiki.dev'
$script:DefaultLegacyOrigin = 'https://raidledger.hanamiki.dev'
$script:TokenHeaderName = 'X-EFT-Bridge-Token'
$script:MaxAllowedFiles = 20000
$script:MaxWalkDepth = 6
$script:MaxWalkEntries = 200000
$script:MaxRelPathLen = 512
$script:MaxFileReadBytes = 67108864 # 64 MiB
$script:MaxOriginHeaderLen = 256
$script:RelevantLogRegex = [regex]::new('(?i)(?:^|[\s_-])(?:application|backend|notifications|push-notifications|output)(?:[\s_-].*)?\.log$')

if ($Port -lt 1024 -or $Port -gt 65535) {
  Write-Error "Port must be between 1024 and 65535."
  exit 1
}

if ($MaxFiles -lt 1) {
  $MaxFiles = 1
} elseif ($MaxFiles -gt $script:MaxAllowedFiles) {
  $MaxFiles = $script:MaxAllowedFiles
}

function Get-DefaultLogsDir {
  $candidates = @(
    'C:\Battlestate Games\Escape From Tarkov\Logs',
    'C:\Battlestate Games\EFT\Logs',
    'C:\Program Files (x86)\Steam\steamapps\common\Escape from Tarkov\build\logs',
    'C:\Program Files\Steam\steamapps\common\Escape from Tarkov\build\logs'
  )
  foreach ($dir in $candidates) {
    if ([System.IO.Directory]::Exists($dir)) {
      return $dir
    }
  }
  return ''
}

function New-RandomPairingToken {
  $bytes = New-Object byte[] 16
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $rng.GetBytes($bytes)
  } finally {
    $rng.Dispose()
  }
  return ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
}

function Test-ConstantTimeEquals {
  param([string]$Left, [string]$Right)
  if ($null -eq $Left) { $Left = '' }
  if ($null -eq $Right) { $Right = '' }
  $a = [System.Text.Encoding]::UTF8.GetBytes($Left)
  $b = [System.Text.Encoding]::UTF8.GetBytes($Right)
  $diff = $a.Length -bxor $b.Length
  $maxLen = [Math]::Max($a.Length, $b.Length)
  for ($i = 0; $i -lt $maxLen; $i++) {
    $ba = if ($i -lt $a.Length) { $a[$i] } else { 0 }
    $bb = if ($i -lt $b.Length) { $b[$i] } else { 0 }
    $diff = $diff -bor ($ba -bxor $bb)
  }
  return ($diff -eq 0 -and $b.Length -gt 0)
}

function Get-ExtraOrigins {
  param([string]$Raw)
  $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
  if ([string]::IsNullOrWhiteSpace($Raw)) {
    return $set
  }
  foreach ($part in $Raw.Split(',')) {
    $trimmed = $part.Trim()
    if ([string]::IsNullOrEmpty($trimmed)) { continue }
    $uri = $null
    if (-not [System.Uri]::TryCreate($trimmed, [System.UriKind]::Absolute, [ref]$uri)) { continue }
    if ($uri.Scheme -ne 'http' -and $uri.Scheme -ne 'https') { continue }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) { continue }
    if ($uri.AbsolutePath -ne '/' -and -not [string]::IsNullOrEmpty($uri.AbsolutePath)) { continue }
    if (-not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) { continue }
    if ($trimmed.EndsWith('/')) { continue }
    $hostPort = $uri.Authority.ToLowerInvariant()
    [void]$set.Add(($uri.Scheme.ToLowerInvariant() + '://' + $hostPort))
  }
  return $set
}

function Test-LoopbackOrigin {
  param([string]$Origin)
  $uri = $null
  if (-not [System.Uri]::TryCreate($Origin, [System.UriKind]::Absolute, [ref]$uri)) { return $false }
  if ($uri.Scheme -ne 'http') { return $false }
  if (-not [string]::IsNullOrEmpty($uri.UserInfo)) { return $false }
  if (-not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) { return $false }
  if ($uri.AbsolutePath -ne '/') { return $false }
  if ($Origin.EndsWith('/')) { return $false }
  $h = $uri.Host.ToLowerInvariant()
  if ($h -ne 'localhost' -and $h -ne '127.0.0.1') { return $false }
  if (-not $uri.IsDefaultPort) {
    if ($uri.Port -lt 1 -or $uri.Port -gt 65535) { return $false }
  }
  return $true
}

function Test-AllowedOrigin {
  param(
    [string]$Origin,
    [System.Collections.Generic.HashSet[string]]$ExtraOrigins
  )
  if ([string]::IsNullOrWhiteSpace($Origin) -or $Origin.Length -gt $script:MaxOriginHeaderLen) {
    return $false
  }
  $trimmed = $Origin.Trim()
  if ($trimmed.Equals($script:DefaultProdOrigin, [System.StringComparison]::OrdinalIgnoreCase) -or $trimmed.Equals($script:DefaultLegacyOrigin, [System.StringComparison]::OrdinalIgnoreCase)) {
    return $true
  }
  if (Test-LoopbackOrigin -Origin $trimmed) {
    return $true
  }
  return $ExtraOrigins.Contains($trimmed)
}

function Test-IsReparsePoint {
  param([System.IO.FileSystemInfo]$Info)
  return (($Info.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-WithinDir {
  param([string]$RootFull, [string]$CandidateFull)
  $sep = [System.IO.Path]::DirectorySeparatorChar
  $rootWithSep = $RootFull.TrimEnd($sep) + $sep
  return $CandidateFull.StartsWith($rootWithSep, [System.StringComparison]::OrdinalIgnoreCase)
}

function Resolve-SafeLogPath {
  param([string]$RootFull, [string]$RelPath)
  if ([string]::IsNullOrEmpty($RelPath) -or $RelPath.Length -gt $script:MaxRelPathLen) {
    return $null
  }
  if ($RelPath.IndexOf([char]0) -ge 0 -or $RelPath.Contains('\')) {
    return $null
  }
  if ($RelPath.StartsWith('/') -or ($RelPath.Length -ge 2 -and $RelPath[1] -eq ':')) {
    return $null
  }
  $segments = $RelPath.Split('/')
  foreach ($seg in $segments) {
    if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..') {
      return $null
    }
  }
  $baseName = $segments[$segments.Length - 1]
  if (-not $script:RelevantLogRegex.IsMatch($baseName)) {
    return $null
  }

  $nativeRel = $RelPath.Replace('/', [System.IO.Path]::DirectorySeparatorChar)
  $combined = [System.IO.Path]::Combine($RootFull, $nativeRel)
  $full = [System.IO.Path]::GetFullPath($combined)
  if (-not (Test-WithinDir -RootFull $RootFull -CandidateFull $full)) {
    return $null
  }

  # Reject reparse points on target file and any parent directory up to RootFull
  $cursor = $full
  while ($cursor.Length -gt $RootFull.Length) {
    if ([System.IO.File]::Exists($cursor)) {
      $fi = New-Object System.IO.FileInfo($cursor)
      if (Test-IsReparsePoint -Info $fi) { return $null }
    } elseif ([System.IO.Directory]::Exists($cursor)) {
      $di = New-Object System.IO.DirectoryInfo($cursor)
      if (Test-IsReparsePoint -Info $di) { return $null }
    } else {
      return $null
    }
    $parent = [System.IO.Path]::GetDirectoryName($cursor)
    if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cursor) { break }
    $cursor = $parent
  }

  if (-not [System.IO.File]::Exists($full)) {
    return $null
  }
  return (New-Object System.IO.FileInfo($full))
}

function Get-RelevantLogFiles {
  param([string]$RootFull, [int]$Limit)
  $results = New-Object 'System.Collections.Generic.List[object]'
  $stack = New-Object 'System.Collections.Generic.Stack[object]'
  $stack.Push(@{ Dir = $RootFull; Depth = 0 })
  $visited = 0
  $walkTruncated = $false
  $sep = [System.IO.Path]::DirectorySeparatorChar
  $rootWithSep = $RootFull.TrimEnd($sep) + $sep
  $epoch = [datetime]::new(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)

  while ($stack.Count -gt 0 -and $visited -lt $script:MaxWalkEntries) {
    $frame = $stack.Pop()
    $currentDir = [string]$frame.Dir
    $depth = [int]$frame.Depth

    $dirInfo = $null
    try {
      $dirInfo = New-Object System.IO.DirectoryInfo($currentDir)
      if (Test-IsReparsePoint -Info $dirInfo) { continue }
      $entries = $dirInfo.EnumerateFileSystemInfos()
    } catch {
      continue
    }

    foreach ($entry in $entries) {
      $visited++
      if ($visited -gt $script:MaxWalkEntries) {
        $walkTruncated = $true
        break
      }
      if (Test-IsReparsePoint -Info $entry) { continue }
      if ($entry -is [System.IO.DirectoryInfo]) {
        if ($depth + 1 -lt $script:MaxWalkDepth) {
          $stack.Push(@{ Dir = $entry.FullName; Depth = $depth + 1 })
        }
        continue
      }
      if (-not $script:RelevantLogRegex.IsMatch($entry.Name)) { continue }
      $fileInfo = [System.IO.FileInfo]$entry
      if (-not $fileInfo.FullName.StartsWith($rootWithSep, [System.StringComparison]::OrdinalIgnoreCase)) {
        continue
      }
      $rel = $fileInfo.FullName.Substring($rootWithSep.Length).Replace($sep, '/')
      $mtimeMs = [int64][Math]::Floor(($fileInfo.LastWriteTimeUtc - $epoch).TotalMilliseconds)
      $results.Add([pscustomobject]@{
        path = $rel
        size = [int64]$fileInfo.Length
        mtimeMs = $mtimeMs
      })
    }
  }

  $totalRelevant = $results.Count
  if ($totalRelevant -eq 0) {
    return [pscustomobject]@{
      files = @()
      totalRelevant = 0
      truncated = $walkTruncated
      maxFiles = $Limit
    }
  }
  $sorted = $results | Sort-Object -Property @{ Expression = { $_.mtimeMs }; Descending = $true }, @{ Expression = { $_.path }; Descending = $true }
  $selected = @($sorted | Select-Object -First $Limit)
  $truncated = ($totalRelevant -gt $selected.Count) -or $walkTruncated
  return [pscustomobject]@{
    files = $selected
    totalRelevant = $totalRelevant
    truncated = $truncated
    maxFiles = $Limit
  }
}

function Get-QueryParam {
  param([string]$RawQuery, [string]$Key)
  if ([string]::IsNullOrEmpty($RawQuery)) { return '' }
  $trimmed = $RawQuery.TrimStart('?')
  if ([string]::IsNullOrEmpty($trimmed)) { return '' }
  foreach ($pair in $trimmed.Split('&')) {
    if ([string]::IsNullOrEmpty($pair)) { continue }
    $idx = $pair.IndexOf('=')
    if ($idx -lt 0) { continue }
    $k = [System.Uri]::UnescapeDataString($pair.Substring(0, $idx).Replace('+', ' '))
    if ($k -eq $Key) {
      return [System.Uri]::UnescapeDataString($pair.Substring($idx + 1).Replace('+', ' '))
    }
  }
  return ''
}

function Write-JsonResponse {
  param(
    [System.Net.HttpListenerResponse]$Response,
    [int]$StatusCode,
    [object]$Payload
  )
  $json = $Payload | ConvertTo-Json -Compress -Depth 4
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  $Response.StatusCode = $StatusCode
  $Response.ContentType = 'application/json; charset=utf-8'
  $Response.ContentLength64 = $bytes.Length
  $Response.OutputStream.Write($bytes, 0, $bytes.Length)
}

function Set-SecurityHeaders {
  param([System.Net.HttpListenerResponse]$Response)
  $Response.Headers['Cache-Control'] = 'no-store'
  $Response.Headers['X-Content-Type-Options'] = 'nosniff'
  $Response.Headers['Referrer-Policy'] = 'no-referrer'
}

function Set-CorsHeaders {
  param(
    [System.Net.HttpListenerResponse]$Response,
    [string]$Origin,
    [bool]$AllowPna
  )
  $Response.Headers['Access-Control-Allow-Origin'] = $Origin
  $Response.Headers['Access-Control-Allow-Methods'] = 'GET, OPTIONS'
  $Response.Headers['Access-Control-Allow-Headers'] = $script:TokenHeaderName
  $Response.Headers['Access-Control-Expose-Headers'] = 'X-File-Size, X-File-Mtime-Ms'
  $Response.Headers['Access-Control-Max-Age'] = '600'
  $Response.Headers.Add('Vary', 'Origin')
  $Response.Headers.Add('Vary', 'Access-Control-Request-Private-Network')
  if ($AllowPna) {
    $Response.Headers['Access-Control-Allow-Private-Network'] = 'true'
  }
}

$rawLogsDir = $LogsDir.Trim()
if ([string]::IsNullOrEmpty($rawLogsDir)) {
  $rawLogsDir = Get-DefaultLogsDir
}
if ([string]::IsNullOrEmpty($rawLogsDir)) {
  $rawLogsDir = (Read-Host 'Enter path to your Escape from Tarkov Logs folder').Trim().Trim('"')
}
if ([string]::IsNullOrEmpty($rawLogsDir) -or -not [System.IO.Directory]::Exists($rawLogsDir)) {
  Write-Error "Logs directory not found: $rawLogsDir"
  exit 1
}

$rootInfo = New-Object System.IO.DirectoryInfo([System.IO.Path]::GetFullPath($rawLogsDir))
$logsRoot = $rootInfo.FullName.TrimEnd([System.IO.Path]::DirectorySeparatorChar)
$logsDirName = $rootInfo.Name

$effectiveToken = $Token.Trim()
if ([string]::IsNullOrEmpty($effectiveToken)) {
  $effectiveToken = New-RandomPairingToken
}
$extraOrigins = Get-ExtraOrigins -Raw $AllowOrigin
$epoch = [datetime]::new(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)

$prefix = "http://127.0.0.1:$Port/"
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($prefix)
$listener.Start()

Write-Host "eft-bridge $script:BridgeVersion (logs-only, PowerShell)"
Write-Host "Listening: $prefix"
Write-Host "Logs dir:  $logsRoot"
Write-Host "Token:     $effectiveToken"
Write-Host 'Paste the port and pairing token into eft track -> Import Logs -> EFT Bridge.'
Write-Host 'Press Ctrl+C to stop.'

try {
  while ($listener.IsListening) {
    $context = $null
    try {
      $context = $listener.GetContext()
    } catch [System.Net.HttpListenerException] {
      break
    } catch [System.ObjectDisposedException] {
      break
    }

    $req = $context.Request
    $res = $context.Response
    try {
      Set-SecurityHeaders -Response $res
      $origin = $req.Headers['Origin']
      $pnaRaw = $req.Headers['Access-Control-Request-Private-Network']
      $allowPna = ($null -ne $pnaRaw -and $pnaRaw.Equals('true', [System.StringComparison]::OrdinalIgnoreCase))

      if ($req.HttpMethod -eq 'OPTIONS') {
        if (-not (Test-AllowedOrigin -Origin $origin -ExtraOrigins $extraOrigins)) {
          Write-JsonResponse -Response $res -StatusCode 403 -Payload @{ error = 'origin not allowed' }
          continue
        }
        Set-CorsHeaders -Response $res -Origin $origin -AllowPna $allowPna
        $res.StatusCode = 204
        continue
      }

      if (-not [string]::IsNullOrEmpty($origin)) {
        if (-not (Test-AllowedOrigin -Origin $origin -ExtraOrigins $extraOrigins)) {
          Write-JsonResponse -Response $res -StatusCode 403 -Payload @{ error = 'origin not allowed' }
          continue
        }
        Set-CorsHeaders -Response $res -Origin $origin -AllowPna $allowPna
      }

      if ($req.HttpMethod -ne 'GET') {
        Write-JsonResponse -Response $res -StatusCode 405 -Payload @{ error = 'method not allowed' }
        continue
      }

      $providedToken = $req.Headers[$script:TokenHeaderName]
      if ($null -ne $providedToken) { $providedToken = $providedToken.Trim() }
      if (-not (Test-ConstantTimeEquals -Left $providedToken -Right $effectiveToken)) {
        Write-JsonResponse -Response $res -StatusCode 401 -Payload @{ error = 'invalid or missing pairing token' }
        continue
      }

      $path = $req.Url.AbsolutePath
      switch ($path) {
        '/api/v1/health' {
          Write-JsonResponse -Response $res -StatusCode 200 -Payload ([pscustomobject]@{
            ok = $true
            version = $script:BridgeVersion
            mode = $script:BridgeMode
            logsDirName = $logsDirName
          })
        }
        '/api/v1/logs' {
          $effectiveLimit = $MaxFiles
          $rawLimit = (Get-QueryParam -RawQuery $req.Url.Query -Key 'limit').Trim()
          if (-not [string]::IsNullOrEmpty($rawLimit)) {
            $parsedLimit = 0
            if ([int]::TryParse($rawLimit, [ref]$parsedLimit) -and $parsedLimit -ge 1) {
              $effectiveLimit = [Math]::Min($parsedLimit, $script:MaxAllowedFiles)
            }
          }
          $listing = Get-RelevantLogFiles -RootFull $logsRoot -Limit $effectiveLimit
          Write-JsonResponse -Response $res -StatusCode 200 -Payload ([pscustomobject]@{
            version = $script:BridgeVersion
            mode = $script:BridgeMode
            logsDirName = $logsDirName
            files = @($listing.files)
            totalRelevant = [int]$listing.totalRelevant
            truncated = [bool]$listing.truncated
            maxFiles = [int]$listing.maxFiles
          })
        }
        '/api/v1/logs/file' {
          $relPath = Get-QueryParam -RawQuery $req.Url.Query -Key 'path'
          $fileInfo = Resolve-SafeLogPath -RootFull $logsRoot -RelPath $relPath
          if ($null -eq $fileInfo) {
            Write-JsonResponse -Response $res -StatusCode 400 -Payload @{ error = 'invalid log file request' }
            continue
          }

          $offset = [int64]0
          $rawOffset = (Get-QueryParam -RawQuery $req.Url.Query -Key 'offset').Trim()
          if (-not [string]::IsNullOrEmpty($rawOffset)) {
            $parsedOffset = [int64]0
            if (-not [int64]::TryParse($rawOffset, [ref]$parsedOffset) -or $parsedOffset -lt 0 -or $parsedOffset -gt $script:MaxFileReadBytes) {
              Write-JsonResponse -Response $res -StatusCode 400 -Payload @{ error = 'invalid offset' }
              continue
            }
            $offset = $parsedOffset
          }

          $mtimeMs = [int64][Math]::Floor(($fileInfo.LastWriteTimeUtc - $epoch).TotalMilliseconds)
          $res.ContentType = 'text/plain; charset=utf-8'
          $res.Headers['X-File-Size'] = $fileInfo.Length.ToString()
          $res.Headers['X-File-Mtime-Ms'] = $mtimeMs.ToString()

          if ($offset -ge $fileInfo.Length) {
            $res.StatusCode = 200
            $res.ContentLength64 = 0
            continue
          }

          $stream = $null
          try {
            $stream = [System.IO.File]::Open(
              $fileInfo.FullName,
              [System.IO.FileMode]::Open,
              [System.IO.FileAccess]::Read,
              [System.IO.FileShare]::ReadWrite
            )
            if ($offset -gt 0) {
              [void]$stream.Seek($offset, [System.IO.SeekOrigin]::Begin)
            }
            $res.StatusCode = 200
            $remaining = [int64][Math]::Min([int64]$script:MaxFileReadBytes, ($fileInfo.Length - $offset))
            $res.ContentLength64 = $remaining
            $buffer = New-Object byte[] 65536
            while ($remaining -gt 0) {
              $toRead = [int][Math]::Min([int64]$buffer.Length, $remaining)
              $read = $stream.Read($buffer, 0, $toRead)
              if ($read -le 0) { break }
              $res.OutputStream.Write($buffer, 0, $read)
              $remaining -= $read
            }
          } finally {
            if ($null -ne $stream) { $stream.Dispose() }
          }
        }
        default {
          Write-JsonResponse -Response $res -StatusCode 404 -Payload @{ error = 'not found' }
        }
      }
    } catch {
      try {
        Write-JsonResponse -Response $res -StatusCode 500 -Payload @{ error = 'internal bridge error' }
      } catch {
        # Ignore write errors on aborted client connections
      }
    } finally {
      try { $res.OutputStream.Close() } catch { }
      try { $res.Close() } catch { }
    }
  }
} finally {
  if ($listener.IsListening) { $listener.Stop() }
  $listener.Close()
}
