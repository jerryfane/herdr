# installed by herdr
# managed by herdr; reinstalling or updating the integration overwrites this file.
# add custom hooks beside this file instead of editing it.
# HERDR_INTEGRATION_ID=claude
# HERDR_INTEGRATION_VERSION=12

param([string]$Action = "")

if ($Action -ne "session") { exit 0 }
if ($env:HERDR_ENV -ne "1") { exit 0 }
if ([string]::IsNullOrWhiteSpace($env:HERDR_PANE_ID)) { exit 0 }

# Read hook input as raw bytes so UTF-8 payloads decode correctly even when the
# console input code page is not UTF-8 (for example CP949 on Korean Windows).
$stdinReader = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8)
$inputText = $stdinReader.ReadToEnd()
try {
    $payload = if ([string]::IsNullOrWhiteSpace($inputText)) { $null } else { $inputText | ConvertFrom-Json }
} catch {
    exit 0
}

$propertyNames = @($payload.PSObject.Properties.Name)
if ((Test-Path Env:CURSOR_VERSION) -or $propertyNames -ccontains "cursor_version") { exit 0 }
if (-not ($propertyNames -ccontains "hook_event_name") -or $payload.hook_event_name -isnot [string] -or $payload.hook_event_name -cne "SessionStart") { exit 0 }
if (-not [string]::IsNullOrWhiteSpace($payload.agent_id)) { exit 0 }

$sessionId = $payload.session_id
if ([string]::IsNullOrWhiteSpace($sessionId)) { exit 0 }

$seq = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$herdr = if ([string]::IsNullOrWhiteSpace($env:HERDR_BIN_PATH)) { "herdr" } else { $env:HERDR_BIN_PATH }
try {
    $args = @(
        "pane",
        "report-agent-session",
        $env:HERDR_PANE_ID,
        "--source",
        "herdr:claude",
        "--agent",
        "claude",
        "--seq",
        "$seq",
        "--agent-session-id",
        "$sessionId"
    )
    if ($payload.transcript_path -is [string] -and -not [string]::IsNullOrWhiteSpace($payload.transcript_path)) {
        $args += @("--agent-session-path", "$($payload.transcript_path)")
    }
    if ($payload.hook_event_name -eq "SessionStart" -and $payload.source -is [string] -and -not [string]::IsNullOrWhiteSpace($payload.source)) {
        $args += @("--session-start-source", "$($payload.source)")
    }
    & $herdr @args 2>$null | Out-Null
} catch {
}

function Test-HeadlessClaude {
    if (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_CODE_ENTRYPOINT) -and $env:CLAUDE_CODE_ENTRYPOINT.ToLowerInvariant().StartsWith("sdk")) {
        return $true
    }
    try {
        $processId = $PID
        for ($depth = 0; $depth -lt 6; $depth++) {
            $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$processId" -ErrorAction Stop
            if ($null -eq $proc) { break }
            $cmdLine = "$($proc.CommandLine)"
            if ($cmdLine -match '(?i)(^|[\s"\\])claude(\.exe)?(\s|"|$)') {
                return ($cmdLine -match '(?i)(^|\s)(-p|--print(=|\s|$)|--bare(\s|$))')
            }
            $processId = [int]$proc.ParentProcessId
            if ($processId -le 0) { break }
        }
    } catch {
    }
    return $false
}

if ($env:HERDR_REPLY_HINT -ne "0" -and -not (Test-HeadlessClaude)) {
    $herdrReplyHint = @'
"__HERDR_REPLY_HINT_JSON__"
'@ | ConvertFrom-Json
    if (-not [string]::IsNullOrWhiteSpace($herdrReplyHint) -and $herdrReplyHint -cne ("__HERDR_REPLY_HINT_" + "JSON__")) {
        [pscustomobject]@{
            hookSpecificOutput = [pscustomobject]@{
                hookEventName = "SessionStart"
                additionalContext = $herdrReplyHint
            }
        } | ConvertTo-Json -Compress -Depth 4
    }
}
