# installed by herdr
# managed by herdr; reinstalling or updating the integration overwrites this file.
# add custom hooks beside this file instead of editing it.
# HERDR_INTEGRATION_ID=codex
# HERDR_INTEGRATION_VERSION=13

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

if ($payload.hook_event_name -and $payload.hook_event_name -ne "SessionStart") { exit 0 }

$sessionId = $payload.session_id
if ([string]::IsNullOrWhiteSpace($sessionId)) { exit 0 }
if ([string]::IsNullOrWhiteSpace($payload.transcript_path)) { exit 0 }
if (-not [string]::IsNullOrWhiteSpace($env:CODEX_THREAD_ID) -and $env:CODEX_THREAD_ID -ne $sessionId) { exit 0 }

function Split-CommandLine([string]$Line) {
    $backslash = [char]92
    $quote = [char]34
    $index = 0
    while ($index -lt $Line.Length) {
        if ($Line[$index] -eq [char]32 -or $Line[$index] -eq [char]9) { $index++; continue }
        $word = New-Object System.Text.StringBuilder
        $inQuote = $false
        $slashes = 0
        while ($index -lt $Line.Length) {
            $c = $Line[$index]
            if (($c -eq [char]32 -or $c -eq [char]9) -and -not $inQuote) { break }
            $index++
            if ($c -eq $backslash) { $slashes++; continue }
            if ($c -eq $quote) {
                [void]$word.Append($backslash, [int][math]::Floor($slashes / 2))
                if ($slashes % 2 -eq 0) {
                    if ($inQuote -and $index -lt $Line.Length -and $Line[$index] -eq $quote) {
                        [void]$word.Append($quote)
                        $index++
                    }
                    $inQuote = -not $inQuote
                } else {
                    [void]$word.Append($quote)
                }
                $slashes = 0
                continue
            }
            [void]$word.Append($backslash, $slashes)
            $slashes = 0
            [void]$word.Append($c)
        }
        [void]$word.Append($backslash, $slashes)
        $word.ToString()
    }
}

function ConvertTo-AsciiJson([string]$Json) {
    return [System.Text.RegularExpressions.Regex]::Replace(
        $Json,
        '[^\x00-\x7F]',
        { param($m) '\u{0:x4}' -f [int][char]$m.Value[0] }
    )
}

# The first word the Codex above this hook was started with (a prompt counts
# too), "" when it has none, $null when its process cannot be read.
function Get-CodexSubcommand {
    $codexNames = @("codex", "codex.exe")
    $interpreters = '^(node|bun|deno|python3?|sh|bash|zsh)(\.exe)?$'
    $shortValueFlags = @("-c", "-i", "-m", "-p", "-s", "-C", "-a")
    $longValueFlags = @(
        "--config", "--enable", "--disable", "--remote", "--remote-auth-token-env",
        "--image", "--model", "--local-provider", "--profile", "--sandbox",
        "--cd", "--add-dir", "--ask-for-approval"
    )
    try {
        $processId = $PID
        for ($depth = 0; $depth -lt 8; $depth++) {
            $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$processId" -ErrorAction Stop
            if ($null -eq $proc -or $null -eq $proc.CommandLine) { return $null }
            $argv = @(Split-CommandLine "$($proc.CommandLine)")
            $skip = 0
            if ($argv.Count -gt 0) {
                $first = [System.IO.Path]::GetFileName($argv[0]).ToLowerInvariant()
                if ($codexNames -contains $first) {
                    $skip = 1
                } elseif ($argv.Count -gt 1 -and $first -match $interpreters -and
                    $codexNames -contains [System.IO.Path]::GetFileName($argv[1]).ToLowerInvariant()) {
                    $skip = 2
                }
            }
            if ($skip -gt 0) {
                $args = @($argv | Select-Object -Skip $skip)
                $index = 0
                while ($index -lt $args.Count) {
                    $arg = $args[$index]
                    $index++
                    if ($arg -ceq "--") { return "" }
                    if ($arg.StartsWith("--")) {
                        if ($arg.IndexOf("=") -lt 0 -and $longValueFlags -ccontains $arg) {
                            $index++
                        }
                        continue
                    }
                    if ($arg.StartsWith("-") -and $arg.Length -gt 1) {
                        if ($shortValueFlags -ccontains $arg) {
                            $index++
                        }
                        continue
                    }
                    return $arg
                }
                return ""
            }
            $processId = [int]$proc.ParentProcessId
            if ($processId -le 0) { break }
        }
    } catch {
        return $null
    }
    return ""
}

$subcommand = Get-CodexSubcommand
# The background process behind all Codex windows runs its hooks with the pane
# of the window that started it, not of the one this chat is in.
if ($subcommand -ceq "app-server") { exit 0 }

$seq = [DateTimeOffset]::UtcNow.Ticks
$herdr = if ([string]::IsNullOrWhiteSpace($env:HERDR_BIN_PATH)) { "herdr" } else { $env:HERDR_BIN_PATH }
try {
    $args = @(
        "pane",
        "report-agent-session",
        $env:HERDR_PANE_ID,
        "--source",
        "herdr:codex",
        "--agent",
        "codex",
        "--seq",
        "$seq",
        "--agent-session-id",
        "$sessionId",
        "--agent-session-path",
        "$($payload.transcript_path)"
    )
    if ($payload.hook_event_name -eq "SessionStart" -and $payload.source -is [string] -and -not [string]::IsNullOrWhiteSpace($payload.source)) {
        $args += @("--session-start-source", "$($payload.source)")
    }
    & $herdr @args 2>$null | Out-Null
} catch {
}

$headlessSubcommands = @("exec", "e", "review", "exec-server", "app-server", "mcp-server")
$isChat = $null -ne $subcommand -and $headlessSubcommands -cnotcontains $subcommand
$wantReplyHint = $env:HERDR_REPLY_HINT -ne "0"
$wantMessagesHint = $env:HERDR_AGENT_MESSAGES -eq "1" -and [string]::IsNullOrWhiteSpace($env:GITMOOT_ORG_ROLE)
if (($wantReplyHint -or $wantMessagesHint) -and $isChat) {
    $hints = New-Object System.Collections.Generic.List[string]
    if ($wantReplyHint) {
        $herdrReplyHint = @'
"__HERDR_REPLY_HINT_JSON__"
'@ | ConvertFrom-Json
        if (-not [string]::IsNullOrWhiteSpace($herdrReplyHint) -and $herdrReplyHint -cne ("__HERDR_REPLY_HINT_" + "JSON__")) {
            $hints.Add($herdrReplyHint)
        }
    }
    if ($wantMessagesHint) {
        $herdrMessagesHint = @'
"__HERDR_AGENT_MESSAGES_HINT_JSON__"
'@ | ConvertFrom-Json
        if (-not [string]::IsNullOrWhiteSpace($herdrMessagesHint) -and $herdrMessagesHint -cne ("__HERDR_AGENT_MESSAGES_HINT_" + "JSON__")) {
            $hints.Add($herdrMessagesHint)
        }
    }
    if ($hints.Count -gt 0) {
        $json = [pscustomobject]@{
            hookSpecificOutput = [pscustomobject]@{
                hookEventName = "SessionStart"
                additionalContext = ($hints -join "`n`n")
            }
        } | ConvertTo-Json -Compress -Depth 4
        ConvertTo-AsciiJson $json
    }
}
