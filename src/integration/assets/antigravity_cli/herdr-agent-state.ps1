# installed by herdr
# managed by herdr; reinstalling or updating the integration overwrites this file.
# add custom hooks beside this file instead of editing it.
# HERDR_INTEGRATION_ID=antigravity_cli
# HERDR_INTEGRATION_VERSION=8

# Session-only: `PreInvocation` reports the Antigravity conversation and the
# command that resumes it so Herdr can resume the pane; `SessionStart` injects
# the short reply-formatting hint once at the start of a new hosted session.
# Lifecycle state comes from Herdr's screen detection.

param([string]$Action = "")

# Antigravity CLI expects a JSON object on stdout, so every no-op exit path
# emits an empty object.
function Exit-Hook {
    Write-Output "{}"
    exit 0
}

if ($Action -ne "session" -and $Action -ne "session_start") { Exit-Hook }
if ($env:HERDR_ENV -ne "1") { Exit-Hook }
if ([string]::IsNullOrWhiteSpace($env:HERDR_PANE_ID)) { Exit-Hook }

# Read hook input as raw bytes so UTF-8 payloads decode correctly even when the
# console input code page is not UTF-8 (for example CP949 on Korean Windows).
$stdinReader = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8)
$inputText = $stdinReader.ReadToEnd()
try {
    $payload = if ([string]::IsNullOrWhiteSpace($inputText)) { $null } else { $inputText | ConvertFrom-Json }
} catch {
    Exit-Hook
}

if ($null -eq $payload) { Exit-Hook }

$conversationId = if ($payload.conversationId -is [string]) { $payload.conversationId } else { $null }
if ([string]::IsNullOrWhiteSpace($conversationId)) { Exit-Hook }

# A subagent runs inside the same agy process, so its invocations run this hook
# too, with its own conversationId and the pane's conversation as
# rootConversationId. The pane keeps showing the root conversation, which is
# the one to resume.
$rootConversationId = if ($payload.rootConversationId -is [string]) { $payload.rootConversationId } else { $null }
if (-not [string]::IsNullOrEmpty($rootConversationId) -and $rootConversationId -cne $conversationId) { Exit-Hook }

# Launch flags that set how the session runs, so a resumed pane runs the same
# way, for example still without permission prompts. Flags that pick a
# conversation, a prompt, or print mode are left out.
$keepSwitches = @("dangerously-skip-permissions", "sandbox")
$keepValues = @("agent", "effort", "mode", "model")
$skipValues = @(
    "add-dir", "conversation", "i", "input-format", "json-schema", "log-file",
    "output-format", "p", "print", "print-timeout", "project", "prompt",
    "prompt-interactive", "r", "resume", "settings"
)
$headlessFlags = @("p", "print", "prompt")
$safeValue = '^[A-Za-z0-9][A-Za-z0-9._:/@+=-]*$'
$agyNames = @("agy", "agy.exe")
$interpreters = '^(node|bun|deno|python3?|sh|bash|zsh)(\.exe)?$'

# Each function writes its words to the pipeline; callers collect them with @().
# Splits a Windows command line the way agy, a Go program, reads its own
# arguments: backslashes escape only quotes, and `""` inside quotes is a quote.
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

# How many leading words name agy itself, or 0 when the command is not agy.
function Get-AgyCommandLength([string[]]$Argv) {
    if ($Argv.Count -eq 0) { return 0 }
    $name = [System.IO.Path]::GetFileName($Argv[0]).ToLowerInvariant()
    if ($agyNames -contains $name) { return 1 }
    # agy run as a script, for example `node C:\path\to\agy`.
    if ($Argv.Count -gt 1 -and $name -match $interpreters -and
        $agyNames -contains [System.IO.Path]::GetFileName($Argv[1]).ToLowerInvariant()) {
        return 2
    }
    return 0
}

# Go flag syntax: one or two dashes, `--name=value` or `--name value`, and
# parsing stops at the first argument that is not a flag.
function Parse-AgyFlags([string[]]$Arguments) {
    $kept = New-Object System.Collections.Generic.List[string]
    $headless = $false
    $index = 0
    while ($index -lt $Arguments.Count) {
        $arg = $Arguments[$index]
        $index++
        if ($arg -eq "-" -or $arg -eq "--" -or -not $arg.StartsWith("-")) { break }
        $flag = $arg.TrimStart("-")
        $split = $flag.IndexOf("=")
        $hasValue = $split -ge 0
        $name = if ($hasValue) { $flag.Substring(0, $split) } else { $flag }
        $value = if ($hasValue) { $flag.Substring($split + 1) } else { $null }
        if ($headlessFlags -ccontains $name) {
            $headless = $true
        }
        if ($keepSwitches -ccontains $name) {
            if (-not $hasValue) { $kept.Add("--$name") }
            elseif ($value -cmatch $safeValue) { $kept.Add("--$name=$value") }
        } elseif ($keepValues -ccontains $name -or $skipValues -ccontains $name) {
            if (-not $hasValue) {
                if ($index -ge $Arguments.Count) { break }
                $value = $Arguments[$index]
                $index++
            }
            if ($keepValues -ccontains $name -and $value -cmatch $safeValue) {
                $kept.Add("--$name")
                $kept.Add($value)
            }
        }
    }
    [pscustomobject]@{
        Kept = [string[]]@($kept)
        Headless = $headless
    }
}

# The running agy's raw arguments, plus whether ancestor processes could be read.
function Find-AgyArgs {
    try {
        $processId = $PID
        for ($depth = 0; $depth -lt 8; $depth++) {
            $process = Get-CimInstance Win32_Process -Filter "ProcessId=$processId" -ErrorAction Stop
            if ($null -eq $process -or $null -eq $process.CommandLine) {
                return [pscustomobject]@{ Args = $null; Readable = $false }
            }
            $argv = @(Split-CommandLine "$($process.CommandLine)")
            $skip = Get-AgyCommandLength $argv
            if ($skip -gt 0) {
                return [pscustomobject]@{
                    Args = [string[]]@($argv | Select-Object -Skip $skip)
                    Readable = $true
                }
            }
            $processId = [int]$process.ParentProcessId
            if ($processId -le 0) { break }
        }
    } catch {
        return [pscustomobject]@{ Args = $null; Readable = $false }
    }
    return [pscustomobject]@{ Args = $null; Readable = $true }
}

# The running agy's session flags, or $null when its command line cannot be
# found. The unary comma keeps an empty list from turning into $null.
function Get-LaunchFlags {
    $found = Find-AgyArgs
    if ($null -eq $found.Args) { return $null }
    return , [string[]]@((Parse-AgyFlags $found.Args).Kept)
}

function Test-HeadlessAgy {
    $found = Find-AgyArgs
    if (-not $found.Readable) { return $true }
    if ($null -eq $found.Args) { return $false }
    return (Parse-AgyFlags $found.Args).Headless
}

function ConvertTo-AsciiJson([string]$Json) {
    return [System.Text.RegularExpressions.Regex]::Replace(
        $Json,
        '[^\x00-\x7F]',
        { param($m) '\u{0:x4}' -f [int][char]$m.Value[0] }
    )
}

if ($Action -eq "session_start") {
    $wantReplyHint = $env:HERDR_REPLY_HINT -ne "0"
    $wantMessagesHint = $env:HERDR_AGENT_MESSAGES -eq "1" -and [string]::IsNullOrWhiteSpace($env:GITMOOT_ORG_ROLE)
    if (($wantReplyHint -or $wantMessagesHint) -and -not (Test-HeadlessAgy)) {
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
                injectSteps = @(
                    [pscustomobject]@{
                        systemMessage = [pscustomobject]@{
                            systemMessage = ($hints -join "`n`n")
                        }
                    }
                )
            } | ConvertTo-Json -Compress -Depth 5
            ConvertTo-AsciiJson $json
            exit 0
        }
    }
    Exit-Hook
}

$seq = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$herdr = if ([string]::IsNullOrWhiteSpace($env:HERDR_BIN_PATH)) { "herdr" } else { $env:HERDR_BIN_PATH }
try {
    $sessionArgs = @(
        "pane",
        "report-agent-session",
        $env:HERDR_PANE_ID,
        "--source",
        "herdr:antigravity_cli",
        "--agent",
        "agy",
        "--seq",
        "$seq",
        "--agent-session-id",
        "$conversationId"
    )
    if ($payload.transcriptPath -is [string] -and -not [string]::IsNullOrWhiteSpace($payload.transcriptPath)) {
        $sessionArgs += @("--agent-session-path", "$($payload.transcriptPath)")
    }
    # Without agy's own command line the command is unknown, so it is left out
    # rather than replacing one reported earlier. Herdr rejects the whole report
    # when the command breaks its rules, so a conversation id it cannot carry is
    # left out too; Herdr then uses its built-in command.
    $launchFlags = $null
    try { $launchFlags = Get-LaunchFlags } catch { }
    if ($null -ne $launchFlags) {
        $resumeArgv = @("agy") + $launchFlags + @("--conversation", "$conversationId")
        $resumeBytes = ($resumeArgv | ForEach-Object { [System.Text.Encoding]::UTF8.GetByteCount($_) } | Measure-Object -Sum).Sum
        $resumeInvalid = @($resumeArgv | Where-Object { $_ -match "[\p{Cc}']" }).Count -gt 0
        if ($resumeArgv.Count -le 64 -and $resumeBytes -le 8192 -and -not $resumeInvalid) {
            $sessionArgs += @("--") + $resumeArgv
        }
    }
    & $herdr @sessionArgs 2>$null | Out-Null
} catch {
}

Exit-Hook
