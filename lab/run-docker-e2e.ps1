# Runs AI Look CLI assessments against live local Docker lab containers.
# Requires Docker Desktop running and lab/setup.ps1 completed.
param(
    [string]$OutputDir = "artifacts\docker-e2e",
    [switch]$IncludeCrapi
)

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker CLI is not installed. See docs/phase14-docker-deployment.md."
    exit 1
}

& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Engine daemon is not running."
    exit 1
}

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$pythonExe = Join-Path $repoRoot ".venv\Scripts\python.exe"
$scopeFile = Join-Path $PSScriptRoot "lab-scope.json"
$outFull = Join-Path $repoRoot $OutputDir
New-Item -ItemType Directory -Force -Path $outFull | Out-Null

$targets = @(
    @{ Name = "juice-shop-direct"; Url = "http://127.0.0.1:13000/"; Flags = @("--check-exposures") },
    @{ Name = "juice-shop-waf";    Url = "http://127.0.0.1:19000/"; Flags = @("--check-exposures") },
    @{ Name = "webgoat";           Url = "http://127.0.0.1:18080/WebGoat/login"; Flags = @() },
    @{ Name = "dvwa";              Url = "http://127.0.0.1:18081/login.php"; Flags = @() }
)
if ($IncludeCrapi) {
    $targets += @{ Name = "crapi"; Url = "http://127.0.0.1:18888/"; Flags = @("--check-exposures") }
}

foreach ($t in $targets) {
    Write-Host "=== Assessing $($t.Name) ($($t.Url)) ==="
    $dbPath = Join-Path $outFull "$($t.Name).sqlite"
    $jsonOut = Join-Path $outFull "$($t.Name).json"
    $csvOut = Join-Path $outFull "$($t.Name).csv"
    $sarifOut = Join-Path $outFull "$($t.Name).sarif.json"
    $cliArgs = @(
        (Join-Path $repoRoot "main.py"),
        "assess",
        "--scope-file", $scopeFile,
        "--target", $t.Url,
        "--project-id", "docker-lab-$($t.Name)",
        "--db-path", $dbPath,
        "--output-json", $jsonOut,
        "--output-csv", $csvOut,
        "--output-sarif", $sarifOut,
        "--allow-private-ips"
    ) + $t.Flags
    & $pythonExe @cliArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Assessment for $($t.Name) exited with code $LASTEXITCODE"
    }
}
Write-Host "Docker E2E outputs written to $outFull"
