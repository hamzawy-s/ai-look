# Starts the isolated AI Look Docker security lab (127.0.0.1-only bindings)
param(
    [switch]$IncludeCrapi
)

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker CLI is not installed on this host. Install Docker Desktop/Engine to run the containerized lab."
    exit 1
}

Push-Location $PSScriptRoot
try {
    $argsList = @("compose", "-f", "docker-compose.yml")
    if ($IncludeCrapi) {
        $argsList += @("--profile", "crapi")
    }
    $argsList += @("up", "-d")
    & docker @argsList
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "AI Look lab started on 127.0.0.1 ports: 13000 (Juice Shop), 19000 (WAF Proxy), 18080 (WebGoat), 18081 (DVWA)."
} finally {
    Pop-Location
}
