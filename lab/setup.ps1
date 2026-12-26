# Starts the isolated AI Look Docker security lab (127.0.0.1-only bindings)
param(
    [switch]$IncludeCrapi
)

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker CLI is not installed on this host. See docs/phase14-docker-deployment.md for official Windows WSL2 + D:\Docker setup steps."
    exit 1
}

& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Engine daemon is not running. Start Docker Desktop and verify WSL2 backend."
    exit 1
}

Push-Location $PSScriptRoot
try {
    $argsList = @("compose", "-f", "docker-compose.yml")
    if ($IncludeCrapi) {
        $argsList += @("--profile", "crapi")
    }
    $argsList += @("up", "-d", "--wait")
    & docker @argsList
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & docker compose -f docker-compose.yml ps
    Write-Host "AI Look lab started on 127.0.0.1 ports: 13000 (Juice Shop), 19000 (WAF Proxy), 18080 (WebGoat), 18081 (DVWA)."
    if ($IncludeCrapi) {
        Write-Host "Optional crAPI profile started on 127.0.0.1:18888 (databases remain on internal-only network)."
    }
} finally {
    Pop-Location
}
