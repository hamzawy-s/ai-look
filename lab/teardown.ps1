# Stops and removes the isolated AI Look Docker security lab containers and volumes
Push-Location $PSScriptRoot
try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Write-Error "Docker CLI is not installed on this host."
        exit 1
    }
    & docker compose -f docker-compose.yml --profile crapi down -v
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
