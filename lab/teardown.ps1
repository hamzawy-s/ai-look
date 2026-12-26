# Stops and removes the isolated AI Look Docker security lab containers and volumes
# Preserves unrelated Docker images, volumes, and networks.
param(
    [switch]$RemoveVolumes
)

Push-Location $PSScriptRoot
try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Write-Error "Docker CLI is not installed on this host."
        exit 1
    }
    $argsList = @("compose", "-f", "docker-compose.yml", "--profile", "crapi", "down")
    if ($RemoveVolumes) {
        $argsList += "-v"
    }
    & docker @argsList
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
