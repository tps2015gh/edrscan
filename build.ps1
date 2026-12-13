param(
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot

try {
    Write-Host "Building edrscan.exe (version $Version) ..."
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed" }

    go build -trimpath -ldflags "-s -w -X main.version=$Version" -o edrscan.exe .
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }

    $file = Get-Item .\edrscan.exe
    Write-Host ("OK: {0} ({1:N0} bytes)" -f $file.FullName, $file.Length)
}
finally {
    Pop-Location
}
