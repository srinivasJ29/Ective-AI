$ErrorActionPreference = "Stop"

& "$PSScriptRoot\build.ps1"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& java -cp "out" com.ective.Main demo --port 8765
