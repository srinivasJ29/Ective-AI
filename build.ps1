$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path "out" | Out-Null
New-Item -ItemType Directory -Force -Path "out-test" | Out-Null

$srcFiles = Get-ChildItem -Path "src" -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
& javac --release 17 -encoding UTF-8 -d "out" $srcFiles
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$testFiles = Get-ChildItem -Path "test" -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
& javac --release 17 -encoding UTF-8 -cp "out" -d "out-test" $testFiles
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Build succeeded cleanly (Java 17)."
