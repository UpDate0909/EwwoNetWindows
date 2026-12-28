param(
    [switch]$SkipCoreCheck
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $versionFile = Join-Path $repoRoot 'VERSION'
    $version = '2.10.267'
    if (Test-Path $versionFile) {
        $rawVersion = (Get-Content -Raw -Path $versionFile).Trim()
        if (-not [string]::IsNullOrWhiteSpace($rawVersion)) {
            $version = $rawVersion
        }
    }

    # Cross-file version sync guard
    $versionChecks = @(
        @{ File = 'ui\EwwoNet\AssemblyInfo.cs'; Pattern = "AssemblyVersion\(`"$([regex]::Escape($version))\.0`"\)" },
        @{ File = 'ui\EwwoNet\app.manifest'; Pattern = "assemblyIdentity\s+version=`"$([regex]::Escape($version))\.0`"" },
        @{ File = 'installer\EwwoNetSetup\AssemblyInfo.cs'; Pattern = "AssemblyVersion\(`"$([regex]::Escape($version))\.0`"\)" },
        @{ File = 'installer\EwwoNetSetup\app.manifest'; Pattern = "assemblyIdentity\s+version=`"$([regex]::Escape($version))\.0`"" },
        @{ File = 'installer\EwwoNetSetup\EwwoNetSetup.csproj'; Pattern = "EwwoNet_v$([regex]::Escape($version))_Setup" },
        @{ File = 'ui\EwwoNet\Program.cs'; Pattern = "VersionName\s*=\s*`"$([regex]::Escape($version))`"" },
        @{ File = 'installer\EwwoNetSetup\SetupForm.cs'; Pattern = "VersionName\s*=\s*`"$([regex]::Escape($version))`"" }
    )
    foreach ($chk in $versionChecks) {
        $targetPath = Join-Path $repoRoot $chk.File
        if (-not (Test-Path $targetPath)) {
            throw "Version sync check failed: missing $($chk.File)"
        }
        $content = Get-Content -Raw -Path $targetPath
        if ($content -notmatch $chk.Pattern) {
            throw "Version mismatch in $($chk.File): expected $version (pattern $($chk.Pattern))"
        }
    }

    $csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path $csc)) {
        throw "C# compiler not found at $csc"
    }

    $buildDir = Join-Path $repoRoot 'build'
    $distDir = Join-Path $repoRoot 'dist'
    $stagingDir = Join-Path $buildDir 'payload_staging'

    New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null

    $icoPath = Join-Path $repoRoot 'assets\EwwoNet.ico'
    $wintunPath = Join-Path $repoRoot 'assets\wintun.dll'
    $winDivertDllPath = Join-Path $repoRoot 'assets\WinDivert.dll'
    $winDivertSysPath = Join-Path $repoRoot 'assets\WinDivert64.sys'
    $cfgPath = Join-Path $repoRoot 'ewwonet_config.json'
    $dataDir = Join-Path $repoRoot 'data'

    if (-not (Test-Path $icoPath)) { throw "Missing $icoPath" }
    if (-not (Test-Path $wintunPath)) { throw "Missing $wintunPath" }
    if (-not (Test-Path $winDivertDllPath)) { throw "Missing $winDivertDllPath" }
    if (-not (Test-Path $winDivertSysPath)) { throw "Missing $winDivertSysPath" }
    if (-not (Test-Path $cfgPath)) { throw "Missing $cfgPath" }

    foreach ($signedAsset in @($wintunPath, $winDivertSysPath)) {
        $sig = Get-AuthenticodeSignature -FilePath $signedAsset
        if ($sig.Status -ne 'Valid') {
            throw "Signed asset check failed for $signedAsset (Authenticode status=$($sig.Status))"
        }
    }

    $coreExe = Join-Path $buildDir 'ewwonet_core.exe'
    if (-not $SkipCoreCheck) {
        if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
            $env:Path = [System.Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [System.Environment]::GetEnvironmentVariable('Path', 'User')
        }
        $sysoFile = Join-Path $repoRoot 'cmd\ewwonet\rsrc_windows_amd64.syso'
        $genSyso = Join-Path $repoRoot 'scripts\gen_syso.go'
        if (Test-Path $genSyso) {
            Write-Host "[0/4] Generating PE VersionInfo resource cmd\ewwonet\rsrc_windows_amd64.syso..."
            & go run $genSyso -version $version -company 'Ewwo' -product 'EwwoNet' -description 'EwwoNet Core Engine' -out $sysoFile
            if ($LASTEXITCODE -ne 0) {
                throw "gen_syso.go failed with exit code $LASTEXITCODE"
            }
        } elseif (-not (Test-Path $sysoFile)) {
            throw "Neither $genSyso nor prebuilt $sysoFile found for ewwonet_core.exe VersionInfo."
        }

        Write-Host "[0/4] Running Go unit tests strictly BEFORE compiling ewwonet_core.exe..."
        & go test -count=1 ./internal/... ./pkg/...
        if ($LASTEXITCODE -ne 0) {
            throw "go test failed with exit code $LASTEXITCODE — build aborted"
        }

        Write-Host "[0/4] Compiling ewwonet_core.exe v$version..."
        Remove-Item -Force $coreExe -ErrorAction SilentlyContinue
        $env:CGO_ENABLED = '0'
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        & go build -ldflags="-H=windowsgui -s -w -X ewwonet/internal/config.Version=$version" -o $coreExe ./cmd/ewwonet
        if ($LASTEXITCODE -ne 0) {
            throw "go build ./cmd/ewwonet failed with exit code $LASTEXITCODE"
        }
    }

    Write-Host "[1/4] Compiling EwwoNet.exe v$version..."
    $guiOut = Join-Path $buildDir 'EwwoNet.exe'
    $guiManifest = Join-Path $repoRoot 'ui\EwwoNet\app.manifest'
    $guiSources = @(
        (Join-Path $repoRoot 'ui\EwwoNet\Program.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\Program.NativeWinInet.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\Program.Helpers.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\Program.DnsRecovery.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\Program.ShortcutsAndUninstall.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\Program.TrayAndWatchdog.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\Program.Updater.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\Program.LifecycleCleanup.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.Layout.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.SettingsPanel.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.SettingsSync.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.PoolsAndApps.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.Telemetry.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.TelemetryView.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.Countries.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindow.Updater.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\MainWindowProxyBatch.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\CalibrationForm.cs'),
        (Join-Path $repoRoot 'ui\EwwoNet\AssemblyInfo.cs')
    )

    & $csc /nologo /warn:4 /warnaserror /target:winexe /platform:x64 /langversion:5 /optimize+ `
        "/win32icon:$icoPath" `
        "/win32manifest:$guiManifest" `
        /r:System.Web.Extensions.dll `
        /r:System.Windows.Forms.dll `
        /r:System.Drawing.dll `
        /r:Microsoft.CSharp.dll `
        /r:System.Core.dll `
        "/out:$guiOut" `
        @guiSources

    if ($LASTEXITCODE -ne 0) {
        throw "csc.exe failed compiling EwwoNet.exe with exit code $LASTEXITCODE"
    }

    Write-Host "[2/4] Staging payload.zip..."
    if (Test-Path $stagingDir) {
        Remove-Item -Recurse -Force $stagingDir
    }
    New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $stagingDir 'data') | Out-Null

    Copy-Item -Force $guiOut (Join-Path $stagingDir 'EwwoNet.exe')
    Copy-Item -Force $wintunPath (Join-Path $stagingDir 'wintun.dll')
    Copy-Item -Force $winDivertDllPath (Join-Path $stagingDir 'WinDivert.dll')
    Copy-Item -Force $winDivertSysPath (Join-Path $stagingDir 'WinDivert64.sys')
    Copy-Item -Force $icoPath (Join-Path $stagingDir 'EwwoNet.ico')
    Copy-Item -Force $cfgPath (Join-Path $stagingDir 'ewwonet_config.json')

    $coreExe = Join-Path $buildDir 'ewwonet_core.exe'
    if (Test-Path $coreExe) {
        Copy-Item -Force $coreExe (Join-Path $stagingDir 'ewwonet_core.exe')
    } elseif ($SkipCoreCheck) {
        Write-Warning "build\ewwonet_core.exe not found (-SkipCoreCheck enabled; packaging without core for smoke test)."
    } else {
        throw "Missing $coreExe. Build ewwonet_core.exe first or pass -SkipCoreCheck for UI/installer smoke compile."
    }

    $allowedDataFiles = @(
        'knowledge_base.json',
        'verified_overseas_pool.json',
        'working_sources.json',
        'working_desync_strategies.json',
        'working_desync_strategy.json',
        'working_dns_pool.json',
        'direct_apps.json'
    )
    if (Test-Path $dataDir) {
        Get-ChildItem -Path $dataDir -Filter '*.json' -File | Where-Object {
            ($allowedDataFiles -contains $_.Name) -and $_.Length -gt 0
        } | ForEach-Object {
            Copy-Item -Force $_.FullName (Join-Path (Join-Path $stagingDir 'data') $_.Name)
        }
    }

    $payloadZip = Join-Path $buildDir 'payload.zip'
    if (Test-Path $payloadZip) {
        Remove-Item -Force $payloadZip
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingDir, $payloadZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)

    # Validate cleanliness contract: single root wintun.dll, no bin/wintun.dll, no *.md, no *.bak/*.tmp
    $zip = [System.IO.Compression.ZipFile]::OpenRead($payloadZip)
    try {
        $entries = $zip.Entries | ForEach-Object { $_.FullName }
        if ($entries -match '(^|[\\/])bin[\\/]') {
            throw "payload.zip must NOT contain bin/ directory!"
        }
        if ($entries -match '\.(md|bak|tmp|old)$') {
            throw "payload.zip must NOT contain documentation or temporary files (.md/.bak/.tmp/.old)!"
        }
        $wintunEntries = @($entries | Where-Object { $_ -match '(^|[\\/])wintun\.dll$' })
        if ($wintunEntries.Count -ne 1 -or $wintunEntries[0] -ne 'wintun.dll') {
            throw "payload.zip must contain strictly a single root wintun.dll (found: $($wintunEntries -join ', '))"
        }
        $wdDllEntries = @($entries | Where-Object { $_ -match '(^|[\\/])WinDivert\.dll$' })
        if ($wdDllEntries.Count -ne 1 -or $wdDllEntries[0] -ne 'WinDivert.dll') {
            throw "payload.zip must contain strictly a single root WinDivert.dll (found: $($wdDllEntries -join ', '))"
        }
        $wdSysEntries = @($entries | Where-Object { $_ -match '(^|[\\/])WinDivert64\.sys$' })
        if ($wdSysEntries.Count -ne 1 -or $wdSysEntries[0] -ne 'WinDivert64.sys') {
            throw "payload.zip must contain strictly a single root WinDivert64.sys (found: $($wdSysEntries -join ', '))"
        }
        $reqEntries = @('EwwoNet.exe', 'EwwoNet.ico', 'ewwonet_config.json', 'WinDivert.dll', 'WinDivert64.sys')
        if (-not $SkipCoreCheck) {
            $reqEntries += 'ewwonet_core.exe'
        }
        foreach ($reqEntry in $reqEntries) {
            if ($entries -notcontains $reqEntry) {
                throw "payload.zip missing required root entry: $reqEntry"
            }
        }
    } finally {
        $zip.Dispose()
    }

    Write-Host "[3/4] Compiling EwwoNet_v${version}_Setup.exe..."
    $setupOut = Join-Path $distDir "EwwoNet_v${version}_Setup.exe"
    $setupManifest = Join-Path $repoRoot 'installer\EwwoNetSetup\app.manifest'
    $setupSources = @(
        (Join-Path $repoRoot 'installer\EwwoNetSetup\Program.cs'),
        (Join-Path $repoRoot 'installer\EwwoNetSetup\SetupForm.cs'),
        (Join-Path $repoRoot 'installer\EwwoNetSetup\AssemblyInfo.cs')
    )

    & $csc /nologo /warn:4 /warnaserror /target:winexe /platform:x64 /langversion:5 /optimize+ `
        "/win32icon:$icoPath" `
        "/win32manifest:$setupManifest" `
        "/resource:$payloadZip,payload.zip" `
        /r:System.Web.Extensions.dll `
        /r:System.IO.Compression.dll `
        /r:System.IO.Compression.FileSystem.dll `
        /r:System.Windows.Forms.dll `
        /r:System.Drawing.dll `
        /r:Microsoft.CSharp.dll `
        /r:System.Core.dll `
        "/out:$setupOut" `
        @setupSources

    if ($LASTEXITCODE -ne 0) {
        throw "csc.exe failed compiling EwwoNetSetup with exit code $LASTEXITCODE"
    }

    Remove-Item -Recurse -Force $stagingDir -ErrorAction SilentlyContinue

    Write-Host "[4/4] Done!"
    Write-Host "  GUI:      $guiOut"
    Write-Host "  Setup:    $setupOut"
}
finally {
    Pop-Location
}
