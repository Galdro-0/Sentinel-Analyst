# À lancer uniquement dans Windows Sandbox via wsb exec, jamais sur l'hôte.
# Collecte locale d'un scénario bénin fixe ; aucun échantillon externe n'est lancé.
$ErrorActionPreference = 'Stop'
$labSessionId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$labOutput = Join-Path 'C:\Lab\Rapports' $labSessionId
$labWork = Join-Path $env:TEMP ('AgentIA-Demo-' + $labSessionId)
$labProcmon = 'C:\Lab\Outils\ProcessMonitor\Procmon64.exe'
$labMetadata = [ordered]@{
    session_id = $labSessionId
    started_utc = [DateTime]::UtcNow.ToString('o')
    scenario = 'creation_lecture_modification_fichier_benin'
    declared_benign = $true
    collection_mode = 'real_windows_sandbox_procmon'
    sandbox_configuration = 'existing_session_network_configuration_not_verified'
    collector_pid = $PID
    user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    work_directory = $labWork
    status = 'starting'
}
New-Item -ItemType Directory -Path $labOutput | Out-Null
$labManifest = Join-Path $labOutput 'manifest.json'
function Save-LabManifest {
    $labMetadata | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $labManifest -Encoding UTF8
}
Save-LabManifest
try {
    if (-not (Test-Path -LiteralPath $labProcmon)) { throw 'Process Monitor introuvable dans le dossier partagé.' }
    $labSignature = Get-AuthenticodeSignature -LiteralPath $labProcmon
    if ($labSignature.Status -ne 'Valid' -or $labSignature.SignerCertificate.Subject -notlike '*Microsoft Corporation*') {
        throw 'Signature Microsoft de Process Monitor non validée.'
    }
    $labMetadata.procmon_version = (Get-Item -LiteralPath $labProcmon).VersionInfo.FileVersion
    $labMetadata.procmon_sha256 = (Get-FileHash -LiteralPath $labProcmon -Algorithm SHA256).Hash.ToLowerInvariant()
    if (Get-Process -Name Procmon,Procmon64,Procmon64a -ErrorAction SilentlyContinue) {
        throw 'Une capture Procmon existe déjà dans cette sandbox ; aucune capture existante ne sera arrêtée.'
    }
    $labPmlLocal = Join-Path $env:TEMP ($labSessionId + '.pml')
    $labCsvLocal = Join-Path $env:TEMP ($labSessionId + '.csv')
    $labCapture = Start-Process -FilePath $labProcmon -ArgumentList @('/AcceptEula', '/Quiet', '/Minimized', '/BackingFile', $labPmlLocal) -WindowStyle Hidden -PassThru
    $labMetadata.status = 'capture_starting'
    Save-LabManifest
    Start-Sleep -Seconds 5
    $labCapture.Refresh()
    if ($labCapture.HasExited -and $labCapture.ExitCode -ne 0) {
        throw ('Process Monitor ne démarre pas, code ' + $labCapture.ExitCode)
    }
    $labMetadata.scenario_started_utc = [DateTime]::UtcNow.ToString('o')
    New-Item -ItemType Directory -Path $labWork | Out-Null
    $labDemoFile = Join-Path $labWork 'demonstration.txt'
    'Démonstration pédagogique bénigne : création du fichier.' | Set-Content -LiteralPath $labDemoFile -Encoding UTF8
    $labReadBack = Get-Content -LiteralPath $labDemoFile -Raw
    'Deuxième ligne : modification volontaire du fichier de test.' | Add-Content -LiteralPath $labDemoFile -Encoding UTF8
    $labMetadata.demo_file = $labDemoFile
    $labMetadata.demo_sha256 = (Get-FileHash -LiteralPath $labDemoFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $labMetadata.scenario_finished_utc = [DateTime]::UtcNow.ToString('o')
    Start-Sleep -Seconds 2
    $labStop = Start-Process -FilePath $labProcmon -ArgumentList @('/AcceptEula', '/Terminate', '/Quiet') -WindowStyle Hidden -PassThru
    if (-not $labStop.WaitForExit(30000)) { throw 'Délai dépassé pour arrêter la capture créée par ce script.' }
    Start-Sleep -Seconds 2
    if (-not (Test-Path -LiteralPath $labPmlLocal)) { throw 'Aucun fichier PML produit.' }
    Copy-Item -LiteralPath $labPmlLocal -Destination (Join-Path $labOutput 'capture.pml')
    $labMetadata.status = 'exporting_csv'
    Save-LabManifest
    $labExport = Start-Process -FilePath $labProcmon -ArgumentList @('/AcceptEula', '/Quiet', '/OpenLog', $labPmlLocal, '/SaveAs', $labCsvLocal) -WindowStyle Hidden -PassThru
    if (-not $labExport.WaitForExit(60000)) { throw 'Délai dépassé pour exporter le CSV.' }
    if ($labExport.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $labCsvLocal)) { throw 'Export CSV absent ou échoué.' }
    Copy-Item -LiteralPath $labCsvLocal -Destination (Join-Path $labOutput 'capture.csv')
    $labMetadata.pml_sha256 = (Get-FileHash -LiteralPath (Join-Path $labOutput 'capture.pml') -Algorithm SHA256).Hash.ToLowerInvariant()
    $labMetadata.csv_sha256 = (Get-FileHash -LiteralPath (Join-Path $labOutput 'capture.csv') -Algorithm SHA256).Hash.ToLowerInvariant()
    $labMetadata.status = 'success'
} catch {
    $labMetadata.status = 'error'
    $labMetadata.error = $_.Exception.Message
} finally {
    $labMetadata.finished_utc = [DateTime]::UtcNow.ToString('o')
    Save-LabManifest
}
