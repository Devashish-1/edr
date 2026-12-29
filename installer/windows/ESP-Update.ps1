[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Enable')][switch] $Enable,
    [Parameter(Mandatory, ParameterSetName = 'Disable')][switch] $Disable,
    [Parameter(Mandatory, ParameterSetName = 'Check')]
    [Parameter(Mandatory, ParameterSetName = 'Enable')][uri] $PackageUrl,
    [Parameter(Mandatory, ParameterSetName = 'Check')]
    [Parameter(Mandatory, ParameterSetName = 'Enable')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string] $PublisherSha256
)

$ErrorActionPreference = 'Stop'
$taskName = 'ESP Agent Updates'
$registryPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ESPAgent.Windows_is1'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'ESP updates require an elevated administrator or SYSTEM.'
}

if ($Disable) {
    $task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    if ($task) {
        if ($task.State -eq 'Running') { throw 'Wait for the ESP update check to finish, then retry.' }
        $task = Disable-ScheduledTask -InputObject $task
        if ($task.State -eq 'Running') { throw 'Wait for the ESP update check to finish, then retry.' }
        Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
    }
    return
}

if (-not $PackageUrl.IsAbsoluteUri -or $PackageUrl.Scheme -ne 'https' -or
    $PackageUrl.UserInfo -or $PackageUrl.Query -or $PackageUrl.Fragment -or
    $PackageUrl.AbsoluteUri -notmatch '\Ahttps://[a-zA-Z0-9._:/%~+@=-]+\z') {
    throw 'Specify a direct HTTPS package URL without credentials, a query, or a fragment.'
}

$installedFolder = Join-Path $env:ProgramFiles 'ESP Agent'
if ($PSScriptRoot -ne $installedFolder -or -not (Test-Path -LiteralPath (Join-Path $installedFolder 'esp-agent.exe'))) {
    throw 'Run the updater installed under Program Files by ESP Setup.'
}
$installed = [version](Get-ItemPropertyValue -LiteralPath $registryPath -Name DisplayVersion)

if ($Enable) {
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}" -PackageUrl "{1}" -PublisherSha256 {2}' -f $PSCommandPath, $PackageUrl.AbsoluteUri, $PublisherSha256
    $task = @{
        TaskName = $taskName
        TaskPath = '\'
        Action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments
        Trigger = New-ScheduledTaskTrigger -Daily -At '03:00' -RandomDelay (New-TimeSpan -Hours 3)
        Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew
        Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Description = 'Installs newer ESP Setup versions from the configured signed channel.'
    }
    Register-ScheduledTask @task -Force | Out-Null
    return
}

# Stage the executable outside directories writable by the agent service or standard users.
$package = Join-Path $installedFolder ("esp-update-{0}.exe" -f [guid]::NewGuid())
try {
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    & $curl --disable --proto '=https' --tlsv1.2 --fail --silent --show-error --max-time 300 --max-filesize 134217728 --output $package -- $PackageUrl.AbsoluteUri
    if ($LASTEXITCODE -ne 0) { throw "ESP update download failed ($LASTEXITCODE)." }
    if ((Get-Item -LiteralPath $package).Length -gt 128MB) { throw 'ESP update package exceeds the size limit.' }

    $signature = Get-AuthenticodeSignature -LiteralPath $package
    if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate) {
        throw 'ESP update does not have a valid Authenticode signature.'
    }
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $publisher = [BitConverter]::ToString($sha256.ComputeHash($signature.SignerCertificate.RawData)).Replace('-', '')
    } finally {
        $sha256.Dispose()
    }
    if ($publisher -ne $PublisherSha256) { throw 'ESP update publisher certificate does not match the configured pin.' }

    $info = (Get-Item -LiteralPath $package).VersionInfo
    if ($info.ProductName -ne 'ESP Endpoint Agent') { throw 'The signed package is not ESP Setup.' }
    $available = [version]$info.ProductVersion.Trim()
    if ($available -le $installed) { return }

    $setup = Start-Process -FilePath $package -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -WorkingDirectory $installedFolder -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw "ESP Setup failed ($($setup.ExitCode))." }
    if ([version](Get-ItemPropertyValue -LiteralPath $registryPath -Name DisplayVersion) -ne $available) {
        throw 'ESP Setup did not register the expected version.'
    }
} finally {
    if (Test-Path -LiteralPath $package) { Remove-Item -LiteralPath $package -Force }
}
