#requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $MsiPath,
    [Parameter(Mandatory = $true)]
    [ValidateSet('x86', 'x64', 'arm64')]
    [string] $Architecture,
    [Parameter(Mandatory = $true)][string] $Version
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$resolvedMsi = (Get-Item -LiteralPath $MsiPath -Force).FullName
if ((Get-AuthenticodeSignature -LiteralPath $resolvedMsi).Status -ne
    [Management.Automation.SignatureStatus]::NotSigned) {
    throw "MSI '$resolvedMsi' must be unsigned."
}

$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase($resolvedMsi, 0)

function Get-Scalar {
    param([Parameter(Mandatory = $true)][string] $Sql)
    $view = $database.OpenView($Sql)
    try {
        $null = $view.Execute()
        $record = $view.Fetch()
        if ($null -eq $record) { return $null }
        return ([string]$record.StringData(1)).Trim()
    }
    finally {
        $null = $view.Close()
    }
}

function Get-Rows {
    param([Parameter(Mandatory = $true)][string] $Sql)
    $view = $database.OpenView($Sql)
    $rows = [Collections.Generic.List[object[]]]::new()
    try {
        $null = $view.Execute()
        while ($null -ne ($record = $view.Fetch())) {
            $fieldCount = [int]$record.FieldCount()
            $row = [object[]]::new($fieldCount)
            for ($index = 1; $index -le $fieldCount; $index++) {
                $row[$index - 1] = $record.StringData($index)
            }
            $rows.Add($row)
        }
    }
    finally {
        $null = $view.Close()
    }
    return $rows.ToArray()
}

try {
    $actualProductVersion = Get-Scalar "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductVersion'"
    if ([string]$actualProductVersion -cne $Version) {
        throw "MSI ProductVersion '$actualProductVersion' does not match requested version '$Version'."
    }
    $actualArchitecture = Get-Scalar "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='PROXIFYREARCHITECTURE'"
    if ([string]$actualArchitecture -cne $Architecture) {
        throw "MSI architecture '$actualArchitecture' does not match requested architecture '$Architecture'."
    }
    if ([string](Get-Scalar "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='UpgradeCode'") -cne
        '{309431B2-9478-43FE-8CB6-EB289306C64C}') {
        throw 'MSI UpgradeCode changed unexpectedly.'
    }

    $requiredFiles = @(
        'ProxiFyre.exe',
        'ProxiFyre.exe.config',
        'ProxiFyreUI.exe',
        'ProxiFyreUI.exe.config',
        'ProxiFyreUI.Managed.dll',
        'ProxiFyre.Configuration.dll',
        'socksify.dll',
        'Newtonsoft.Json.dll',
        'NLog.dll',
        'Topshelf.dll',
        'NLog.config',
        'app-config.sample.json'
    )
    $actualFiles = @(Get-Rows 'SELECT `FileName` FROM `File`' | ForEach-Object {
        ([string]$_[0] -split '\|')[-1]
    } | Sort-Object)
    $expectedFiles = @($requiredFiles | Sort-Object)
    if (Compare-Object -ReferenceObject $expectedFiles -DifferenceObject $actualFiles) {
        throw "MSI file table differs from the closed runtime allowlist: $($actualFiles -join ', ')."
    }
    if ($actualFiles -contains 'app-config.json') {
        throw 'The live app-config.json must remain user-owned and outside the MSI File table.'
    }

    $licenseRtf = Get-Scalar (
        "SELECT ``Text`` FROM ``Control`` WHERE ``Dialog_``='LicenseAgreementDlg' " +
        "AND ``Control``='LicenseText'")
    if ([string]::IsNullOrWhiteSpace($licenseRtf) -or
        $licenseRtf -notmatch 'GNU AFFERO GENERAL PUBLIC LICENSE' -or
        $licenseRtf -notmatch 'Remote Network Interaction' -or
        $licenseRtf -notmatch 'END OF TERMS AND CONDITIONS') {
        throw 'The MSI must embed the complete repository AGPL-3.0 license text.'
    }

    $serviceRow = @(Get-Rows "SELECT ``ServiceType``, ``StartType``, ``ErrorControl``, ``Dependencies``, ``StartName`` FROM ``ServiceInstall`` WHERE ``Name``='ProxiFyreService'")
    if ($serviceRow.Count -ne 1 -or [int]$serviceRow[0][0] -ne 16 -or
        [int]$serviceRow[0][1] -ne 3 -or [int]$serviceRow[0][2] -ne 32769 -or
        [string]$serviceRow[0][3] -notmatch 'NDISRD' -or
        [string]$serviceRow[0][4] -cne 'LocalSystem') {
        throw 'ProxiFyreService must be a vital, demand-start LocalSystem own-process service that depends on NDISRD.'
    }
    $serviceEvents = [int](Get-Scalar "SELECT ``Event`` FROM ``ServiceControl`` WHERE ``Name``='ProxiFyreService'")
    if ($serviceEvents -ne 162) {
        throw 'ProxiFyreService must stop for install/uninstall and be removed only during uninstall.'
    }

    # Issue #199: a major upgrade removes the old service registration before
    # InstallServices recreates it as demand-start, so the previous start type
    # is captured during AppSearch and reapplied after InstallServices.
    $serviceKey = 'SYSTEM\CurrentControlSet\Services\ProxiFyreService'
    $expectedStartTypeSearches = @{
        'ProxiFyreServiceStartSearch' = @('PROXIFYRE_SERVICE_START', 'Start')
        'ProxiFyreServiceDelayedAutostartSearch' = @('PROXIFYRE_SERVICE_DELAYED_AUTOSTART', 'DelayedAutostart')
    }
    $expectedLocatorType = if ($Architecture -eq 'x86') { 2 } else { 18 }
    foreach ($signature in $expectedStartTypeSearches.Keys) {
        $propertyName, $valueName = $expectedStartTypeSearches[$signature]
        $locatorRows = @(Get-Rows "SELECT ``Root``, ``Key``, ``Name``, ``Type`` FROM ``RegLocator`` WHERE ``Signature_``='$signature'")
        $appSearchRows = @(Get-Rows "SELECT ``Property`` FROM ``AppSearch`` WHERE ``Signature_``='$signature'")
        if ($locatorRows.Count -ne 1 -or [int]$locatorRows[0][0] -ne 2 -or
            [string]$locatorRows[0][1] -cne $serviceKey -or
            [string]$locatorRows[0][2] -cne $valueName -or
            [int]$locatorRows[0][3] -ne $expectedLocatorType -or
            $appSearchRows.Count -ne 1 -or [string]$appSearchRows[0][0] -cne $propertyName) {
            throw "The MSI must read the existing ProxiFyreService $valueName value into $propertyName with a native raw registry search."
        }
    }
    $securePropertyList = [string](Get-Scalar "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='SecureCustomProperties'")
    $secureProperties = @($securePropertyList -split ';')
    if ($secureProperties -cnotcontains 'PROXIFYRE_SERVICE_START' -or
        $secureProperties -cnotcontains 'PROXIFYRE_SERVICE_DELAYED_AUTOSTART') {
        throw 'The captured service start-type properties must be secure.'
    }

    $expectedQuietExecBinary = switch ($Architecture) {
        'x86' { 'Wix4UtilCA_X86' }
        'x64' { 'Wix4UtilCA_X64' }
        'arm64' { 'Wix4UtilCA_A64' }
    }
    $expectedToolFolder = if ($Architecture -eq 'x86') { '[SystemFolder]' } else { '[System64Folder]' }

    function Get-CustomActionRow {
        param([Parameter(Mandatory = $true)][string] $Action)
        return @(Get-Rows "SELECT ``Type``, ``Source``, ``Target`` FROM ``CustomAction`` WHERE ``Action``='$Action'")
    }
    function Get-SequenceRow {
        param(
            [Parameter(Mandatory = $true)][string] $Table,
            [Parameter(Mandatory = $true)][string] $Action)
        return @(Get-Rows "SELECT ``Condition``, ``Sequence`` FROM ``$Table`` WHERE ``Action``='$Action'")
    }
    function Get-StandardActionSequence {
        param(
            [Parameter(Mandatory = $true)][string] $Table,
            [Parameter(Mandatory = $true)][string] $Action)
        $row = @(Get-SequenceRow -Table $Table -Action $Action)
        if ($row.Count -ne 1) { throw "$Table does not schedule $Action." }
        return [int]$row[0][1]
    }

    # The captured values are public so they cross the UI-to-server handoff,
    # which also makes them settable on the command line. Each sequence must
    # clear them, unconditionally and before AppSearch, by formatting a
    # never-defined property to an empty value.
    $unsetProperty = 'ProxiFyreServiceStartUnset'
    $authoredStartTypeProperties = @(Get-Rows (
        "SELECT ``Property`` FROM ``Property`` WHERE ``Property``='PROXIFYRE_SERVICE_START' OR " +
        "``Property``='PROXIFYRE_SERVICE_DELAYED_AUTOSTART' OR ``Property``='$unsetProperty' OR " +
        "``Property``='ProxiFyreServiceStartTypeCommand'"))
    if ($authoredStartTypeProperties.Count -ne 0) {
        throw 'The service start-type properties must not have authored defaults.'
    }
    $expectedClearActions = @{
        'ClearProxiFyreServiceStart' = 'PROXIFYRE_SERVICE_START'
        'ClearProxiFyreServiceDelayedAutostart' = 'PROXIFYRE_SERVICE_DELAYED_AUTOSTART'
    }
    foreach ($clearAction in $expectedClearActions.Keys) {
        $clearRows = @(Get-CustomActionRow -Action $clearAction)
        if ($clearRows.Count -ne 1 -or [int]$clearRows[0][0] -ne 51 -or
            [string]$clearRows[0][1] -cne $expectedClearActions[$clearAction] -or
            [string]$clearRows[0][2] -cne "[$unsetProperty]") {
            throw "The MSI must clear $($expectedClearActions[$clearAction]) with an empty formatted value."
        }
        foreach ($table in @('InstallUISequence', 'InstallExecuteSequence')) {
            $clearSequence = @(Get-SequenceRow -Table $table -Action $clearAction)
            if ($clearSequence.Count -ne 1 -or
                -not [string]::IsNullOrEmpty([string]$clearSequence[0][0]) -or
                [int]$clearSequence[0][1] -ge (Get-StandardActionSequence -Table $table -Action 'AppSearch')) {
                throw "$table must clear $($expectedClearActions[$clearAction]) unconditionally before AppSearch."
            }
        }
    }

    $restoreAction = 'RestoreProxiFyreServiceStartType'
    $removeRollbackAction = 'RollbackProxiFyreServiceStartTypeOnRemove'
    $reinstallRollbackAction = 'RollbackProxiFyreServiceStartTypeOnReinstall'
    $commandProperty = 'ProxiFyreServiceStartTypeCommand'
    $executeTable = 'InstallExecuteSequence'
    $installInitializeSequence = Get-StandardActionSequence -Table $executeTable -Action 'InstallInitialize'
    $removeExistingProductsSequence = Get-StandardActionSequence -Table $executeTable -Action 'RemoveExistingProducts'
    $deleteServicesSequence = Get-StandardActionSequence -Table $executeTable -Action 'DeleteServices'
    $installServicesSequence = Get-StandardActionSequence -Table $executeTable -Action 'InstallServices'
    $startServicesSequence = Get-StandardActionSequence -Table $executeTable -Action 'StartServices'
    if ($removeExistingProductsSequence -le $installInitializeSequence -or
        $removeExistingProductsSequence -ge $deleteServicesSequence) {
        throw 'RemoveExistingProducts must stay between InstallInitialize and DeleteServices.'
    }

    # Type bits: Dll + BinaryData (1), Continue (64), InScript (1024),
    # NoImpersonate (2048); a rollback action adds Rollback (256).
    $deferredActions = @(
        @{ Action = $restoreAction; Type = 3137; Kind = 'deferred' },
        @{ Action = $removeRollbackAction; Type = 3393; Kind = 'rollback' },
        @{ Action = $reinstallRollbackAction; Type = 3393; Kind = 'rollback' }
    )
    foreach ($deferred in $deferredActions) {
        $actionRows = @(Get-CustomActionRow -Action $deferred.Action)
        if ($actionRows.Count -ne 1 -or [int]$actionRows[0][0] -ne $deferred.Type -or
            [string]$actionRows[0][1] -cne $expectedQuietExecBinary -or
            [string]$actionRows[0][2] -cne 'WixQuietExec') {
            throw "$($deferred.Action) must be a $($deferred.Kind), no-impersonate, non-failing WixQuietExec action."
        }
    }

    # A rollback action undoes what follows it, so each one must come right
    # before the action it protects: during rollback it then runs after that
    # action has re-registered or reconfigured the service. Neither may sit
    # between InstallInitialize and RemoveExistingProducts (ICE63).
    $scheduledActions = @(
        @{ Action = $restoreAction; After = $installServicesSequence; Before = $startServicesSequence; Name = 'after InstallServices and before StartServices' },
        @{ Action = $removeRollbackAction; After = $removeExistingProductsSequence; Before = $deleteServicesSequence; Name = 'after RemoveExistingProducts and before DeleteServices' },
        @{ Action = $reinstallRollbackAction; After = $deleteServicesSequence; Before = $installServicesSequence; Name = 'after DeleteServices and before InstallServices' }
    )
    $actionSequences = @{}
    foreach ($scheduled in $scheduledActions) {
        $sequenceRow = @(Get-SequenceRow -Table $executeTable -Action $scheduled.Action)
        if ($sequenceRow.Count -ne 1 -or [string]$sequenceRow[0][0] -cne $scheduled.Action -or
            [int]$sequenceRow[0][1] -le $scheduled.After -or
            [int]$sequenceRow[0][1] -ge $scheduled.Before) {
            throw "$($scheduled.Action) must run $($scheduled.Name), only when its command was selected."
        }
        $actionSequences[$scheduled.Action] = [int]$sequenceRow[0][1]
    }

    $copySetters = @{
        $removeRollbackAction = 'ProxiFyreServiceStartTypeCommand AND REMOVE~="ALL" AND ($EngineComponent = 2)'
        $reinstallRollbackAction = 'ProxiFyreServiceStartTypeCommand AND Installed AND NOT (REMOVE~="ALL") AND ($EngineComponent = 3)'
        $restoreAction = 'ProxiFyreServiceStartTypeCommand AND NOT (REMOVE~="ALL") AND ($EngineComponent = 3)'
    }
    $copySetterSequences = @()
    foreach ($targetAction in $copySetters.Keys) {
        $copySetter = "Set$targetAction"
        $copyRows = @(Get-CustomActionRow -Action $copySetter)
        $copySequence = @(Get-SequenceRow -Table $executeTable -Action $copySetter)
        if ($copyRows.Count -ne 1 -or [int]$copyRows[0][0] -ne 51 -or
            [string]$copyRows[0][1] -cne $targetAction -or
            [string]$copyRows[0][2] -cne "[$commandProperty]" -or
            $copySequence.Count -ne 1 -or [string]$copySequence[0][0] -cne $copySetters[$targetAction] -or
            [int]$copySequence[0][1] -ge $actionSequences[$targetAction]) {
            throw "The MSI must pass the selected start-type command to $targetAction as CustomActionData."
        }
        $copySetterSequences += [int]$copySequence[0][1]
    }
    $firstCopySetterSequence = ($copySetterSequences | Measure-Object -Minimum).Minimum

    $commonSelectionCondition = '(WIX_UPGRADE_DETECTED OR Installed)'
    $expectedSetters = @{
        'SetProxiFyreServiceStartTypeCommandAuto' = @('auto', "$commonSelectionCondition AND PROXIFYRE_SERVICE_START = ""#2"" AND NOT (PROXIFYRE_SERVICE_DELAYED_AUTOSTART = ""#1"")")
        'SetProxiFyreServiceStartTypeCommandDelayedAuto' = @('delayed-auto', "$commonSelectionCondition AND PROXIFYRE_SERVICE_START = ""#2"" AND PROXIFYRE_SERVICE_DELAYED_AUTOSTART = ""#1""")
        'SetProxiFyreServiceStartTypeCommandDisabled' = @('disabled', "$commonSelectionCondition AND PROXIFYRE_SERVICE_START = ""#4""")
    }
    foreach ($setter in $expectedSetters.Keys) {
        $startValue, $condition = $expectedSetters[$setter]
        # msidbCustomActionTypeTextData + msidbCustomActionTypeProperty (51).
        $setterRows = @(Get-CustomActionRow -Action $setter)
        $setterSequence = @(Get-SequenceRow -Table $executeTable -Action $setter)
        if ($setterRows.Count -ne 1 -or [int]$setterRows[0][0] -ne 51 -or
            [string]$setterRows[0][1] -cne $commandProperty -or
            [string]$setterRows[0][2] -cne """$($expectedToolFolder)sc.exe"" config ProxiFyreService start= $startValue" -or
            $setterSequence.Count -ne 1 -or [string]$setterSequence[0][0] -cne $condition -or
            [int]$setterSequence[0][1] -le $removeExistingProductsSequence -or
            [int]$setterSequence[0][1] -ge $firstCopySetterSequence) {
            throw "The MSI must select the '$startValue' start-type command only for a matching previous service configuration."
        }
    }

    $shortcuts = @(Get-Rows 'SELECT `Name`, `Target` FROM `Shortcut`')
    if ($shortcuts.Count -ne 2 -or @($shortcuts | Where-Object { $_[1] -notmatch 'ProxiFyreUI\.exe' }).Count -ne 0) {
        throw 'Both installer shortcuts must launch ProxiFyreUI.exe.'
    }

    $tableNames = @(Get-Rows 'SELECT `Name` FROM `_Tables`' | ForEach-Object { [string]$_[0] })
    $firewallTable = @($tableNames | Where-Object { $_ -match 'FirewallException$' })
    if ($firewallTable.Count -ne 1) {
        throw 'The MSI must contain exactly one WiX firewall-exception table.'
    }
    $firewallRows = @(Get-Rows (
        "SELECT ``Name``, ``RemoteAddresses``, ``Port``, ``Protocol``, ``Program``, " +
        "``Attributes``, ``Profile``, ``Direction``, ``EdgeTraversal``, ``RemotePort`` " +
        "FROM ``$($firewallTable[0])``"))
    $protocols = @($firewallRows | ForEach-Object { [int]$_[3] } | Sort-Object)
    $invalidFirewallRows = @($firewallRows | Where-Object {
        [string]$_[1] -cne '*' -or -not [string]::IsNullOrEmpty([string]$_[2]) -or
        [string]$_[4] -cne '[#ProxiFyreEngineFile]' -or [int]$_[5] -ne 0 -or
        [int]$_[6] -ne [int]::MaxValue -or [int]$_[7] -ne 1 -or
        [int]$_[8] -ne 0 -or -not [string]::IsNullOrEmpty([string]$_[9])
    })
    if ($firewallRows.Count -ne 2 -or $invalidFirewallRows.Count -ne 0 -or
        $protocols[0] -ne 6 -or $protocols[1] -ne 17) {
        throw 'The MSI must own exactly the program-scoped TCP and UDP inbound rules for ProxiFyre.exe.'
    }

    $launchConditions = @(Get-Rows 'SELECT `Condition`, `Description` FROM `LaunchCondition`')
    $launchText = @($launchConditions | ForEach-Object { $_ -join ' ' }) -join "`n"
    if ($launchText -notmatch 'Windows 7 SP1' -or
        $launchText -notmatch 'VersionNT > 601' -or
        $launchText -notmatch 'ServicePackLevel >= 1') {
        throw 'The standalone MSI must reject Windows 7 RTM with an actionable update message.'
    }
    if ($launchText -notmatch 'Windows Packet Filter' -or
        $launchText -notmatch 'WPF_SERVICE_IMAGE' -or
        $launchText -notmatch 'WPF_DRIVER64_COMPATIBLE' -or
        $launchText -notmatch 'WPF_DRIVER32_COMPATIBLE' -or
        $launchText -match 'WPF_PRODUCT_FOUND') {
        throw 'The standalone MSI does not expose its Windows Packet Filter prerequisite condition.'
    }

    $visualCppLaunchConditions = @($launchConditions | Where-Object {
        [string]$_[1] -match 'Microsoft Visual C\+\+'
    })
    $expectedVisualCppLaunchCondition =
        'Installed OR (BURNMSIINSTALL = 1 AND PROXIFYRE_SETUP_CHAIN = 1) OR (UCRT_BASE_COMPATIBLE AND VC_MSVCP140_COMPATIBLE AND VC_ATOMIC_WAIT_COMPATIBLE AND VC_VCRUNTIME140_COMPATIBLE'
    if ($Architecture -eq 'x64') {
        $expectedVisualCppLaunchCondition += ' AND VC_VCRUNTIME140_1_COMPATIBLE'
    }
    $expectedVisualCppLaunchCondition += ')'
    $routingMarkerLaunchConditions = @($launchConditions | Where-Object {
        [string]$_[0] -match 'BURNMSIINSTALL|PROXIFYRE_SETUP_CHAIN'
    })
    if ($visualCppLaunchConditions.Count -ne 1 -or
        [string]$visualCppLaunchConditions[0][0] -cne
            $expectedVisualCppLaunchCondition -or
        $routingMarkerLaunchConditions.Count -ne 1 -or
        [string]$routingMarkerLaunchConditions[0][0] -cne
            $expectedVisualCppLaunchCondition) {
        throw 'The standalone MSI does not enforce its architecture-specific Visual C++ runtime prerequisite.'
    }
    $authoredRoutingProperties = @(Get-Rows (
        "SELECT ``Property``, ``Value`` FROM ``Property`` WHERE ``Property``='BURNMSIINSTALL' OR ``Property``='PROXIFYRE_SETUP_CHAIN'"))
    if ($authoredRoutingProperties.Count -ne 0) {
        throw 'Bundle routing markers must not have defaults in the standalone MSI.'
    }

    $windowsPacketFilterSignatures = @(Get-Rows 'SELECT `FileName`, `MinVersion`, `MaxVersion` FROM `Signature`' |
        Where-Object { (([string]$_[0] -split '\|')[-1]) -ceq 'ndisrd.sys' })
    if ($windowsPacketFilterSignatures.Count -ne 2 -or
        @($windowsPacketFilterSignatures | Where-Object {
            [string]$_[1] -cne '3.6.0.65535' -or
            [string]$_[2] -cne '3.999.65535.65535'
        }).Count -ne 0) {
        throw 'The MSI Windows Packet Filter searches do not encode the supported 3.6.1-through-3.x range.'
    }

    $expectedVisualCppFiles = @('msvcp140.dll', 'msvcp140_atomic_wait.dll',
        'vcruntime140.dll')
    if ($Architecture -eq 'x64') { $expectedVisualCppFiles += 'vcruntime140_1.dll' }
    $visualCppSignatures = @(Get-Rows 'SELECT `FileName`, `MinVersion` FROM `Signature`' |
        Where-Object { $expectedVisualCppFiles -contains (([string]$_[0] -split '\|')[-1]) })
    if ($visualCppSignatures.Count -ne $expectedVisualCppFiles.Count -or
        @($visualCppSignatures | Where-Object {
            [string]$_[1] -cne '14.44.35210.65535'
        }).Count -ne 0) {
        throw 'The MSI Visual C++ runtime file/version searches differ from the native dependency floor.'
    }

    # ucrtbase.dll is deliberately a presence-only search. msiexec.exe is not
    # manifested for Windows 8.1/10, so AppSearch sees a system-directory file
    # with version 10.0.x as 6.2.x and any 10.0.* MinVersion rejects every
    # Windows 10/11 ucrtbase.dll (observed as a 1603 at LaunchConditions). The
    # in-process check below cannot catch this because the manifested host
    # process reads the real version, so pin the table shape instead.
    $universalCrtSignatures = @(Get-Rows (
        'SELECT `FileName`, `MinVersion`, `MaxVersion`, `MinSize`, `MaxSize`, `MinDate`, `MaxDate`, `Languages` FROM `Signature`') |
        Where-Object { (([string]$_[0] -split '\|')[-1]) -ceq 'ucrtbase.dll' })
    if ($universalCrtSignatures.Count -ne 1 -or
        @(1..7 | Where-Object {
            -not [string]::IsNullOrEmpty([string]$universalCrtSignatures[0][$_])
        }).Count -ne 0) {
        throw 'The MSI Universal CRT search must be presence-only: msiexec reports system-directory 10.0.x file versions as 6.2.x, so a MinVersion/MaxVersion/size/date/language filter rejects Windows 10 and later.'
    }

    $expectedVisualCppDirectoryPath = if ($Architecture -eq 'x86') {
        '[SystemFolder]'
    }
    else { '[System64Folder]' }
    $expectedVisualCppDirectoryIds = @(
        'UniversalCrtDirectorySearch',
        'VisualCppMsvcp140DirectorySearch',
        'VisualCppAtomicWaitDirectorySearch',
        'VisualCppVcruntime140DirectorySearch'
    )
    if ($Architecture -eq 'x64') {
        $expectedVisualCppDirectoryIds += 'VisualCppVcruntime1401DirectorySearch'
    }
    $visualCppDirectoryRows = @(Get-Rows 'SELECT `Signature_`, `Path`, `Depth` FROM `DrLocator`' |
        Where-Object { $expectedVisualCppDirectoryIds -contains [string]$_[0] })
    if ($visualCppDirectoryRows.Count -ne $expectedVisualCppDirectoryIds.Count -or
        @($visualCppDirectoryRows | Where-Object {
            [string]$_[1] -cne $expectedVisualCppDirectoryPath -or
            [int]$_[2] -ne 0
        }).Count -ne 0) {
        throw "The MSI Visual C++ searches must target the native $Architecture system directory."
    }

    # Exercise the real AppSearch implementation when this x64 validation host
    # can satisfy the x86/x64 floor. The static table assertions above cover
    # cross-builds; this catches Windows Installer path/language behavior that
    # table inspection alone cannot prove.
    if (($Architecture -eq 'x86' -or $Architecture -eq 'x64') -and
        [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq
            [Runtime.InteropServices.Architecture]::X64) {
        $systemFolder = if ($Architecture -eq 'x86') {
            [Environment+SpecialFolder]::SystemX86
        }
        else { [Environment+SpecialFolder]::System }
        $systemDirectory = [Environment]::GetFolderPath($systemFolder)
        $runtimeNames = @('ucrtbase.dll', 'msvcp140.dll', 'msvcp140_atomic_wait.dll',
            'vcruntime140.dll')
        $runtimeProperties = @('UCRT_BASE_COMPATIBLE', 'VC_MSVCP140_COMPATIBLE',
            'VC_ATOMIC_WAIT_COMPATIBLE', 'VC_VCRUNTIME140_COMPATIBLE')
        if ($Architecture -eq 'x64') {
            $runtimeNames += 'vcruntime140_1.dll'
            $runtimeProperties += 'VC_VCRUNTIME140_1_COMPATIBLE'
        }
        $hostHasRuntimeFloor = @($runtimeNames | Where-Object {
            $runtimePath = Join-Path $systemDirectory $_
            if (-not [IO.File]::Exists($runtimePath)) { return $true }
            # ucrtbase.dll is searched by presence only (see above).
            if ($_ -ceq 'ucrtbase.dll') { return $false }
            $minimumVersion = [Version]'14.44.35211.0'
            $versionInfo = (Get-Item -LiteralPath $runtimePath).VersionInfo
            $actualVersion = [Version]::new(
                $versionInfo.FileMajorPart,
                $versionInfo.FileMinorPart,
                $versionInfo.FileBuildPart,
                $versionInfo.FilePrivatePart)
            $actualVersion -lt $minimumVersion
        }).Count -eq 0
        if ($hostHasRuntimeFloor) {
            $session = $installer.OpenPackage($resolvedMsi, 0)
            try {
                if ([int]$session.DoAction('AppSearch') -ne 1) {
                    throw 'Windows Installer AppSearch did not complete successfully.'
                }
                if (@($runtimeProperties | Where-Object {
                    [string]::IsNullOrWhiteSpace([string]$session.Property($_))
                }).Count -ne 0) {
                    throw "The $Architecture MSI did not recognize the compatible runtime installed on the validation host."
                }
            }
            finally {
                [Runtime.InteropServices.Marshal]::FinalReleaseComObject($session) |
                    Out-Null
            }
        }
    }

    $template = [string]$database.SummaryInformation(0).Property(7)
    $expectedTemplate = switch ($Architecture) {
        'x86' { 'Intel' }
        'x64' { 'x64' }
        'arm64' { 'Arm64' }
    }
    if (-not $template.StartsWith($expectedTemplate, [StringComparison]::OrdinalIgnoreCase)) {
        throw "MSI summary template '$template' does not identify $Architecture."
    }
}
finally {
    [Runtime.InteropServices.Marshal]::FinalReleaseComObject($database) | Out-Null
    [Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer) | Out-Null
}

Write-Output "Validated ProxiFyre $Version $Architecture MSI authoring and unsigned state."
