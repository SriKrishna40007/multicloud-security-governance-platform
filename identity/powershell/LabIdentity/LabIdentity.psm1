Set-StrictMode -Version Latest
$script:Ext = 'urn:lab:scim:schemas:extension:identity:1.0'
$script:Ctx = $null

function Write-AuditEvent {
    param([string]$Action, [string]$UserName, [hashtable]$Detail = @{})
    if (-not $script:Ctx -or -not $script:Ctx.AuditPath) { return }
    $evt = [ordered]@{ timeUtc = (Get-Date).ToUniversalTime().ToString('o'); action = $Action; userName = $UserName; detail = $Detail }
    ($evt | ConvertTo-Json -Compress -Depth 5) | Add-Content -LiteralPath $script:Ctx.AuditPath
}

function Invoke-Scim {
    param([string]$Method, [string]$Path, $Body)
    $uri = "$($script:Ctx.BaseUri.TrimEnd('/'))$Path"
    $p = @{ Method = $Method; Uri = $uri; Headers = @{ Authorization = "Bearer $($script:Ctx.Token)" }; ContentType = 'application/json' }
    if ($null -ne $Body) { $p.Body = ($Body | ConvertTo-Json -Depth 8) }
    try { Invoke-RestMethod @p } catch {
        $status = $_.Exception.Response.StatusCode.value__
        throw "SCIM $Method $Path failed with HTTP ${status}: $($_.ErrorDetails.Message)"
    }
}

function Get-ScimUser {
    param([string]$UserName)
    $r = Invoke-Scim -Method GET -Path ('/scim/v2/Users?filter=' + [uri]::EscapeDataString("userName eq `"$UserName`""))
    if ($r.totalResults -eq 0) { throw "User '$UserName' not found." }
    $r.Resources[0]
}

function Connect-LabIdp {
    <#
    .SYNOPSIS Sets the SCIM endpoint, bearer token, role policy and audit log path for this session.
    .PARAMETER BaseUri SCIM server base URI.  .PARAMETER Token Bearer token (kept in memory only).
    .PARAMETER PolicyPath Path to roles.json.  .PARAMETER AuditPath Optional JSON-lines audit log.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][uri]$BaseUri, [Parameter(Mandatory)][string]$Token,
          [Parameter(Mandatory)][ValidateScript({ Test-Path $_ })][string]$PolicyPath, [string]$AuditPath)
    $script:Ctx = @{ BaseUri = $BaseUri.AbsoluteUri; Token = $Token; Policy = (Get-Content -Raw $PolicyPath | ConvertFrom-Json); AuditPath = $AuditPath }
}

function New-LabUser {
    <# .SYNOPSIS Joiner: creates a user and assigns birthright roles for the department. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9._-]{2,30}$')][string]$UserName,
          [Parameter(Mandatory)][string]$DisplayName, [Parameter(Mandatory)][string]$Department, [Parameter(Mandatory)][string]$Manager)
    $roles = @($script:Ctx.Policy.RolesByDepartment.$Department)
    if (-not $roles -or $roles.Count -eq 0) { throw "Unknown department '$Department'." }
    if ($PSCmdlet.ShouldProcess($UserName, "Create user with roles $($roles -join ',')")) {
        $body = @{ schemas = @('urn:ietf:params:scim:schemas:core:2.0:User'); userName = $UserName; displayName = $DisplayName; roles = $roles }
        $body[$script:Ext] = @{ department = $Department; manager = $Manager; lastLoginDays = 0; privilegedApprovedBy = $null }
        $u = Invoke-Scim -Method POST -Path '/scim/v2/Users' -Body $body
        Write-AuditEvent -Action 'joiner' -UserName $UserName -Detail @{ department = $Department; roles = $roles }
        $u
    }
}

function Move-LabUser {
    <# .SYNOPSIS Mover: swaps the old department's birthright roles for the new department's, keeping other roles. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$UserName, [Parameter(Mandatory)][string]$NewDepartment)
    $u = Get-ScimUser -UserName $UserName
    $new = @($script:Ctx.Policy.RolesByDepartment.$NewDepartment)
    if (-not $new -or $new.Count -eq 0) { throw "Unknown department '$NewDepartment'." }
    $old = @($script:Ctx.Policy.RolesByDepartment.($u.$script:Ext.department))
    $kept = @($u.roles | Where-Object { $_ -notin $old })
    $final = @($kept + $new | Select-Object -Unique)
    if ($PSCmdlet.ShouldProcess($UserName, "Move to $NewDepartment; roles -> $($final -join ',')")) {
        $ops = @{ Operations = @(
            @{ op = 'replace'; path = 'roles'; value = $final },
            @{ op = 'replace'; path = "$($script:Ext):department"; value = $NewDepartment }) }
        $r = Invoke-Scim -Method PATCH -Path "/scim/v2/Users/$($u.id)" -Body $ops
        Write-AuditEvent -Action 'mover' -UserName $UserName -Detail @{ from = $u.$script:Ext.department; to = $NewDepartment; roles = $final }
        $r
    }
}

function Disable-LabUser {
    <# .SYNOPSIS Leaver: disables the account and removes every role. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$UserName)
    $u = Get-ScimUser -UserName $UserName
    if ($PSCmdlet.ShouldProcess($UserName, 'Disable and remove all roles')) {
        $ops = @{ Operations = @(@{ op = 'replace'; path = 'active'; value = $false }, @{ op = 'replace'; path = 'roles'; value = @() }) }
        $r = Invoke-Scim -Method PATCH -Path "/scim/v2/Users/$($u.id)" -Body $ops
        Write-AuditEvent -Action 'leaver' -UserName $UserName -Detail @{ removedRoles = @($u.roles) }
        $r
    }
}

function Get-LabAccessReview {
    <# .SYNOPSIS Access review: inactive enabled accounts, disabled accounts that still hold roles, unapproved privileged roles. #>
    [CmdletBinding()]
    param()
    $limit = [int]$script:Ctx.Policy.InactiveDays; $priv = @($script:Ctx.Policy.PrivilegedRoles)
    foreach ($u in (Invoke-Scim -Method GET -Path '/scim/v2/Users').Resources) {
        $x = $u.$script:Ext
        if ($u.active -and $x.lastLoginDays -gt $limit) { [pscustomobject]@{ UserName = $u.userName; Finding = 'InactiveEnabled'; Detail = "$($x.lastLoginDays) days since login" } }
        if (-not $u.active -and @($u.roles).Count -gt 0) { [pscustomobject]@{ UserName = $u.userName; Finding = 'DisabledWithRoles'; Detail = ($u.roles -join ',') } }
        $held = @($u.roles | Where-Object { $_ -in $priv })
        if ($held.Count -gt 0 -and -not $x.privilegedApprovedBy) { [pscustomobject]@{ UserName = $u.userName; Finding = 'PrivilegedNotApproved'; Detail = ($held -join ',') } }
    }
}

function Grant-LabPrivilegedAccess {
    <#
    .SYNOPSIS Just-in-time privileged access: grants a privileged role for a limited time after approval.
    .DESCRIPTION Enforces separation of duties (approver must differ from the requester), a justification,
    a maximum duration from policy, and records approver and expiry on the account. Audit logged.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$UserName, [Parameter(Mandatory)][string]$Role,
          [Parameter(Mandatory)][string]$ApprovedBy, [Parameter(Mandatory)][ValidateLength(10, 500)][string]$Justification,
          [ValidateRange(1, 24)][int]$Hours = 4, [datetime]$Now = (Get-Date).ToUniversalTime())
    $priv = @($script:Ctx.Policy.PrivilegedRoles)
    if ($Role -notin $priv) { throw "Role '$Role' is not a privileged role; use the normal joiner/mover flow." }
    if ($ApprovedBy -eq $UserName) { throw 'Separation of duties: a user cannot approve their own privileged access.' }
    $max = [int]$script:Ctx.Policy.MaxPrivilegedHours
    if ($Hours -gt $max) { throw "Requested $Hours hours exceeds the policy maximum of $max hours." }
    $u = Get-ScimUser -UserName $UserName
    if (-not $u.active) { throw "User '$UserName' is disabled." }
    $expires = $Now.ToUniversalTime().AddHours($Hours).ToString('o')
    if ($PSCmdlet.ShouldProcess($UserName, "Grant $Role until $expires")) {
        $roles = @(@($u.roles) + $Role | Select-Object -Unique)
        $ops = @{ Operations = @(
            @{ op = 'replace'; path = 'roles'; value = $roles },
            @{ op = 'replace'; path = "$($script:Ext):privilegedApprovedBy"; value = $ApprovedBy },
            @{ op = 'replace'; path = "$($script:Ext):privilegedExpiresAt"; value = $expires }) }
        $r = Invoke-Scim -Method PATCH -Path "/scim/v2/Users/$($u.id)" -Body $ops
        Write-AuditEvent -Action 'privileged-grant' -UserName $UserName -Detail @{ role = $Role; approvedBy = $ApprovedBy; expiresAt = $expires; justification = $Justification }
        $r
    }
}

function Revoke-LabExpiredPrivilegedAccess {
    <# .SYNOPSIS Removes privileged roles whose just-in-time window has expired. Returns the users changed. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([datetime]$Now = (Get-Date).ToUniversalTime())
    $priv = @($script:Ctx.Policy.PrivilegedRoles)
    foreach ($u in (Invoke-Scim -Method GET -Path '/scim/v2/Users').Resources) {
        $x = $u.$script:Ext
        $exp = if ($x.PSObject.Properties['privilegedExpiresAt']) { $x.privilegedExpiresAt } else { $null }
        $held = @($u.roles | Where-Object { $_ -in $priv })
        if ($held.Count -eq 0 -or -not $exp) { continue }
        # PowerShell 7 converts ISO-8601 strings in JSON to DateTime, so accept either form and compare in UTC.
        $expUtc = if ($exp -is [datetime]) { $exp.ToUniversalTime() } else { [datetimeoffset]::Parse([string]$exp).UtcDateTime }
        if ($expUtc -gt $Now.ToUniversalTime()) { continue }
        if ($PSCmdlet.ShouldProcess($u.userName, "Revoke expired $($held -join ',')")) {
            $keep = @($u.roles | Where-Object { $_ -notin $priv })
            $ops = @{ Operations = @(@{ op = 'replace'; path = 'roles'; value = $keep },
                                     @{ op = 'replace'; path = "$($script:Ext):privilegedExpiresAt"; value = $null },
                                     @{ op = 'replace'; path = "$($script:Ext):privilegedApprovedBy"; value = $null }) }
            $null = Invoke-Scim -Method PATCH -Path "/scim/v2/Users/$($u.id)" -Body $ops
            Write-AuditEvent -Action 'privileged-revoke' -UserName $u.userName -Detail @{ revoked = $held; expiredAt = $exp }
            [pscustomobject]@{ UserName = $u.userName; Revoked = ($held -join ',') }
        }
    }
}

Export-ModuleMember -Function Connect-LabIdp, New-LabUser, Move-LabUser, Disable-LabUser, Get-LabAccessReview, Grant-LabPrivilegedAccess, Revoke-LabExpiredPrivilegedAccess
