param([Parameter(Mandatory)][string]$BaseUri, [Parameter(Mandatory)][string]$Token)
Set-StrictMode -Version Latest; $ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'powershell/LabIdentity/LabIdentity.psd1') -Force
$audit = Join-Path ([IO.Path]::GetTempPath()) "audit-$([guid]::NewGuid()).jsonl"
Connect-LabIdp -BaseUri $BaseUri -Token $Token -PolicyPath (Join-Path $root 'config/roles.json') -AuditPath $audit
$script:pass = 0
function Assert($Name, [bool]$Cond) { if (-not $Cond) { Write-Output "FAIL $Name"; exit 1 } else { $script:pass++; Write-Output "PASS $Name" } }
$ext = 'urn:lab:scim:schemas:extension:identity:1.0'

$u = New-LabUser -UserName 'asmith' -DisplayName 'A Smith' -Department 'Engineering' -Manager 'bjones'
Assert 'joiner gets birthright roles' ((@($u.roles) -join ',') -eq 'git-read,ci-read')
Assert 'joiner is active' ($u.active -eq $true)

$m = Move-LabUser -UserName 'asmith' -NewDepartment 'Finance'
Assert 'mover swaps old birthright roles for new' ((@($m.roles) -join ',') -eq 'erp-read')
Assert 'mover updates department' ($m.$ext.department -eq 'Finance')

$l = Disable-LabUser -UserName 'asmith'
Assert 'leaver is disabled' ($l.active -eq $false)
Assert 'leaver has no roles' (@($l.roles).Count -eq 0)

$null = New-LabUser -UserName 'cadmin' -DisplayName 'C Admin' -Department 'Security' -Manager 'bjones'
$whatif = New-LabUser -UserName 'dryrun' -DisplayName 'Dry Run' -Department 'HR' -Manager 'bjones' -WhatIf
Assert '-WhatIf creates nothing' ($null -eq $whatif)

$threw = $false; try { New-LabUser -UserName 'asmith' -DisplayName 'dup' -Department 'HR' -Manager 'x' } catch { $threw = $true; $dupMsg = $_.Exception.Message }
Assert 'duplicate userName is rejected with 409' ($threw -and $dupMsg -match '409')
$threw = $false; try { New-LabUser -UserName 'ev1' -DisplayName 'e' -Department 'Nope' -Manager 'x' } catch { $threw = $true }
Assert 'unknown department is rejected' $threw
$threw = $false; try { New-LabUser -UserName 'A!' -DisplayName 'e' -Department 'HR' -Manager 'x' } catch { $threw = $true }
Assert 'invalid userName fails parameter validation' $threw

Connect-LabIdp -BaseUri $BaseUri -Token 'wrong' -PolicyPath (Join-Path $root 'config/roles.json') -AuditPath $audit
$threw = $false; try { Get-LabAccessReview | Out-Null } catch { $threw = $true; $authMsg = $_.Exception.Message }
Assert 'bad token is rejected with 401' ($threw -and $authMsg -match '401')
Connect-LabIdp -BaseUri $BaseUri -Token $Token -PolicyPath (Join-Path $root 'config/roles.json') -AuditPath $audit

# Seed review findings directly through SCIM, then run the review
$h = @{ Authorization = "Bearer $Token" }
$body = @{ schemas = @('urn:ietf:params:scim:schemas:core:2.0:User'); userName = 'stale1'; roles = @('git-read') }; $body[$ext] = @{ department = 'Engineering'; manager = 'b'; lastLoginDays = 200; privilegedApprovedBy = $null }
Invoke-RestMethod -Method POST -Uri "$BaseUri/scim/v2/Users" -Headers $h -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 6) | Out-Null
$body = @{ schemas = @('urn:ietf:params:scim:schemas:core:2.0:User'); userName = 'ghost1'; active = $false; roles = @('erp-read') }; $body[$ext] = @{ department = 'Finance'; manager = 'b'; lastLoginDays = 5; privilegedApprovedBy = $null }
Invoke-RestMethod -Method POST -Uri "$BaseUri/scim/v2/Users" -Headers $h -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 6) | Out-Null
$body = @{ schemas = @('urn:ietf:params:scim:schemas:core:2.0:User'); userName = 'root1'; roles = @('domain-admin') }; $body[$ext] = @{ department = 'Security'; manager = 'b'; lastLoginDays = 1; privilegedApprovedBy = $null }
Invoke-RestMethod -Method POST -Uri "$BaseUri/scim/v2/Users" -Headers $h -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 6) | Out-Null
$f = @(Get-LabAccessReview)
Assert 'review flags inactive enabled account' (@($f | Where-Object { $_.UserName -eq 'stale1' -and $_.Finding -eq 'InactiveEnabled' }).Count -eq 1)
Assert 'review flags disabled account with roles' (@($f | Where-Object { $_.UserName -eq 'ghost1' -and $_.Finding -eq 'DisabledWithRoles' }).Count -eq 1)
Assert 'review flags unapproved privileged role' (@($f | Where-Object { $_.UserName -eq 'root1' -and $_.Finding -eq 'PrivilegedNotApproved' }).Count -eq 1)
Assert 'review does not flag the offboarded user' (@($f | Where-Object { $_.UserName -eq 'asmith' }).Count -eq 0)

$events = Get-Content $audit | ForEach-Object { $_ | ConvertFrom-Json }
Assert 'audit log has joiner, mover and leaver events' ((@($events | Where-Object { $_.userName -eq 'asmith' } | ForEach-Object action) -join ',') -eq 'joiner,mover,leaver')

# Just-in-time privileged access
$null = New-LabUser -UserName 'opsuser' -DisplayName 'Ops User' -Department 'Security' -Manager 'bjones'
$now = [datetime]'2026-12-13T00:00:00Z'
$threw = $false; try { Grant-LabPrivilegedAccess -UserName 'opsuser' -Role 'siem-admin' -ApprovedBy 'opsuser' -Justification 'incident 1234 triage' -Now $now } catch { $threw = $true }
Assert 'JIT: self-approval is blocked' $threw
$threw = $false; try { Grant-LabPrivilegedAccess -UserName 'opsuser' -Role 'siem-admin' -ApprovedBy 'bjones' -Justification 'incident 1234 triage' -Hours 12 -Now $now } catch { $threw = $true }
Assert 'JIT: duration above policy maximum is blocked' $threw
$threw = $false; try { Grant-LabPrivilegedAccess -UserName 'opsuser' -Role 'git-read' -ApprovedBy 'bjones' -Justification 'incident 1234 triage' -Now $now } catch { $threw = $true }
Assert 'JIT: non-privileged role is rejected' $threw
$g = Grant-LabPrivilegedAccess -UserName 'opsuser' -Role 'siem-admin' -ApprovedBy 'bjones' -Justification 'incident 1234 triage' -Hours 4 -Now $now
Assert 'JIT: grant adds role with approver and expiry' ((@($g.roles) -contains 'siem-admin') -and $g.$ext.privilegedApprovedBy -eq 'bjones' -and $g.$ext.privilegedExpiresAt)
Assert 'JIT: approved privileged access is not flagged by review' (@(Get-LabAccessReview | Where-Object { $_.UserName -eq 'opsuser' }).Count -eq 0)
$early = @(Revoke-LabExpiredPrivilegedAccess -Now $now.AddHours(3))
Assert 'JIT: nothing revoked before expiry' (@($early | Where-Object { $_.UserName -eq 'opsuser' }).Count -eq 0)
$late = @(Revoke-LabExpiredPrivilegedAccess -Now $now.AddHours(5))
Assert 'JIT: expired privileged role is revoked' (@($late | Where-Object { $_.UserName -eq 'opsuser' -and $_.Revoked -eq 'siem-admin' }).Count -eq 1)
$after = Invoke-RestMethod -Uri ("$BaseUri/scim/v2/Users?filter=" + [uri]::EscapeDataString('userName eq "opsuser"')) -Headers $h
Assert 'JIT: birthright roles kept after revoke' ((@($after.Resources[0].roles) -join ',') -eq 'siem-read')
$ev = Get-Content $audit | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.userName -eq 'opsuser' } | ForEach-Object action
Assert 'JIT: grant and revoke are audit logged' ((@($ev) -contains 'privileged-grant') -and (@($ev) -contains 'privileged-revoke'))
Write-Output "TOTAL $($script:pass)"
