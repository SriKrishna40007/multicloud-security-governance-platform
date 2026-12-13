// Generated from policies/*.json by scripts/build_bicep.py. Not deployed.
targetScope = 'subscription'

resource def_allowed_locations 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'allowed-locations'
  properties: loadJsonContent('../policies/allowed-locations.json').properties
}

resource asg_allowed_locations 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'allowed-locations'
  properties: {
    policyDefinitionId: def_allowed_locations.id
    enforcementMode: 'Default'
  }
}

resource def_deny_public_ip_on_nic 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'deny-public-ip-on-nic'
  properties: loadJsonContent('../policies/deny-public-ip-on-nic.json').properties
}

resource asg_deny_public_ip_on_nic 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'deny-public-ip-on-nic'
  properties: {
    policyDefinitionId: def_deny_public_ip_on_nic.id
    enforcementMode: 'Default'
  }
}

resource def_keyvault_purge_protection 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'keyvault-purge-protection'
  properties: loadJsonContent('../policies/keyvault-purge-protection.json').properties
}

resource asg_keyvault_purge_protection 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'keyvault-purge-protectio'
  properties: {
    policyDefinitionId: def_keyvault_purge_protection.id
    enforcementMode: 'Default'
  }
}

resource def_nsg_no_internet_rdp_ssh 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'nsg-no-internet-rdp-ssh'
  properties: loadJsonContent('../policies/nsg-no-internet-rdp-ssh.json').properties
}

resource asg_nsg_no_internet_rdp_ssh 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'nsg-no-internet-rdp-ssh'
  properties: {
    policyDefinitionId: def_nsg_no_internet_rdp_ssh.id
    enforcementMode: 'Default'
  }
}

resource def_require_owner_tag 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'require-owner-tag'
  properties: loadJsonContent('../policies/require-owner-tag.json').properties
}

resource asg_require_owner_tag 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'require-owner-tag'
  properties: {
    policyDefinitionId: def_require_owner_tag.id
    enforcementMode: 'Default'
  }
}

resource def_storage_https_only 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'storage-https-only'
  properties: loadJsonContent('../policies/storage-https-only.json').properties
}

resource asg_storage_https_only 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'storage-https-only'
  properties: {
    policyDefinitionId: def_storage_https_only.id
    enforcementMode: 'Default'
  }
}

resource def_storage_no_public_blob 'Microsoft.Authorization/policyDefinitions@2023-04-01' = {
  name: 'storage-no-public-blob'
  properties: loadJsonContent('../policies/storage-no-public-blob.json').properties
}

resource asg_storage_no_public_blob 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'storage-no-public-blob'
  properties: {
    policyDefinitionId: def_storage_no_public_blob.id
    enforcementMode: 'Default'
  }
}
