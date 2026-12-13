// Microsoft Defender for Cloud plans and continuous export to Log Analytics. Not deployed (Standard plans cost money).
targetScope = 'subscription'

@description('Log Analytics workspace resource ID for security alerts and recommendations export')
param workspaceId string

@description('Security contact email for Defender alerts')
param securityContactEmail string

@description('Security contact phone for Defender alerts')
param securityContactPhone string

resource vmPlan 'Microsoft.Security/pricings@2024-01-01' = {
  name: 'VirtualMachines'
  properties: {
    pricingTier: 'Standard'
  }
}

resource storagePlan 'Microsoft.Security/pricings@2024-01-01' = {
  name: 'StorageAccounts'
  properties: {
    pricingTier: 'Standard'
  }
}

resource keyVaultPlan 'Microsoft.Security/pricings@2024-01-01' = {
  name: 'KeyVaults'
  properties: {
    pricingTier: 'Standard'
  }
}

resource armPlan 'Microsoft.Security/pricings@2024-01-01' = {
  name: 'Arm'
  properties: {
    pricingTier: 'Standard'
  }
}

resource containersPlan 'Microsoft.Security/pricings@2024-01-01' = {
  name: 'Containers'
  properties: {
    pricingTier: 'Standard'
  }
}

resource contact 'Microsoft.Security/securityContacts@2020-01-01-preview' = {
  name: 'default'
  properties: {
    emails: securityContactEmail
    phone: securityContactPhone
    alertNotifications: {
      state: 'On'
      minimalSeverity: 'High'
    }
    notificationsByRole: {
      state: 'On'
      roles: [
        'Owner'
      ]
    }
  }
}

@description('Resource group that holds the continuous-export automation')
param exportResourceGroup string

module export 'defender-export.bicep' = {
  name: 'defender-continuous-export'
  scope: resourceGroup(exportResourceGroup)
  params: {
    workspaceId: workspaceId
  }
}
