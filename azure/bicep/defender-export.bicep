// Continuous export of Defender for Cloud alerts and assessments to Log Analytics (resource-group scope).
param workspaceId string
param location string = resourceGroup().location

resource export 'Microsoft.Security/automations@2023-12-01-preview' = {
  name: 'export-to-log-analytics'
  location: location
  properties: {
    isEnabled: true
    scopes: [
      {
        scopePath: subscription().id
      }
    ]
    sources: [
      {
        eventSource: 'Alerts'
      }
      {
        eventSource: 'Assessments'
      }
    ]
    actions: [
      {
        actionType: 'Workspace'
        workspaceResourceId: workspaceId
      }
    ]
  }
}
