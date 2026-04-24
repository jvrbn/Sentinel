param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}

resource sendTeamsCardOnIncident 'Microsoft.SecurityInsights/automationRules@2022-12-01-preview' = {
  name: '3b5e10fb-30bc-4bea-8f4c-c021f56b98d5'
  scope: existingWorkspace
  properties: {
    displayName: 'Send-Teams-Adaptive-Card-on-incident-creation'
    order: 1
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: []
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: '/subscriptions/b2c12648-d96a-4414-9948-50acef982d0e/resourceGroups/rg-beltranrds-automation/providers/Microsoft.Logic/workflows/Send-Teams-Adaptive-Card-on-incident-creation'
          tenantId: 'e4819edb-0b7f-439f-8bcc-066754deb4b0'
        }
      }
    ]
  }
}
