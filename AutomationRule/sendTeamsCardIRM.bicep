param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}

resource sendTeamsCardIRM 'Microsoft.SecurityInsights/automationRules@2022-12-01-preview' = {
  name: '9de64886-31d5-4ecb-9e40-dfdc98b9f716'
  scope: existingWorkspace
  properties: {
    displayName: 'Send-Teams-Adaptive-IRM'
    order: 7
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'AlertProductNames'
            operator: 'Contains'
            propertyValues: [
              'Microsoft 365 Insider Risk Management'
            ]
          }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: '/subscriptions/b2c12648-d96a-4414-9948-50acef982d0e/resourceGroups/rg-beltranrds-automation/providers/Microsoft.Logic/workflows/Send-Teams-Adaptive-Card-InsiderRiskManagement'
          tenantId: 'e4819edb-0b7f-439f-8bcc-066754deb4b0'
        }
      }
    ]
  }
}
