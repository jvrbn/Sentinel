param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}

resource sendAlertWinServer01 'Microsoft.SecurityInsights/automationRules@2022-12-01-preview' = {
  name: '76d2da64-c7d1-4db5-9da1-e4c39b28b690'
  scope: existingWorkspace
  properties: {
    displayName: 'Send-Alert-For-WinServer01'
    order: 2
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'HostName'
            operator: 'Contains'
            propertyValues: [
              'winserver01'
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
          logicAppResourceId: '/subscriptions/b2c12648-d96a-4414-9948-50acef982d0e/resourceGroups/rg-beltranrds-automation/providers/Microsoft.Logic/workflows/Send-Alert-WinServer01'
          tenantId: 'e4819edb-0b7f-439f-8bcc-066754deb4b0'
        }
      }
    ]
  }
}
