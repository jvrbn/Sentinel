param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}

resource sendTeamsCardOnDLPMatch 'Microsoft.SecurityInsights/automationRules@2022-12-01-preview' = {
  name: '10c2b9ae-89b7-4a71-bce9-30a5c960e81c'
  scope: existingWorkspace
  properties: {
    displayName: 'Send-Teams-Adaptive-Card-on-DLPRuleMatch'
    order: 3
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'IncidentTitle'
            operator: 'Contains'
            propertyValues: [
              'DLP policy (OneDrive-External) matched for document'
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
          logicAppResourceId: '/subscriptions/b2c12648-d96a-4414-9948-50acef982d0e/resourceGroups/rg-beltranrds-automation/providers/Microsoft.Logic/workflows/Send-Teams-Adaptive-Card-on-DLPRuleMatch'
          tenantId: 'e4819edb-0b7f-439f-8bcc-066754deb4b0'
        }
      }
    ]
  }
}
