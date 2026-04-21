param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}

resource setPSExecutionPolicyRule 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = {
  name: '1c9a1ae2-f034-487d-9b4f-068a89aa86e0'
  scope: existingWorkspace
  kind: 'Scheduled'
  properties: {
    displayName: 'Set-ExecutionPolicy Bypass'
    description: ''
    severity: 'Medium'
    enabled: true
    query: loadTextContent('../queries/SetPSExecutionPolicy.kql')
    queryFrequency: 'PT2H'
    queryPeriod: 'PT2H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT5H'
    suppressionEnabled: false
    tactics: []
    techniques: []
    subTechniques: []
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT1H'
        matchingMethod: 'AllEntities'
        groupByEntities: []
        groupByAlertDetails: []
        groupByCustomDetails: []
      }
    }
    eventGroupingSettings: {
      aggregationKind: 'SingleAlert'
    }
    alertDetailsOverride: null
    customDetails: null
    entityMappings: [
      {
        entityType: 'Host'
        fieldMappings: [
          {
            identifier: 'FullName'
            columnName: 'DeviceName'
          }
        ]
      }
      {
        entityType: 'Process'
        fieldMappings: [
          {
            identifier: 'ProcessId'
            columnName: 'InitiatingProcessId'
          }
          {
            identifier: 'CommandLine'
            columnName: 'InitiatingProcessFileName'
          }
        ]
      }
      {
        entityType: 'Account'
        fieldMappings: [
          {
            identifier: 'AadUserId'
            columnName: 'InitiatingProcessAccountObjectId'
          }
          {
            identifier: 'UPNSuffix'
            columnName: 'InitiatingProcessAccountUpn'
          }
        ]
      }
      {
        entityType: 'Process'
        fieldMappings: [
          {
            identifier: 'CommandLine'
            columnName: 'ScriptContent'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}
