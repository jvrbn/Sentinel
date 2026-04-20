param workspace string


resource workspace_Microsoft_SecurityInsights_1c9a1ae2_f034_487d_9b4f_068a89aa86e0 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/1c9a1ae2-f034-487d-9b4f-068a89aa86e0'
  kind: 'Scheduled'
  properties: {
    displayName: 'Set-ExecutionPolicy Bypass'
    description: ''
    severity: 'Medium'
    enabled: true
    query: 'DeviceCustomScriptEvents\n| where ScriptContent == "Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope CurrentUser"\n| project ReportId, TimeGenerated, ActionType, DeviceName, DeviceId, InitiatingProcessAccountUpn, InitiatingProcessAccountObjectId, InitiatingProcessId, InitiatingProcessFileName, InitiatingProcessParentFileName, ScriptContent\n'
    queryFrequency: 'PT2H'
    queryPeriod: 'PT2H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT5H'
    suppressionEnabled: false
    startTimeUtc: null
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
