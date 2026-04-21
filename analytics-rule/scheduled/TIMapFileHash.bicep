param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}


resource tiMapFileHash 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = {
  name: 'fa468a41-7d54-4d78-bded-874a1640e6a8'
  scope: existingWorkspace
  kind: 'Scheduled'
  properties: {
    displayName: 'TI map File Hash to DeviceFileEvents Event'
    description: 'Identifies a match in DeviceFileEvents Event data from any FileHash IOC from TI'
    severity: 'Medium'
    enabled: true
    query: loadTextContent('../queries/TIMapFileHash.kql')
    queryFrequency: 'PT1H'
    queryPeriod: 'P14D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    tactics: [
      'Impact'
    ]
    techniques: []
    subTechniques: []
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: false
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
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
        entityType: 'Account'
        fieldMappings: [
          {
            identifier: 'Name'
            columnName: 'RequestAccountName'
          }
          {
            identifier: 'Sid'
            columnName: 'RequestAccountSid'
          }
          {
            identifier: 'NTDomain'
            columnName: 'RequestAccountDomain'
          }
        ]
      }
      {
        entityType: 'FileHash'
        fieldMappings: [
          {
            identifier: 'Value'
            columnName: 'FileHashValue'
          }
          {
            identifier: 'Algorithm'
            columnName: 'FileHashType'
          }
        ]
      }
      {
        entityType: 'Host'
        fieldMappings: [
          {
            identifier: 'HostName'
            columnName: 'DeviceName'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}
