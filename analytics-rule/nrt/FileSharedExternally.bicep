param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}


resource fileSharedExternallyRule 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = {
  name: 'aa049241-406c-4432-8e63-c9a5aa54fd00'
  scope: existingWorkspace
  kind: 'NRT'
  properties: {
    displayName: 'File Shared with External Users - OfficeActivity'
    description: ''
    severity: 'Medium'
    enabled: false
    query: loadTextContent('../queries/FileSharedExternally.kql')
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
        lookbackDuration: 'PT5H'
        matchingMethod: 'Selected'
        groupByEntities: [
          'URL'
          'File'
        ]
        groupByAlertDetails: []
        groupByCustomDetails: [
          'UserId'
        ]
      }
    }
    eventGroupingSettings: {
      aggregationKind: 'AlertPerResult'
    }
    alertDetailsOverride: null
    customDetails: {
      UserId: 'UserId'
    }
    entityMappings: [
      {
        entityType: 'URL'
        fieldMappings: [
          {
            identifier: 'Url'
            columnName: 'OfficeObjectId'
          }
        ]
      }
      {
        entityType: 'File'
        fieldMappings: [
          {
            identifier: 'Name'
            columnName: 'SourceFileName'
          }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [
          {
            identifier: 'Address'
            columnName: 'ClientIP'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}
