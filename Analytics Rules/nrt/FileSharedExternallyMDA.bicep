param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}

resource fileSharedExternallyMDA 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = {
  name: 'fed69cc7-2101-4bac-ab62-ff9ae2d1053b'
  scope: existingWorkspace
  kind: 'NRT'
  properties: {
    displayName: 'File shared with external users - CloudAppEvents'
    description: ''
    severity: 'Medium'
    enabled: false
    query: loadTextContent('../queries/FileSharedExternallyMDA.kql')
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
          'IP'
          'Account'
        ]
        groupByAlertDetails: []
        groupByCustomDetails: []
      }
    }
    eventGroupingSettings: {
      aggregationKind: 'AlertPerResult'
    }
    alertDetailsOverride: {
      alertDynamicProperties: []
    }
    customDetails: {
      SharingTime: 'SharingTime'
    }
    entityMappings: [
      {
        entityType: 'URL'
        fieldMappings: [
          {
            identifier: 'Url'
            columnName: 'ObjectName'
          }
        ]
      }
      {
        entityType: 'File'
        fieldMappings: [
          {
            identifier: 'Name'
            columnName: 'FileName'
          }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [
          {
            identifier: 'Address'
            columnName: 'IPAddress'
          }
        ]
      }
      {
        entityType: 'Account'
        fieldMappings: [
          {
            identifier: 'AadUserId'
            columnName: 'AccountObjectId'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}
