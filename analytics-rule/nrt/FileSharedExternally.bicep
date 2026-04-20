param workspace string

resource workspace_Microsoft_SecurityInsights_aa049241_406c_4432_8e63_c9a5aa54fd00 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/aa049241-406c-4432-8e63-c9a5aa54fd00'
  kind: 'NRT'
  properties: {
    displayName: 'File Shared with External Users - OfficeActivity'
    description: ''
    severity: 'Medium'
    enabled: false
    query: 'OfficeActivity\n| where Operation in ("SharingSet","SharingInvitationCreated")\n| where TargetUserOrGroupType == @"Guest"\n| project TimeGenerated, UserId, ClientIP, OfficeObjectId, Operation, SourceFileName, TargetUserOrGroupName'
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
