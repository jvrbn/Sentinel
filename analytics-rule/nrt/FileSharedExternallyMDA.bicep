param workspace string

resource workspace_Microsoft_SecurityInsights_fed69cc7_2101_4bac_ab62_ff9ae2d1053b 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/fed69cc7-2101-4bac-ab62-ff9ae2d1053b'
  kind: 'NRT'
  properties: {
    displayName: 'File shared with external users - CloudAppEvents'
    description: ''
    severity: 'Medium'
    enabled: false
    query: 'CloudAppEvents\n| where (ActionType == @"SharingInvitationCreated" or ActionType == @"SharingSet") and ActivityType == @"Share"\n| extend json = parse_json(RawEventData)\n| extend TargetType = json.TargetUserOrGroupType\n| where TargetType == @"Guest"\n| extend TargetName = json.TargetUserOrGroupName\n| extend FileName = json.SourceFileName\n| extend AppDisplayName = json.ApplicationDisplayName\n| extend BrowserName = json.BrowserName\n| extend SharingTime = json.CreationTime\n| project todatetime(SharingTime), AccountDisplayName, AccountObjectId, ActionType, ActivityType, ObjectName, FileName, TargetType, TargetName, UserAgent, AppDisplayName, BrowserName, IPAddress'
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
