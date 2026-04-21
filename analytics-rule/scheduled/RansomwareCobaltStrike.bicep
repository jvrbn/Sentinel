param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}

resource ransomwareCobaltStrikeRule 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = {
  name: '7dde7097-eff0-4ded-a059-883c935ba1a7'
  scope: existingWorkspace
  kind: 'Scheduled'
  properties: {
    displayName: 'Potential Ransomware activity related to Cobalt Strike'
    description: 'This query searches for alerts related to suspected ransomware and Cobalt Strike activity, a tool used in numerous ransomware campaigns. It looks for alerts that indicate potential ransomware activity, such as attempts to clear security event logs, delete backup files, and execute Cobalt Strike malware.'
    severity: 'High'
    enabled: true
    query: loadTextContent('../queries/RansomwareCobaltStrike.kql')
    queryFrequency: 'P1D'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    tactics: [
      'Execution'
      'Persistence'
      'DefenseEvasion'
      'Impact'
    ]
    techniques: [
      'T1059'
      'T1078'
      'T1070'
      'T1490'
    ]
    subTechniques: []
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT5H'
        matchingMethod: 'AllEntities'
        groupByEntities: []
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
    customDetails: {}
    entityMappings: [
      {
        entityType: 'Host'
        fieldMappings: [
          { identifier: 'FullName',  columnName: 'DeviceName' }
          { identifier: 'HostName',  columnName: 'HostName'   }
          { identifier: 'DnsDomain', columnName: 'DnsDomain'  }
        ]
      }
      {
        entityType: 'Account'
        fieldMappings: [
          { identifier: 'FullName',  columnName: 'AccountFullName' }
          { identifier: 'Name',      columnName: 'AccountName'     }
          { identifier: 'DnsDomain', columnName: 'AccountDomain'   }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [
          { identifier: 'Address', columnName: 'RemoteIP' }
        ]
      }
    ]
  }
}
