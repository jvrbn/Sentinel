param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}

resource nonDCReplicationRule 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = {
  name: 'aa159b85-c3f3-43e6-ad2e-4db63704b6bf'
  scope: existingWorkspace
  kind: 'Scheduled'
  properties: {
    displayName: 'Non Domain Controller Active Directory Replication'
    description: 'This query detects potential attempts by non-computer accounts (non domain controllers) to retrieve/synchronize an active directory object leveraging directory replication services (DRS).\nA Domain Controller (computer account) would usually be performing these actions in a domain environment. Another detection rule can be created to cover domain controllers accounts doing at rare times.\nA domain user with privileged permissions to use directory replication services is rare.'
    severity: 'High'
    enabled: false
    query: loadTextContent('../queries/NonDCReplication.kql')
    queryFrequency: 'P1D'
    queryPeriod: 'P7D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    tactics: [
      'CredentialAccess'
    ]
    techniques: [
      'T1003'
    ]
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
            identifier: 'FullName'
            columnName: 'Account'
          }
          {
            identifier: 'Name'
            columnName: 'AccountName'
          }
          {
            identifier: 'NTDomain'
            columnName: 'AccountNTDomain'
          }
        ]
      }
      {
        entityType: 'Host'
        fieldMappings: [
          {
            identifier: 'FullName'
            columnName: 'Computer'
          }
          {
            identifier: 'HostName'
            columnName: 'HostName'
          }
          {
            identifier: 'NTDomain'
            columnName: 'HostNameDomain'
          }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [
          {
            identifier: 'Address'
            columnName: 'IpAddress'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}
