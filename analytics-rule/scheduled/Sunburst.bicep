param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}
resource sunBurstRule 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = {
  name: 'af1d632d-39c1-4c1e-b7d9-dd9569ad98cd'
  scope: existingWorkspace
  kind: 'Scheduled'
  properties: {
    displayName: 'SUNBURST and SUPERNOVA backdoor hashes'
    description: 'Identifies SolarWinds SUNBURST and SUPERNOVA backdoor file hash IOCs in DeviceFileEvents\nReferences:\n- https://www.fireeye.com/blog/threat-research/2020/12/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor.html\n- https://gist.github.com/olafhartong/71ffdd4cab4b6acd5cbcd1a0691ff82f'
    severity: 'High'
    enabled: true
    query: loadTextContent('../queries/SunBurst.kql')
    queryFrequency: 'P1D'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    tactics: [
      'Execution'
      'Persistence'
      'InitialAccess'
    ]
    techniques: [
      'T1195'
      'T1059'
      'T1546'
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
    alertDetailsOverride: {
      alertDynamicProperties: []
    }
    customDetails: {}
    entityMappings: [
      {
        entityType: 'Host'
        fieldMappings: [
          {
            identifier: 'FullName'
            columnName: 'DeviceName'
          }
          {
            identifier: 'HostName'
            columnName: 'HostName'
          }
          {
            identifier: 'DnsDomain'
            columnName: 'HostNameDomain'
          }
        ]
      }
      {
        entityType: 'Account'
        fieldMappings: [
          {
            identifier: 'FullName'
            columnName: 'InitiatingProcessAccountUpn'
          }
          {
            identifier: 'Name'
            columnName: 'InitiatingProcessAccountName'
          }
          {
            identifier: 'UPNSuffix'
            columnName: 'InitiatingProcessAccountDomain'
          }
        ]
      }
      {
        entityType: 'FileHash'
        fieldMappings: [
          {
            identifier: 'Algorithm'
            columnName: 'HashAlgorithm'
          }
          {
            identifier: 'Value'
            columnName: 'MD5'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}
