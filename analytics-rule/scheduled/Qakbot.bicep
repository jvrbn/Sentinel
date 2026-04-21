param workspace string

resource existingWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspace
}
resource qakbotRule 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = {
  name: '76a3c41c-ecb0-48cd-9f0a-4ac7c599a495'
  scope: existingWorkspace
  kind: 'Scheduled'
  properties: {
    displayName: 'Qakbot Discovery Activies'
    description: 'This query searches for injected processes launching discovery activity. Qakbot has been observed leading to ransomware in numerous instances. It looks for discovery commands such as net.exe, whoami.exe, nslookup.exe, netstat.exe, arp.exe, and ping.exe.'
    severity: 'Medium'
    enabled: true
    query: loadTextContent('../queries/QakbotDiscoveryActivities.kql')
    queryFrequency: 'PT1H'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    tactics: [
      'DefenseEvasion'
      'Discovery'
      'Execution'
    ]
    techniques: [
      'T1140'
      'T1010'
      'T1059'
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
            columnName: 'DnsDomain'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}
