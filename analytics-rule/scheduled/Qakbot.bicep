param workspace string

resource workspace_Microsoft_SecurityInsights_76a3c41c_ecb0_48cd_9f0a_4ac7c599a495 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/76a3c41c-ecb0-48cd-9f0a-4ac7c599a495'
  kind: 'Scheduled'
  properties: {
    displayName: 'Qakbot Discovery Activies'
    description: 'This query searches for injected processes launching discovery activity. Qakbot has been observed leading to ransomware in numerous instances. It looks for discovery commands such as net.exe, whoami.exe, nslookup.exe, netstat.exe, arp.exe, and ping.exe.'
    severity: 'Medium'
    enabled: true
    query: 'DeviceProcessEvents \n| where InitiatingProcessFileName in~(\'mobsync.exe\',\'explorer.exe\')\n| where (FileName =~ \'net.exe\' and InitiatingProcessCommandLine has_all(\'view\',\'/all\'))\n     or (FileName =~ \'whoami.exe\' and InitiatingProcessCommandLine has \'/all\')\n     or (FileName =~ \'nslookup.exe\' and InitiatingProcessCommandLine has_all(\'querytype=ALL\',\'timeout=10\'))\n     or (FileName =~ \'netstat.exe\' and InitiatingProcessCommandLine has \'-nao\')\n     or (FileName =~ \'arp.exe\' and InitiatingProcessCommandLine has \'-a\')\n     or (FileName =~ \'ping.exe\' and InitiatingProcessCommandLine has \'-t\' and InitiatingProcessCommandLine endswith \'127.0.0.1\')\n| summarize DiscoveryCommands = dcount(InitiatingProcessCommandLine), make_set(InitiatingProcessFileName), make_set(FileName), make_set(InitiatingProcessCommandLine) by DeviceId, DeviceName, bin(TimeGenerated, 5m)   \n| where DiscoveryCommands >= 3\n| extend HostName = iff(DeviceName has \'.\', substring(DeviceName, 0, indexof(DeviceName, \'.\')), DeviceName)\n| extend DnsDomain = iff(DeviceName has \'.\', substring(DeviceName, indexof(DeviceName, \'.\') + 1), "")\n'
    queryFrequency: 'PT1H'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    startTimeUtc: null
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
