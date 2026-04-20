param workspace string

resource workspace_Microsoft_SecurityInsights_af1d632d_39c1_4c1e_b7d9_dd9569ad98cd 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/af1d632d-39c1-4c1e-b7d9-dd9569ad98cd'
  kind: 'Scheduled'
  properties: {
    displayName: 'SUNBURST and SUPERNOVA backdoor hashes'
    description: 'Identifies SolarWinds SUNBURST and SUPERNOVA backdoor file hash IOCs in DeviceFileEvents\nReferences:\n- https://www.fireeye.com/blog/threat-research/2020/12/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor.html\n- https://gist.github.com/olafhartong/71ffdd4cab4b6acd5cbcd1a0691ff82f'
    severity: 'High'
    enabled: true
    query: 'let SunburstMD5=dynamic(["b91ce2fa41029f6955bff20079468448","02af7cec58b9a5da1c542b5a32151ba1","2c4a910a1299cdae2a4e55988a2f102e","846e27a652a5e1bfbd0ddd38a16dc865","4f2eb62fa529c0283b28d05ddd311fae"]);\nlet SupernovaMD5="56ceb6d0011d87b6e4d7023d7ef85676";\nDeviceFileEvents\n| where MD5 in(SunburstMD5) or MD5 in(SupernovaMD5)\n| extend HashAlgorithm = "MD5"\n| extend HostName = tostring(split(DeviceName, ".")[0]), DomainIndex = toint(indexof(DeviceName, \'.\'))\n| extend HostNameDomain = iff(DomainIndex != -1, substring(DeviceName, DomainIndex + 1), DeviceName)\n'
    queryFrequency: 'P1D'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    startTimeUtc: null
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
