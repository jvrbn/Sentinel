param workspace string

resource workspace_Microsoft_SecurityInsights_aa159b85_c3f3_43e6_ad2e_4db63704b6bf 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/aa159b85-c3f3-43e6-ad2e-4db63704b6bf'
  kind: 'Scheduled'
  properties: {
    displayName: 'Non Domain Controller Active Directory Replication'
    description: 'This query detects potential attempts by non-computer accounts (non domain controllers) to retrieve/synchronize an active directory object leveraging directory replication services (DRS).\nA Domain Controller (computer account) would usually be performing these actions in a domain environment. Another detection rule can be created to cover domain controllers accounts doing at rare times.\nA domain user with privileged permissions to use directory replication services is rare.'
    severity: 'High'
    enabled: false
    query: '// Enter a reference list of hostnames for your DC servers\n//let DCServersList = dynamic (["DC01.simulandlabs.com","DC02.simulandlabs.com"]);\nSecurityEvent\n//| where Computer in (DCServersList)\n| where EventID == 4662 and ObjectServer == \'DS\'\n| where AccountType != \'Machine\'\n| where Properties has \'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2\' //DS-Replication-Get-Changes\n    or Properties has \'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2\' //DS-Replication-Get-Changes-All\n    or Properties has \'89e95b76-444d-4c62-991a-0facbeda640c\' //DS-Replication-Get-Changes-In-Filtered-Set\n| project TimeGenerated, Account, Activity, Properties, SubjectLogonId, Computer\n| join kind=leftouter\n(\n    SecurityEvent\n    //| where Computer in (DCServersList)\n    | where EventID == 4624 and LogonType == 3\n    | where AccountType != \'Machine\'\n    | project TargetLogonId, IpAddress\n)\non $left.SubjectLogonId == $right.TargetLogonId\n| project-reorder TimeGenerated, Computer, Account, IpAddress\n| extend HostName = tostring(split(Computer, ".")[0]), DomainIndex = toint(indexof(Computer, \'.\'))\n| extend HostNameDomain = iff(DomainIndex != -1, substring(Computer, DomainIndex + 1), Computer)\n| extend AccountName = tostring(split(Account, "\\\\")[0]), AccountNTDomain = tostring(split(Account, "\\\\")[1])\n'
    queryFrequency: 'P1D'
    queryPeriod: 'P7D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    startTimeUtc: null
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
