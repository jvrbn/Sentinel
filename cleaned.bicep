param workspace string

resource workspace_Microsoft_SecurityInsights_954d3b7d_8ddf_48e5_ae99_200b7769e73f 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/954d3b7d-8ddf-48e5-ae99-200b7769e73f'
  kind: 'Scheduled'
  properties: {
    displayName: 'MFA Spamming followed by Successful login'
    description: 'Identifies MFA Spamming followed by Successful logins and by a successful authentication within a given time window.\nDefault Failure count is 10 and 1 successful login with default Time Window is 5 minutes.'
    severity: 'High'
    enabled: true
    query: '// Filter for sign-in logs ingested within the last day\nSigninLogs\n| where ingestion_time() > ago(1d)\n// Filter for records with AuthenticationRequirement set to multiFactorAuthentication\n| where AuthenticationRequirement == "multiFactorAuthentication"\n// Extract information from dynamic columns DeviceDetail and LocationDetails\n| extend DeviceDetail = todynamic(DeviceDetail), LocationDetails = todynamic(LocationDetails)\n// Extract specific attributes from DeviceDetail and LocationDetails\n| extend\n      OS = tostring(DeviceDetail.operatingSystem),\n      Browser = tostring(DeviceDetail.browser),\n      State = tostring(LocationDetails.state),\n      City = tostring(LocationDetails.city),\n      Region = tostring(LocationDetails.countryOrRegion)\n// Expand multi-value property AuthenticationDetails into separate records\n| mv-expand todynamic(AuthenticationDetails)\n// Parse AuthResult from JSON in AuthenticationDetails and convert to string\n| extend AuthResult = tostring(parse_json(AuthenticationDetails).authenticationStepResultDetail)\n// Summarize data by aggregating statistics for each user, IP, and AuthResult\n| summarize FailedAttempts = countif(AuthResult == "MFA denied; user declined the authentication" or AuthResult == "MFA denied; user did not respond to mobile app notification"), SuccessfulAttempts = countif(AuthResult == "MFA successfully completed"), InvolvedOS = make_set(OS, 5), InvolvedBrowser = make_set(Browser), StartTime = min(TimeGenerated), EndTime = max(TimeGenerated) by UserPrincipalName, IPAddress, State, City, Region\n// Calculate AuthenticationWindow by finding time difference between start and end times\n| extend AuthenticationWindow = (EndTime - StartTime)\n// Filter for records with more than 10 failed attempts in 5-minute window and at least 1 successful attempt\n| where FailedAttempts > 10 and AuthenticationWindow <= 5m and SuccessfulAttempts >= 1\n// Extract user\'s name and UPN suffix using split function\n| extend Name = tostring(split(UserPrincipalName, \'@\', 0)[0]), UPNSuffix = tostring(split(UserPrincipalName, \'@\', 1)[0])\n'
    queryFrequency: 'P1D'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    startTimeUtc: null
    tactics: [
      'CredentialAccess'
    ]
    techniques: [
      'T1110'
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
            columnName: 'UserPrincipalName'
          }
          {
            identifier: 'Name'
            columnName: 'Name'
          }
          {
            identifier: 'UPNSuffix'
            columnName: 'UPNSuffix'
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
    ]
    sentinelEntitiesMappings: null
  }
}

resource workspace_Microsoft_SecurityInsights_7dde7097_eff0_4ded_a059_883c935ba1a7 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/7dde7097-eff0-4ded-a059-883c935ba1a7'
  kind: 'Scheduled'
  properties: {
    displayName: 'Potential Ransomware activity related to Cobalt Strike'
    description: 'This query searches for alerts related to suspected ransomware and Cobalt Strike activity, a tool used in numerous ransomware campaigns. It looks for alerts that indicate potential ransomware activity, such as attempts to clear security event logs, delete backup files, and execute Cobalt Strike malware.'
    severity: 'High'
    enabled: true
    query: '// Look for sc.exe disabling services\nAlertInfo \n// Attempts to clear security event logs. \n| where Title in("Event log was cleared", \n// List alerts flagging attempts to delete backup files. \n"File backups were deleted", \n// Potential Cobalt Strike activity - Note that other threat activity can also \n// trigger alerts for suspicious decoded content \n"Suspicious decoded content", \n// Cobalt Strike activity \n"\\\'Atosev\\\' malware was detected", \n"\\\'Ploty\\\' malware was detected", \n"\\\'Bynoco\\\' malware was detected",\n"\\\'Cobaltstrike\\\' malware was detected",\n"Echo command over pipe on localhost",\n"Known attack framework activity was observed",\n"An active \\\'Cobaltstrike\\\' malware was detected",\n"Suspicious \\\'CobaltStrike\\\' behavior was prevented",\n"Suspicious process launch by Rundll32.exe") \n| extend AlertTime = TimeGenerated | distinct AlertTime, AlertId, Title \n| join AlertEvidence on $left.AlertId == $right.AlertId\n| summarize by DeviceId, AlertTime, Title, AlertId\n// Get device IDs\n| join DeviceLogonEvents on $left.DeviceId == $right.DeviceId \n// Creating 10 day Window surrounding alert activity \n| where TimeGenerated < AlertTime + 12h and TimeGenerated > AlertTime - 12h // Projecting specific columns \n| project Title, DeviceName, DeviceId, TimeGenerated, LogonType, AccountDomain, AccountName, AccountSid, AlertTime, AlertId, RemoteIP, RemoteDeviceName\n| extend AccountFullName = tostring(strcat(AccountDomain, "\\\\", AccountName))\n| extend HostName = iff(DeviceName has \'.\', substring(DeviceName, 0, indexof(DeviceName, \'.\')), DeviceName)\n| extend DnsDomain = iff(DeviceName has \'.\', substring(DeviceName, indexof(DeviceName, \'.\') + 1), "")\n'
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
      {
        entityType: 'Account'
        fieldMappings: [
          {
            identifier: 'FullName'
            columnName: 'AccountFullName'
          }
          {
            identifier: 'Name'
            columnName: 'AccountName'
          }
          {
            identifier: 'DnsDomain'
            columnName: 'AccountDomain'
          }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [
          {
            identifier: 'Address'
            columnName: 'RemoteIP'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}

resource workspace_Microsoft_SecurityInsights_1c9a1ae2_f034_487d_9b4f_068a89aa86e0 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/1c9a1ae2-f034-487d-9b4f-068a89aa86e0'
  kind: 'Scheduled'
  properties: {
    displayName: 'Set-ExecutionPolicy Bypass'
    description: ''
    severity: 'Medium'
    enabled: true
    query: 'DeviceCustomScriptEvents\n| where ScriptContent == "Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope CurrentUser"\n| project ReportId, TimeGenerated, ActionType, DeviceName, DeviceId, InitiatingProcessAccountUpn, InitiatingProcessAccountObjectId, InitiatingProcessId, InitiatingProcessFileName, InitiatingProcessParentFileName, ScriptContent\n'
    queryFrequency: 'PT2H'
    queryPeriod: 'PT2H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT5H'
    suppressionEnabled: false
    startTimeUtc: null
    tactics: []
    techniques: []
    subTechniques: []
    incidentConfiguration: {
      createIncident: true
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT1H'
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
        ]
      }
      {
        entityType: 'Process'
        fieldMappings: [
          {
            identifier: 'ProcessId'
            columnName: 'InitiatingProcessId'
          }
          {
            identifier: 'CommandLine'
            columnName: 'InitiatingProcessFileName'
          }
        ]
      }
      {
        entityType: 'Account'
        fieldMappings: [
          {
            identifier: 'AadUserId'
            columnName: 'InitiatingProcessAccountObjectId'
          }
          {
            identifier: 'UPNSuffix'
            columnName: 'InitiatingProcessAccountUpn'
          }
        ]
      }
      {
        entityType: 'Process'
        fieldMappings: [
          {
            identifier: 'CommandLine'
            columnName: 'ScriptContent'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}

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

resource workspace_Microsoft_SecurityInsights_fa468a41_7d54_4d78_bded_874a1640e6a8 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/fa468a41-7d54-4d78-bded-874a1640e6a8'
  kind: 'Scheduled'
  properties: {
    displayName: 'TI map File Hash to DeviceFileEvents Event'
    description: 'Identifies a match in DeviceFileEvents Event data from any FileHash IOC from TI'
    severity: 'Medium'
    enabled: true
    query: 'let dt_lookBack = 1h;\nlet ioc_lookBack = 14d;\nlet DeviceFileEvents_ = (union\n(DeviceFileEvents | where TimeGenerated > ago(dt_lookBack) | where isnotempty(SHA1) | extend FileHashValue = SHA1),\n(DeviceFileEvents | where TimeGenerated > ago(dt_lookBack) | where isnotempty(SHA256) | extend FileHashValue = SHA256));\nlet Hashes = DeviceFileEvents_ | distinct FileHashValue;\nThreatIntelligenceIndicator\n| where isnotempty(FileHashValue)\n| where TimeGenerated > ago(ioc_lookBack)\n| where FileHashValue in (Hashes)\n| summarize LatestIndicatorTime = arg_max(TimeGenerated, *) by IndicatorId\n| where Active == true and ExpirationDateTime > now()\n| where Description !contains_cs "State: inactive;" and Description !contains_cs "State: falsepos;"\n| join kind=innerunique (DeviceFileEvents_) on $left.FileHashValue == $right.FileHashValue\n| where TimeGenerated < ExpirationDateTime\n| summarize TimeGenerated = arg_max(TimeGenerated, *) by  IndicatorId, DeviceId\n| project TimeGenerated, TrafficLightProtocolLevel, Description, ActivityGroupNames, IndicatorId, ThreatType, FileHashValue, FileHashType, ExpirationDateTime, ConfidenceScore, ActionType, DeviceId, DeviceName, FolderPath, RequestAccountDomain, RequestAccountName, RequestAccountSid, MachineGroup\n| extend timestamp = TimeGenerated\n'
    queryFrequency: 'PT1H'
    queryPeriod: 'P14D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    startTimeUtc: null
    tactics: [
      'Impact'
    ]
    techniques: []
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
            identifier: 'Name'
            columnName: 'RequestAccountName'
          }
          {
            identifier: 'Sid'
            columnName: 'RequestAccountSid'
          }
          {
            identifier: 'NTDomain'
            columnName: 'RequestAccountDomain'
          }
        ]
      }
      {
        entityType: 'FileHash'
        fieldMappings: [
          {
            identifier: 'Value'
            columnName: 'FileHashValue'
          }
          {
            identifier: 'Algorithm'
            columnName: 'FileHashType'
          }
        ]
      }
      {
        entityType: 'Host'
        fieldMappings: [
          {
            identifier: 'HostName'
            columnName: 'DeviceName'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}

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

resource workspace_Microsoft_SecurityInsights_0fafd038_1e8a_42c1_a667_0c2995c5fb16 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/0fafd038-1e8a-42c1-a667-0c2995c5fb16'
  kind: 'Scheduled'
  properties: {
    displayName: 'TI map Email entity to OfficeActivity'
    description: 'Identifies a match in OfficeActivity table from any Email IOC from TI'
    severity: 'Medium'
    enabled: true
    query: 'let dt_lookBack = 1h;\nlet ioc_lookBack = 14d;\nlet emailregex = @\'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\\.[a-zA-Z0-9-.]+$\';\nlet OfficeEvents = materialize(\n  OfficeActivity\n  | where isnotempty(UserId)\n  | where TimeGenerated >= ago(dt_lookBack)\n  | where UserId matches regex emailregex\n  | project-rename  OfficeActivity_TimeGenerated = TimeGenerated);\nlet OfficeActivityUPNs = OfficeEvents | distinct UserId = tolower(UserId) | summarize make_list(UserId);\nThreatIntelligenceIndicator\n| where isnotempty(EmailSenderAddress)\n| where TimeGenerated >= ago(ioc_lookBack)\n| where tolower(EmailSenderAddress) in (OfficeActivityUPNs)\n| summarize LatestIndicatorTime = arg_max(TimeGenerated, *) by IndicatorId\n| where Active == true and ExpirationDateTime > now()\n| where Description !contains_cs "State: inactive;" and Description !contains_cs "State: falsepos;"\n// using innerunique to keep perf fast and result set low, we only need one match to indicate potential malicious activity that needs to be investigated\n| join kind=innerunique (OfficeEvents) on $left.EmailSenderAddress == $right.UserId\n| where OfficeActivity_TimeGenerated < ExpirationDateTime\n| summarize OfficeActivity_TimeGenerated = arg_max(OfficeActivity_TimeGenerated, *) by IndicatorId, UserId\n| project OfficeActivity_TimeGenerated, Description, ActivityGroupNames, IndicatorId, ThreatType, Url, ExpirationDateTime, ConfidenceScore, EmailSenderName, EmailRecipient, EmailSourceDomain, EmailSourceIpAddress, EmailSubject, FileHashValue, FileHashType, UserId, ClientIP, Operation, UserType, RecordType, OfficeWorkload, Parameters\n| extend Name = tostring(split(UserId, \'@\', 0)[0]), UPNSuffix = tostring(split(UserId, \'@\', 1)[0])\n| extend timestamp = OfficeActivity_TimeGenerated\n'
    queryFrequency: 'PT1H'
    queryPeriod: 'P14D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    startTimeUtc: null
    tactics: [
      'InitialAccess'
    ]
    techniques: [
      'T1566'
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
            columnName: 'UserId'
          }
          {
            identifier: 'Name'
            columnName: 'Name'
          }
          {
            identifier: 'UPNSuffix'
            columnName: 'UPNSuffix'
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
      {
        entityType: 'URL'
        fieldMappings: [
          {
            identifier: 'Url'
            columnName: 'Url'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}

resource workspace_Microsoft_SecurityInsights_952002c2_3f86_42f4_a45f_4bb35a3f1cf3 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/952002c2-3f86-42f4-a45f-4bb35a3f1cf3'
  kind: 'Scheduled'
  properties: {
    displayName: 'AV detections related to Tarrask malware'
    description: 'This query looks for Microsoft Defender AV detections related to Tarrask malware. In Microsoft Sentinel, the SecurityAlerts table includes only the Device Name of the affected device, this query joins the DeviceInfo table to clearly connect other information such as Device group, ip, logged-on users etc. \n This would allow the Microsoft Sentinel analyst to have more context related to the alert, if available.\n Reference: https://www.microsoft.com/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/'
    severity: 'High'
    enabled: true
    query: 'let Tarrask_threats = dynamic(["HackTool:Win64/Tarrask!MS", "HackTool:Win64/Ligolo!MSR", "Behavior:Win32/ScheduledTaskHide.A", "Tarrask"]);\nDeviceInfo\n| extend DeviceName = tolower(DeviceName)\n| join kind=rightouter ( SecurityAlert\n| where ProviderName =~ "MDATP"\n| extend ThreatName = tostring(parse_json(ExtendedProperties).ThreatName)\n| extend ThreatFamilyName = tostring(parse_json(ExtendedProperties).ThreatFamilyName)\n| where ThreatName in~ (Tarrask_threats) or ThreatFamilyName in~ (Tarrask_threats)\n| extend CompromisedEntity = tolower(CompromisedEntity)\n) on $left.DeviceName == $right.CompromisedEntity\n| summarize by DisplayName, ThreatName, ThreatFamilyName, PublicIP, AlertSeverity, Description, tostring(LoggedOnUsers), DeviceId, TenantId , bin(TimeGenerated, 1d), CompromisedEntity, tostring(LoggedOnUsers), ProductName, Entities\n| extend HostName = tostring(split(CompromisedEntity, ".")[0]), DomainIndex = toint(indexof(CompromisedEntity, \'.\'))\n| extend HostNameDomain = iff(DomainIndex != -1, substring(CompromisedEntity, DomainIndex + 1), CompromisedEntity)\n'
    queryFrequency: 'P1D'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    startTimeUtc: null
    tactics: [
      'Persistence'
    ]
    techniques: [
      'T1053'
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
            columnName: 'CompromisedEntity'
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
        entityType: 'IP'
        fieldMappings: [
          {
            identifier: 'Address'
            columnName: 'PublicIP'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}

resource workspace_Microsoft_SecurityInsights_e233578a_71a6_46da_ae66_b48a2364a938 'Microsoft.OperationalInsights/workspaces/providers/alertRules@2023-12-01-preview' = {
  name: '${workspace}/Microsoft.SecurityInsights/e233578a-71a6-46da-ae66-b48a2364a938'
  kind: 'Scheduled'
  properties: {
    displayName: 'Scheduled Task Hide'
    description: 'This query detects attempts by malware to hide the scheduled task by deleting the SD (Security Descriptor) value. Removal of SD value results in the scheduled task disappearing from schtasks /query and Task Scheduler.\n The query requires auditing to be turned on for HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree registry hive as well as audit policy for registry auditing to be turned on.\n Reference: https://www.microsoft.com/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/\n Reference: https://4sysops.com/archives/audit-changes-in-the-windows-registry/'
    severity: 'High'
    enabled: true
    query: 'SecurityEvent\n| where EventID == 4657\n| extend EventData = parse_xml(EventData).EventData.Data\n| mv-expand bagexpansion=array EventData\n| evaluate bag_unpack(EventData)\n| extend Key = tostring(column_ifexists(\'@Name\', "")), Value = column_ifexists(\'#text\', "")\n| evaluate pivot(Key, any(Value), TimeGenerated, TargetAccount, Computer, EventSourceName, Channel, Task, Level, EventID, Activity, TargetLogonId, SourceComputerId, EventOriginId, Type, _ResourceId, TenantId, SourceSystem, ManagementGroupName, IpAddress, Account)\n| extend ObjectName = column_ifexists(\'ObjectName\', ""), OperationType = column_ifexists(\'OperationType\', ""), ObjectValueName = column_ifexists(\'ObjectValueName\', "")\n| where ObjectName has \'Schedule\\\\TaskCache\\\\Tree\' and ObjectValueName == "SD" and OperationType == "%%1906"  // %%1906 - Registry value deleted\n| extend HostName = tostring(split(Computer, ".")[0]), DomainIndex = toint(indexof(Computer, \'.\'))\n| extend HostNameDomain = iff(DomainIndex != -1, substring(Computer, DomainIndex + 1), Computer)\n| extend AccountName = tostring(split(TargetAccount, @\'\\\')[1]), AccountNTDomain = tostring(split(TargetAccount, @\'\\\')[0])\n| extend timestamp = TimeGenerated\n'
    queryFrequency: 'P1D'
    queryPeriod: 'P1D'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: 'PT1H'
    suppressionEnabled: false
    startTimeUtc: null
    tactics: [
      'DefenseEvasion'
    ]
    techniques: [
      'T1562'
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
            columnName: 'TargetAccount'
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
            identifier: 'DnsDomain'
            columnName: 'HostNameDomain'
          }
        ]
      }
    ]
    sentinelEntitiesMappings: null
  }
}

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
