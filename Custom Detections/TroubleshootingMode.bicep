extension MicrosoftSecurity
 
// Example: Detection Rule (one of several supported resource types)
resource detectionRule 'Microsoft.Security/detectionRules@2026-01-01-preview' = {
  displayName: 'Troubleshooting Mode Enabled'
  isEnabled: true
  queryCondition: {
    queryText: loadTextContent('queries/TroubleshootingMode.kql')
  }
  schedule: {
    period: '0'
  }
  detectionAction: {
    alertTemplate: {
      title: 'Troubleshooting Mode Enabled'
      description: 'Custom detection for Troubleshooting Mode Enabled. Please investigate the alert and take necessary actions.'
      severity: 'medium'
      category: 'Execution'
      recommendedActions: 'Investigate'
      mitreTechniques: []
      impactedAssets: [
        {
          '@odata.type': '#microsoft.graph.security.impactedDeviceAsset'
          identifier: 'deviceId'
        }
      ]
    }
    responseActions: []
  }
}
 
// Other resource types: Microsoft.Security/<resourceType>@<apiVersion>
