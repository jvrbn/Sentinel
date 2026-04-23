extension MicrosoftSecurity
 
// Example: Detection Rule (one of several supported resource types)
resource detectionRule 'Microsoft.Security/detectionRules@2026-01-01-preview' = {
  displayName: 'S&C configuration modification'
  isEnabled: true
  queryCondition: {
    queryText: loadTextContent('queries/SecurityComplianceChange.kql')
  }
  schedule: {
    period: '0'
  }
  detectionAction: {
    alertTemplate: {
      title: 'S&C configuration modification'
      description: 'Custom detection for Security and Compliance configuration changes. Please investigate the alert and take necessary actions.'
      severity: 'medium'
      category: 'Execution'
      recommendedActions: 'Investigate'
      mitreTechniques: []
      impactedAssets: [
        {
          '@odata.type': '#microsoft.graph.security.impactedUserAsset'
          identifier: 'accountObjectId'
        }
      ]
    }
    responseActions: []
  }
}
 
// Other resource types: Microsoft.Security/<resourceType>@<apiVersion>
