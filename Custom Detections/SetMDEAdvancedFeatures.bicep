extension MicrosoftSecurity
 
// Example: Detection Rule (one of several supported resource types)
resource detectionRule 'Microsoft.Security/detectionRules@2026-01-01-preview' = {
  displayName: 'ConfigurationDrift-SetAdvancedFeatures-MDE'
  isEnabled: true
  queryCondition: {
    queryText: loadTextContent('queries/SetMDEAdvancedFeatures.kql')
  }
  schedule: {
    period: '3H'
  }
  detectionAction: {
    alertTemplate: {
      title: 'ConfigurationDrift-SetAdvancedFeatures-MDE'
      description: 'Custom detection for Configuration Drift - Set Advanced Features - MDE. Please investigate the alert and take necessary actions.'
      severity: 'medium'
      category: 'Execution'
      recommendedActions: 'Investigate'
      mitreTechniques: []
      impactedAssets: [
        {
          '@odata.type': '#microsoft.graph.security.impactedUserAsset'
          identifier: 'accountId'
        }
      ]
    }
    responseActions: []
  }
}
 
// Other resource types: Microsoft.Security/<resourceType>@<apiVersion>
