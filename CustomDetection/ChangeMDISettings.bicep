extension MicrosoftSecurity
 
// Example: Detection Rule (one of several supported resource types)
resource detectionRule 'Microsoft.Security/detectionRules@2026-01-01-preview' = {
  displayName: 'Change MDI action settings'
  isEnabled: true
  queryCondition: {
    queryText: loadTextContent('queries/ChangeMDIActionSettings.kql')
  }
  schedule: {
    period: '0'
  }
  detectionAction: {
    alertTemplate: {
      title: 'Change MDI action settings'
      description: 'Custom detection for Change MDI action settings. Please investigate the alert and take necessary actions.'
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
