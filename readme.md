# Sentinel ADO repo
### Manage Analytics Rules with Bicep

#### Clean JSON
­­<jq 'del(
  .resources[].id,
  .resources[].etag,
  .resources[].systemData,
  .resources[].properties.id,
  .resources[].properties.lastModifiedUtc,
  .resources[].properties.alertRuleTemplateName,
  .resources[].properties.templateVersion
)' Azure_Sentinel_analytics_rules.json > cleaned.json>

