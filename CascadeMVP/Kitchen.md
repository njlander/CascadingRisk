---
Node Type: FixedAsset
NEEDS:
  - "[[Clean Water]]"
SHOULD_HAVE:
  - "[[Electricity]]"
  - "[[Trucks (Supply)]]"
SUPPLIES: "[[Trucks (Delivery)]]"
ENABLES:
THREATENED_BY:
CAUSES:
MITIGATES:
BACKUP_FOR:
LOCATED_IN:
---
# Vulnerabilities
<!-- Example follows -->

| Hazard                  | Exposure    | Condition       | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| ----------------------- | ----------- | --------------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Extreme Temperature]] | Conditional | [[Electricity]] | Medium        | 0.05                      | 0.2                          | 0.5                       |
| [[Flood]]               | Conditional | [[Floodplain]]  | Very High     | 0.2                       | 0.5                          | 0.9                       |
| [[Storms]]              | Yes         |                 | Low           | 0.02                      | 0.1                          | 0.3                       |
# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |

# Description
Formerly 'Caterers', renamed to make clear it's a physical asset.
Other notes as per Hospital. 
## Relationships
<!--Caterers -[:NEEDS]->[[Trucks]] <!-- to bring in supplies and deliver meals -->
<!--Caterers -[:NEEDS]->[[Food]] <!-- to make the meal. Excluding for MVP -->
<!--Caterers -[:NEEDS]->[[Electricity]] <!-- for refrigeration -->
<!--Caterers -[:ImpactedBy]->[[Extreme Temperature]] IF [[C - Power Failure]] <!-- electricity and hence refrigeration fails-->
<!-- (Maybe this needs a 'Refrigeration' node instead, and that needs 'Electricity') -->




