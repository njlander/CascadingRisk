---
Node Type: FixedAsset
NEEDS:
SUPPLIES:
  - "[[Electricity]]"
ENABLES:
THREATENED_BY:
CAUSES:
MITIGATES:
BACKUP_FOR: "[[Electrical Grid]]"
LOCATED_IN: "[[Floodplain]]"
---
# Vulnerabilities
<!-- Example follows -->

| Hazard         | Exposure    | Condition          | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| -------------- | ----------- | ------------------ | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Flood]]  | Conditional | [[Floodplain]] | Very High     | 0.2                       | 0.5                          | 0.9                       |
| [[Storms]] | Yes         |                    | Very Low      | 0.02                      | 0.05                         | 0.1                       |
# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |

# Description
Generators need fuel. That's in a tank which will need to be refilled by a truck. (Maybe a car or pickup, but let's just say truck, it should cascade the same way).
This has a definite time dependency, but in MVP fuel is not included. 

v2: 
Standby Generator -[:NEEDS]->Parts and Maintenance <!--but low value in a disaster-->
<!--Don't put them where they'll get flooded or buried-->
Standby Generator -:ImpactedBy->Landslide IF -:AdjacentTo->Steep Slopes
and need fuel, obviously
