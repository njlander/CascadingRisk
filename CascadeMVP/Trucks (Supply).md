---
Node Type: MobileAsset
NEEDS:
  - "[[Road Network]]"
SUPPLIES:
  - "[[Medicine]]"
  - "[[Meals]]"
ENABLES:
THREATENED_BY:
CAUSES:
MITIGATES:
BACKUP_FOR:
LOCATED_IN: "[[Floodplain]]"
---
# Vulnerabilities
<!-- Example follows -->

| Hazard         | Exposure    | Condition          | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| -------------- | ----------- | ------------------ | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Flood]]  | Conditional | [[Floodplain]] | High          | 0.1                       | 0.4                          | 0.8                       |
| [[Storms]] | Yes         |                    | Medium        | 0.02                      | 0.2                          | 0.5                       |
# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |

# Description
Trucks move stuff around. They obviously need to fill up, but the focus here is on trucks coming in from outside to supply things. (So the value on fuel here will be low).

V2 has time dependency with fuel supply, but fuel not included in MVP

## Relationships
<!--Trucks -[:NEEDS]->[[Road Network]] <!-- high value -->
<!--Trucks -[:NEEDS]->[[Fuel]] <!--excluded for MVP-->

<!--As per *vehicles*. Excluded for MVP:-->
<!--Trucks -[:ImpactedBy]->[[Flood]] IF -[:AdjacentTo]->[[Floodplain]]-->
<!--Trucks -[:ImpactedBy]->[[Storms]] IF -[:AdjacentTo]->[[Forest]]--> <!-- or they might just get thrown around by a cyclone -->
<!--Trucks -[:ImpactedBy]->[[Bushfire]] IF -[:AdjacentTo]->[[Forest]]<!--here: flames for vehicle damage. Visibility is picked up via road network-->
## Consequences
<!--Trucks -[:LeadsTo]-> [[C - Supply Chain Disruption]] Excluded MVP-->



