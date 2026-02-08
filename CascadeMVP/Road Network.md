---
Node Type: FixedAsset
NEEDS:
PROVIDES:
ENABLES:
THREATENED_BY:
CAUSES:
MITIGATES:
BACKUP_FOR:
LOCATED_IN: "[[Floodplain]]"
---
# Vulnerabilities
<!-- Example follows -->

| Hazard                      | Exposure    | Condition          | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| --------------------------- | ----------- | ------------------ | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Extreme Temperature]] | Yes         |                    | Very Low      | 0.01                      | 0.05                         | 0.1                       |
| [[Flood]]               | Conditional | [[Floodplain]] | High          | 0.1                       | 0.4                          | 0.8                       |
| [[Storms]]              | Yes         |                    | Very Low      | 0.05                      | 0.1                          | 0.15                      |
# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |

# Description
Roads are a major weak point: they are susceptible to a lot and enable a lot. Geography is important, too. For MVP it is simplified a lot.
That said, for the three hazards running in MVP, roads are vulnerable to each: 
- extreme heat may melt a bit of road. More of an inconvenience, really.
- storms may knock over road furniture, e.g., overhead gantries / signs, and block the road

## Relationships
<!--Road Network -[:ImpactedBy]->[[Flood]] IF -[:AdjacentTo]->[[Floodplain]]-->
<!--Road Network -[:ImpactedBy]->[[Flood]] IF -[:AdjacentTo]->[[River or Lake]] <!--i.e., a bridge crosses the river-->
<!--Road Network -[:ImpactedBy]->[[Landslide]] IF -[:AdjacentTo]->[[Steep Slopes]] <!--that are vulnerable-->
<!--Road Network -[:ImpactedBy]->[[Bushfire]] IF -[:AdjacentTo]->[[Forest]] <!--that is vulnerable, i.e., flames for closing the road and melting the road, smoke for visibility. For smoke, it's more about being downwind than directly adjacent-->

## Consequences
<!--Road Network -[:LeadsTo]-> [[C - Travel Disruption]]-->
<!--Road Network -[:LeadsTo]-> [[C - Emergency Services Cut]]-->