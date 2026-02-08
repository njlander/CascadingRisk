---
Node Type: FixedAsset
NEEDS:
  - "[[Electricity]]"
SUPPLIES:
  - "[[Water Pipeline]]"
ENABLES:
THREATENED_BY:
CAUSES:
MITIGATES:
BACKUP_FOR:
LOCATED_IN: "[[Floodplain]]"
---
# Vulnerabilities
<!-- Example follows -->

| Hazard    | Exposure    | Condition      | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| --------- | ----------- | -------------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Flood]] | Conditional | [[Floodplain]] | Medium        | 0.05                      | 0.25                         | 0.6                       |
# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |

# Description
For the WTP to provide clean water it needs a water supply and power and water cleaning stuff
Simplifying for MVP however.
Some plants, e.g., older desal, may be vulnerable / threatened_by extreme temperature. Other potential threats (V2) include internal flooding due to extreme rain, potentially bushfire.
Consider for V2 that Incoming Water Supply needs to be clean so the works don't get gummed up. A WTP may be vulnerable to getting gummed upby terrible water / jelly fish plagues / etc.

## Relationships
<!--Water Treatment Plant -[:NEEDS]->[[Incoming Water Supply]] <!--Assuming the plant is on top of the water supply and no additional piping is needed-->
<!--Water Treatment Plant -[:NEEDS]->[[Electricity]]-->
<!--Water Treatment Plant -[:NEEDS]->[[Parts and Maintenance]]-->

<!--The plant will most likely be susceptible to flooding-->
<!--Water Treatment Plant -[:ImpactedBy]->[[Flood]] IF -[;AdjacentTo]->[[Floodplain]]-->

## Consequences
Water Treatment Plant -[:LeadsTo]-> [[C - Water Insecurity]]
