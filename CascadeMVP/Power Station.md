---
Node Type: FixedAsset
NEEDS:
  - "[[Clean Water (Industrial)]]"
SUPPLIES:
  - "[[Electrical Grid]]"
ENABLES:
THREATENED_BY:
CAUSES:
MITIGATES:
BACKUP_FOR:
LOCATED_IN: "[[Floodplain]]"
---
# Vulnerabilities
<!-- Example follows .1 .4 .8-->

| Hazard     | Exposure    | Condition      | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| ---------- | ----------- | -------------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Flood]]  | Conditional | [[Floodplain]] | High          | 1                         | 1                            | 1                         |
| [[Storms]] | Yes         |                | Low           | 0.1                       | 0.2                          | 0.4                       |
# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |

# Description
Needs:
- LNG Supply which for V2 implies it is *indirectly* threatened by supply chain failures / open sea lanes, etc. This, of course, is about *direct* threats. The model works out the cascades.
- That said, if LNG can't get through for a few days, stockpiles will run down, so V2 needs a time component.
- Parts and Maintenance
but that's not for MVP
Also remember, the grid fails in the heat, the power station doesn't. Maybe that part of the grid is geographically in the power station, but we need a demarcation somewhere. 
NEEDS clean water deleted to avoid a loop :( 
