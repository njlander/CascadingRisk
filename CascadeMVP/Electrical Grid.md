---
Node Type: FixedAsset
NEEDS:
PROVIDES:
SUPPLIES: "[[Electricity]]"
THREATENED_BY:
CAUSES:
MITIGATES:
BACKUP_FOR:
LOCATED_IN:
---
# Vulnerabilities
<!-- THREATENED_BY, above, shows the hazards a node is exposed to, this table describes the degree of vulnerability -->
<!-- Example follows -->

| Hazard                  | Exposure    | Condition      | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| ----------------------- | ----------- | -------------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Extreme Temperature]] | Yes         |                | High          | 0.25                      | 0.4                          | 0.7                       |
| [[Flood]]               | Conditional | [[Floodplain]] | Very High     | 0.5                       | 0.7                          | 0.9                       |
| [[Storms]]              | Yes         |                | Very High     | 0.5                       | 0.8                          | 0.9                       |

# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |

# Description
Obviously, vulnerability to these things depends on the actual grid: above ground, under ground, old transmission line structures, that sort of thing.
No time dependency, it's on or off. 
transmission lines sending power between grid and various assets.
Going to be threatened by hazards
Located_In also means Located_Near
V2: add Bushire, Ground Movement hazards. Add Located_In Forest.