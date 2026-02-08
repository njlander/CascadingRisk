---
Node Type: Service
SERVES:
THREATENED_BY:
CAUSES:
  - "[[C - Health and Wellbeing]]"
MITIGATES:
BACKUP_FOR:
LOCATED_IN:
---
# Vulnerabilities

| Hazard                  | Exposure    | Condition       | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| ----------------------- | ----------- | --------------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Extreme Temperature]] | Conditional | [[Electricity]] | High          | 0.3                       | 0.6                          | 0.8                       |


# Time Dependency

| Condition       | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes                                                                                                                      |
| --------------- | ---------------------- | ---------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| [[Electricity]] | 0.5                    | [[Extreme Temperature]]                        | Some medicine can be expected to spoil in say 12h without refrigeration. Failure rate is estimated to be higher than food. |
# Description
Keeping it simple, let's assume all medicine is at the hospital (where 'hospital' might include other medical centres).
Medicine ultimately comes in by vehicle although it might be airdropped by helicopter. A lot of it needs to be in a cold chain, but that's maintained by the hospital (and the trucks).
## Relationships
<!-- *maybe add refrigeration here* -->
<!--Medicine -[:NEEDS]->[[Trucks]] updated to trucks provide medicine-->
<!--Medicine -[:NEEDS]->[[Helicopters]] as per trucks, but not in MVP-->
<!--Medicine -[:ImpactedBy]->[[Extreme Temperature]] IF [[C - Power Failure]]-->

## Consequences
<!--Medicine -[:LeadsTo]-> [[C - Injuries to People]]-->
<!--Medicine -[:LeadsTo]-> [[C - Health and Wellbeing]]-->
