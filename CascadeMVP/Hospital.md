---
Node Type: FixedAsset
NEEDS:
  - "[[Clean Water]]"
SHOULD_HAVE:
  - "[[Electricity]]"
  - "[[Staff]]"
NICE_TO_HAVE:
  - "[[Meals]]"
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
Regional hospital, serving let's say Port Hedland
CAUSES means failure of the hospital causes something.
<!--Serves Community/Patients (Excluded for MVP) BUT Services serve, assets don't. Pick it up through the patients needing the hospital-->
**Extreme temp** is set as conditional because, for MVP, it's only a problem if the cooling fails. Actually, for any disaster model, because risks like material heat degradation don't really play out on the scale of extreme events.  
**Flood** is set as conditional because maybe you're planning where to put a hospital. Or you're looking at a number of hospitals in a portfolio. For a one-off case, it would be yes/no.
No time dependencies as heat build-up in a power failure is picked up by the Patients and Staff nodes. CHECK THIS!!

should be PROVIDES Healthcare (v2)
NEEDS communications
does it need Medicine? or do patients need medicine?

Causes C - HWB to avoid a loop

For V2:
- c.f. HospitalOLD for further relationships for V2. 
- Include extreme rain, drought (WC chillers, clean water), bushfire (and smoke).
