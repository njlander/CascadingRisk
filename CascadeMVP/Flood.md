---
Node Type: ClimateHazard
THREATENS:
  - "[[Hospital]]"
  - "[[Electrical Grid]]"
  - "[[Power Station]]"
  - "[[Standby Generator]]"
  - "[[Road Network]]"
  - "[[Water Treatment Plant]]"
  - "[[Kitchen]]"
  - "[[Staff]]"
  - "[[Patients]]"
  - "[[Trucks (Supply)]]"
CAUSES:
OCCURS_IN: "[[Floodplain]]"
---
# Vulnerabilities
<!-- Climate hazards are blank. The tables are included for consistency -->
<!-- Example follows -->

| Hazard                      | Exposure    | Condition                 | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| --------------------------- | ----------- | ------------------------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
|                             |             |                           |               |                           |                              |                           |
# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |
# Description
For a flood to be a problem, it needs a floodplain. Not sure if the logic is that simple though

Also, floods occur when you have extreme rain in the watershed, or storm surge on the coast. In both cases, Flood partners with Floodplain in an IF statement, not sure it needs to be linked beyond that.

## Relationships
<!--Post MVP: Flood -[:NEEDS]->[[Extreme Rain]]-->
## Consequence
<!--Flood -[:LeadsTo]-> [[C - Material Degradation]]--> <!--not for MVP-->
<!--Flood -[:LeadsTo]-> [[C - Supply Chain Disruption]]-->  <!--not for MVP-->

