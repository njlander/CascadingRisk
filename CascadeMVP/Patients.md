---
Node Type: User
NEEDS:
  - "[[Meals]]"
  - "[[Medicine]]"
  - "[[Clean Water]]"
SHOULD_HAVE:
  - "[[Hospital]]"
THREATENED_BY:
  - "[[C - Food Insecurity]]"
  - "[[C - Water Insecurity]]"
  - "[[C - Health and Wellbeing]]"
LOCATED_IN:
---
# Vulnerabilities
<!-- Example follows -->

| Hazard                  | Exposure    | Condition       | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| ----------------------- | ----------- | --------------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Extreme Temperature]] | Conditional | [[Electricity]] | Very High     | 0.25                      | 0.4                          | 0.8                       |
| [[Flood]]               | Conditional | [[Floodplain]]  | Very High     | 0.5                       | 0.7                          | 0.9                       |
| [[Storms]]              | Yes         |                 | High          | 0.3                       | 0.5                          | 0.7                       |

# Time Dependency
<!-- Example follows -->

| Condition                    | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes                                                                                                                                                                                                |
| ---------------------------- | ---------------------- | ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [[Electricity]]              | 0.375                  | [[Extreme Temperature]]                        | After 6 hours with no AC on a really hot day, plus another 3h for thermal lag in the building, (9h = 0.375day), you can expect people to start to drop, especially patients who are more vulnerable. |
| [[C - Food Insecurity]]      | 2                      | 0.2                                            | After 2 days without food, 20% mortality                                                                                                                                                             |
| [[C - Food Insecurity]]      | 3                      | 0.4                                            | After 3 day without food, 40% cumulative mortality                                                                                                                                                   |
| [[C - Food Insecurity]]      | 4                      | 0.75                                           | After 4 day without food, 75% cumulative mortality                                                                                                                                                   |
| [[C - Food Insecurity]]      | 5                      | 0.95                                           | After 5 day without food, 95% cumulative mortality                                                                                                                                                   |
| [[C - Water Insecurity]]     | 1                      | 0.8                                            | After 1 day without water, 80% mortality                                                                                                                                                             |
| [[C - Water Insecurity]]     | 2                      | 0.95                                           | After 2 day without water, 95% cumulative mortality                                                                                                                                                  |
| [[C - Water Insecurity]]     | 3                      | 1.0                                            | After 3 day without water, 100% cumulative mortality                                                                                                                                                 |
| [[C - Health and Wellbeing]] | 3                      | 0.4                                            | Here, HWB means access to medicine, medical consumables, etc.<br>Assuming hospitals hold stockpiles for several days                                                                                 |
| [[C - Health and Wellbeing]] | 4                      | 0.6                                            |                                                                                                                                                                                                      |
| [[C - Health and Wellbeing]] | 5                      | 0.7                                            | not everyone will croak.                                                                                                                                                                             |

# Description
To get patients to hospital you need ambulances or other vehicles, or they might just walk up. Or they might be stranded, in which case you need other emergency services.
CHANGE NODE TYPE TO USER. (was People)

## Relationships
<!--Patients -[:Needs]->[[Ambulances]]-->
<!--Patients -[:Needs]->[[Other Vehicles]]-->
<!--Patients -[:Needs]->[[Other Emergency Services]]-->
<!-- add medical consumables -->
## Consequences
<!--Patients -[:LeadsTo]-> [[MVP C - Health and Wellbeing]] I think this is redundant. In the new taxonomy I think this is redundant-->

