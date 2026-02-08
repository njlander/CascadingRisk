---
Node Type: Service
SERVES:
THREATENED_BY:
CAUSES:
  - "[[C - Health and Wellbeing]]"
  - "[[C - Food Insecurity]]"
MITIGATES:
BACKUP_FOR:
LOCATED_IN:
---
# Vulnerabilities

| Hazard                  | Exposure    | Condition       | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| ----------------------- | ----------- | --------------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
| [[Extreme Temperature]] | Conditional | [[Electricity]] | Medium        | 0.2                       | 0.4                          | 0.6                       |


# Time Dependency

| Condition       | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes                                                                |
| --------------- | ---------------------- | ---------------------------------------------- | -------------------------------------------------------------------- |
| [[Electricity]] | 0.5                    | [[Extreme Temperature]]                        | Some food can be expected to spoil in say 12h without refrigeration. |

# Description
Meals for the hospital are either imported ready to eat, or are made on site. For MVP, meals just exist. As a service, they are provided and enabled by others, they don't need anything.
(As per LLM, it may pay in future to introduce a Transportation service, although services don't enable services, so leave it out for now.).
## Relationships
<!--Meals -[:NEEDS]->[[Trucks]] <!--maybe trucks PROVIDE transportation, transportation ENABLES meals? Maybe later, keep as is for now-->
<!--Meals -[:NEEDS]->[[Caterers]]<!--For meals made on site (remembering this is a hospital example)... That said, in new taxonomy, Caterers PROVIDE Meals-->
<!--Meals -[:NEEDS]->[[Food]] <!-- *edit since handover to coding* --> 
<!-- Food Market *deleted link* -->
<!--Meals -[:NEEDS]->[[Staff]] <!-- to make the food -->

