---
Node Type: FixedAsset
NEEDS:
SUPPLIES: "[[Clean Water]]"
ENABLES:
THREATENED_BY:
CAUSES:
MITIGATES:
BACKUP_FOR:
LOCATED_IN:
---
# Vulnerabilities
<!-- Example follows -->

| Hazard | Exposure | Condition | Vulnerability | p(Fail \| Minor Severity) | p(Fail \| Moderate Severity) | p(Fail \| Major Severity) |
| ------ | -------- | --------- | ------------- | ------------------------- | ---------------------------- | ------------------------- |
|        |          |           |               |                           |                              |                           |

# Time Dependency
<!-- Example follows -->

| Condition | Time to Failure (days) | Applies Vulnerability / Probability of Failure | Notes |
| --------- | ---------------------- | ---------------------------------------------- | ----- |
|           |                        |                                                |       |

# Description
Water is delivered through the pipeline from the treatment plant and via pump stations. It might be susceptible to damage from ground movement, depending on where you are. I can't see flood or fire being an issue as I'm assuming it's underground and full of water. 

No vulnerabilities in V1
## Relationships
<!--Water Pipeline -[:NEEDS]->[[Water Treatment Plant]] <!--ultimate source of the treated water-->
<!--Water Pipeline -[:NEEDS]->[[Pumps]] <!--which here includes the pump station, but excluded for MVP-->
<!--Water Pipeline -[:NEEDS]->[[Parts and Maintenance]] <!--also excluded from MVP-->

<!--A pipeline might get damaged by ground movement, excluded for MVP-->
<!--Water Pipeline -[:ImpactedBy]->[[Ground Movement]] IF -[:AdjacentTo]->[[Susceptible Soils]]-->
<!--If it goes up or down a slope that slides away beneath it, that's also a problem-->
<!--Water Pipeline -[:ImpactedBy]->[[Landslide]] IF -[:AdjacentTo]->[[Steep Slopes]] landslide and ground movement have been combined-->
