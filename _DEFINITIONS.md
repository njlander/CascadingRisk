# Node Types (labels)
- FixedAsset (bridges, substations, buildings, etc)
- MobileAsset (vehicles, equipment, etc)
- ClimateHazard (flood, heatwave, bushfire, etc)
- Service (electricity, water, transport, meals, etc)
- Consequence (service disruptions, economic loss, asset failure?)
- User (people, businesses/community)
- Environment
# Relationship types

| Relationship Type | Markdown Syntax   | BN Edge Direction <br>(Parent &rarr; Child) | Notes                                                                                                                                                                                                                                                                                                                                                                    |
| ----------------- | ----------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| NEEDS             | A NEEDS B         | B &rarr; A                                  | Asset (A) requires something for operation<br>`Asset NEEDS Asset`<br>`Asset NEEDS Service`<br>`User NEEDS Service`<br><br>Asset (A) fails with **p(100%)** if the 'need' (B) fails                                                                                                                                                                                       |
| SHOULD_HAVE       | A SHOULD_HAVE B   | B &rarr; A                                  | As per NEEDS but<br><br>Asset (A) fails with **p(75%)** if the 'need' (B) fails                                                                                                                                                                                                                                                                                          |
| NICE_TO_HAVE      | A NICE_TO_HAVE B  | B &rarr; A                                  | As per NEEDS but<br><br>Asset (A) fails with **p(30%)** if the 'need' (B) fails                                                                                                                                                                                                                                                                                          |
| SUPPLIES          | A SUPPLIES B      | A &rarr; B                                  | Asset (A) supplies an implied output to another asset (B), which then supplies a service. Could be encoded as a NEED in reverse, but easier to think this way.<br>E.g., <br>`Asset SUPPLIES Asset`<br>`Asset SUPPLIES Service`<br><br>Child (B) fails with **p(100%)** if the Asset (A) fails *unless there is a backup* noting there may be a time dependency involved. |
| BACKUP_FOR        | A BACKUP_FOR B    | No direct edge, used to shape CPDs          | If `A BACKUP_FOR B`, and both `A` and `B` `SUPPLIES` the same Service `S`, then `A` and `B` are both parents of `S`.<br>`S` fails only if all supplying assets (primary and backups) have failed.                                                                                                                                                                        |
| THREATENS         | A THREATENS B     | A &rarr; B                                  | `ClimateHazard THREATENS Asset`<br>`ClimateHazard THREATENS User`<br><br>Failure depends on severity and is defined in Vulnerability tables                                                                                                                                                                                                                              |
| THREATENED_BY     | A THREATENED_BY B | B &rarr; A                                  | `User THREATENED_BY Consequence`<br>WIP                                                                                                                                                                                                                                                                                                                                  |
| CAUSES            | A CAUSES B        | A &rarr; B                                  | Failure of something causes a consequence<br>`Asset failure CAUSES Consequence`<br>`Service failure CAUSES Consequence`<br>`Consequence CAUSES Consequence`<br><br>Consequence occurs in line with the Vulnerability tables                                                                                                                                              |
| LOCATED_IN        | A LOCATED_IN B    | No direct edge, used as spatial filter      | `Asset LOCATED_IN Environment`<br><br>Used to decide whether a hazard can actually affect an asset. E.g. Flood only threatens assets `LOCATED_IN` environments where Flood `OCCURS_IN`.                                                                                                                                                                                  |
| OCCURS_IN         | A OCCURS_IN B     | No direct edge, used as spatial filter      | `ClimateHazard OCCURS_IN Environment`<br>Together with `LOCATED_IN`, determines which hazards are relevant to which assets.                                                                                                                                                                                                                                              |
# Vulnerability Ranges
Probability of failure under a high severity situation
This is an aide-memoire. 'Vulnerability' is not used in code, this helps me be consistent when filling out vulnerability tables. 

| Vulnerability | p(Fail \| Major Severity) |
| ------------- | ------------------------- |
| None          | 0                         |
| Very Low      | 0.01-0.20                 |
| Low           | 0.21-0.40                 |
| Medium        | 0.41-0.60                 |
| High          | 0.61-0.80                 |
| Very High     | 0.81-1.00                 |
## Vulnerability Tables
Currently the vulnerability tables just have climate hazards, should they also have consequences in there?
Going to say No for now because:
- nodes see hazards as hazards, which suggests they should be included
- the vulnerabilities table can be used to indicate the results for varying degrees of severity, but this is just a simple model: on-off for consequences
- if consequences are included in the table, you can't say if exposure or conditions occur because they are emergent properties, whereas climate hazards are initial conditions. 
- the scales in the vulnerabilities and time tables will overlap too much and be too confusing. 

 