Goal of exercise
Goal of exercise
I want to understand how risk cascades through a system, and I particularly want to be able to identify key weak points in a system. These weak points may either:
- have a low probability of failure on their own, (i.e., when directly exposed to a hazard), but a higher probability when the various antecedents, sometimes several steps away, are considered; or
- have a low consequence of failure on their own but, should they fail, cause higher impacts on the system as a whole due to the various downstream parts of the system. i.e., the weak points would be on multiple critical paths causing system failure.
So far I have mapped out a minimum viable product (MVP) for a healthcare system in a remote community using .md files in Obsidian. _ DEFINITIONS.md describes the relationships (edges) for each of the components (nodes)
The node definitions (all .md files) describe the relationships between nodes and I have, for now, included tables of vulnerabilities, and left placeholders for time-dependent considerations. 
I have also developed a python script to turn this into a Bayesian network, however it isn't quite there. Previous chat introduced betweenness centrality and sensitivity to work out critical nodes. In short:
`Sensitivity Score`  
`For each node, we set its P(fail) to 0 (simulate hardening it), re-run inference, and measure how much the **average P(fail) across all Consequence nodes** decreases—higher decrease = higher sensitivity.`  
`Betweenness Centrality`  
`Counts how many shortest paths between all pairs of nodes pass through a given node—nodes that sit on many paths between other nodes score higher (structural bottleneck measure).`
My recommendation was to 
- First force nodes to failure and see what the downstream impacts are. I like that because there may be something of low likelihood of failure which can have outsized impacts, and I want to capture those.
- Then filter for vulnerability. For example, trucks are vulnerable to floods and storms, sure, but they can drive away to safety and roads are the critical thing.  

This led to a discussion on attribution of sensitivity. To clarify the intent, it may be that something has lots of dependents (e.g., trucks, electricity) but I can see that in Obsidian natively. (Obsidian scales nodes based on number of connections.) The insight I'm trying to get here is to say trucks are important, but there are upstream points of failure (e.g., roads) that will cause the highly-connected node to fail. So I shouldn't be making trucks more resilient, I should be making the roads more resilient. 

Now, when there's an upstream chain (electricity &larr; electrical grid &larr; power station &larr; clean water (industrial)), the value is seeing which of the nodes is most vulnerable to the hazard (in this case, electrical grid). In the current model, clean water (industrial) has no vulnerabilities listed. The power station has some vulnerability, so could fail, but it's modelled as being pretty solid, so the model should be telling the user to invest in bullet-proofing the grid first. 

In analysing these chains, proximity to a node in question does not need to be factored into the calculation (previous chat tried to do this, saying nodes were less important the further they were from things).

This work led to a realisation that any one node has upstream branches, so the most vulnerable node at one step above might not represent the branch with the actual critical weak point. This led LLM tracing up from consequences, which is where it went to custard, because of the backwards relationships involved. See the Definitions.md file. However, the current version is able to handle the directions just fine, so any code prepared has to keep that in mind and not screw everything up. 

LLM's mission is to:
1. Confirm back the understanding of the situation, the goal and the brief
2. Upon confirmation of 1), propose a stepped approach to get to the desired outcome of being able to identify the keystone risks and to explain how this approach will identify those items that may not appear all that important at first, but which have an outsized impact if they fail. 
3. Also keystone risks need to tell the user where money should be invested in the value chain, e.g., the electrical distribution example used above. 
4. Upon conformation of the approach, edit code / make new code. 


