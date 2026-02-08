#!/usr/bin/env python3
"""
risk_engine_pgmpy_obisidan.py

BN + Noisy-OR risk engine aligned with the Obsidian Cascade plugin.

Input (--input):
    {
      "metadata": {...},
      "nodes": {
        "<name>": {
          "name": "<name>",
          "type": "<NodeType>",
          "relationships": {
            "NEEDS": ["OtherNode", ...],
            "PROVIDES": ["..."],
            ...
          },
          "vulnerabilities": [
            {
              "hazard": "<HazardName>",
              "exposure": "...",
              "condition": "...",
              "vulnerability": "...",
              "pFailMinor": 0.1,
              "pFailModerate": 0.3,
              "pFailMajor": 0.6,
              "raw": {...}
            },
            ...
          ],
          "timeDependencies": [
            {
              "condition": "...",
              "timeToFailureDays": 2,
              "appliesTo": "...",
              "notes": "...",
              "raw": {...}
            },
            ...
          ]
        },
        ...
      },
      "hazards": ["Extreme Temperature", "Flood", ...]
    }

Scenario (--scenario "<string>"):
    "Hazard1:Minor,Hazard2:Major" etc
    - Hazards not mentioned default to Off.
    - Severities: Off | Minor | Moderate | Major
"""

import argparse
import json
import os
import sys
import math
from collections import defaultdict
from itertools import product
from typing import Any, Dict, List, Optional, Tuple

from pgmpy.models import DiscreteBayesianNetwork
from pgmpy.factors.discrete import TabularCPD
from pgmpy.inference import VariableElimination


# ----
# Relationship weights (Noisy-OR contribution per active parent)
# ----

RELATIONSHIP_WEIGHTS: Dict[str, float] = {
    "NEEDS": 0.95,
    "SHOULD_HAVE": 0.75,
    "NICE_TO_HAVE": 0.3,
    "SUPPLIES": 0.7,
    "CAUSES": 0.9,
    "THREATENS": 0.7,
    # LOCATED_IN / OCCURS_IN are mainly spatial context; ignore as direct failure causes
}

DEFAULT_REL_WEIGHT: float = 0.5

BASE_LEAK_PROB: float = 0.01
MAX_LEAK_WITH_TIME_DEPS: float = 0.1


# ----
# Simple helpers
# ----

def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def safe_float(x: Any, default: float = 0.0) -> float:
    try:
        return float(x)
    except Exception:
        return default


# ----
# Scenario parsing: "Hazard:Severity,..."
# ----

Severity = str  # "Off" | "Minor" | "Moderate" | "Major"

def parse_scenario_string(s: Optional[str]) -> Dict[str, Severity]:
    """
    Parse "Hazard:Minor,Hazard2:Major" into { "Hazard": "Minor", "Hazard2": "Major" }.
    Unspecified hazards are treated as "Off".
    """
    result: Dict[str, Severity] = {}
    if not s:
        return result
    parts = [p.strip() for p in s.split(",") if p.strip()]
    for part in parts:
        if ":" not in part:
            continue
        name, sev = part.split(":", 1)
        name = name.strip()
        sev = sev.strip() or "Off"
        result[name] = sev  # no validation; plugin constrains values
    return result


# ----
# Relationship → BN parents
# ----

def determine_edge_direction(source: str, target: str, rel_type: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Interpret your frontmatter semantics:

    - A NEEDS B:  B → A  (A depends on B)
    - A SHOULD_HAVE B:   B → A
    - A NICE_TO_HAVE B:  B → A

    - A SUPPLIES B:  A → B
    - A CAUSES B:    A → B
    - A THREATENS B: A → B
    - A THREATENED_BY B: B → A

    - A BACKUP_FOR B:   No direct edge, used to shape CPDs

    - LOCATED_IN / OCCURS_IN: No direct edge, used as spatial filter
    """
    t = rel_type.upper()

    if t in {"NEEDS", "SHOULD_HAVE", "NICE_TO_HAVE", "THREATENED_BY"}:
        return target, source

    if t in {"SUPPLIES", "CAUSES", "THREATENS"}:
        return source, target

    # Contextual only, no direct failure implication in this simple model
    if t in {"BACKUP_FOR", "LOCATED_IN", "OCCURS_IN"}:
        return None, None

    return None, None


def get_relationship_weight(rel_type: str) -> float:
    return RELATIONSHIP_WEIGHTS.get(rel_type.upper(), DEFAULT_REL_WEIGHT)


# ----
# Vulnerability mapping (table → failure probability by severity)
# ----

def pick_vulnerability_for_severity(
    vuln_block: Dict[str, Any],
    severity: Severity,
) -> float:
    """
    Map severity (Minor/Moderate/Major) to the pFail* columns.

    If severity == "Off": returns 0.
    If severity is unknown: use max of non-null pFail* as conservative default.
    """
    if severity == "Off":
        return 0.0

    p_minor = vuln_block.get("pFailMinor")
    p_mod = vuln_block.get("pFailModerate")
    p_maj = vuln_block.get("pFailMajor")

    candidates = []
    if p_minor is not None:
        candidates.append(("Minor", safe_float(p_minor, 0.0)))
    if p_mod is not None:
        candidates.append(("Moderate", safe_float(p_mod, 0.0)))
    if p_maj is not None:
        candidates.append(("Major", safe_float(p_maj, 0.0)))

    if not candidates:
        return 0.0

    # Direct match if available
    for label, p in candidates:
        if label.lower() == severity.lower():
            return max(0.0, min(1.0, p))

    # Fallback: max over what we have
    best = max(p for _, p in candidates)
    return max(0.0, min(1.0, best))


# ----
# Time dependencies → leak inflation
# ----

def adjust_leak_for_time_deps(
    base_leak: float,
    node_obj: Dict[str, Any],
    use_time_deps: bool,
) -> float:
    if not use_time_deps:
        return base_leak
    tds = node_obj.get("timeDependencies") or []
    if not isinstance(tds, list) or not tds:
        return base_leak
    factor = 1.0 + 0.5 * len(tds)
    leak = base_leak * factor
    return min(MAX_LEAK_WITH_TIME_DEPS, leak)

# ----
# Helper for redundant service CPDs (BACKUP_FOR)
# ----

def build_redundant_service_cpd(node_name: str, parents: List[str]) -> TabularCPD:
    """
    Service with redundant suppliers:
    - Parents are suppliers (e.g. Grid, Standby Generator).
    - Service fails (=1) ONLY when ALL parents have failed (=1).
    - If ANY parent is working (=0), Service stays up (=0).
    """
    num_parents = len(parents)
    num_combinations = 2 ** num_parents

    # For each parent assignment, compute P(Service=0) and P(Service=1)
    p0_vals: List[float] = []
    p1_vals: List[float] = []

    for i in range(num_combinations):
        # binary representation of parent states
        parent_states = [(i >> j) & 1 for j in range(num_parents)]
        if all(state == 1 for state in parent_states):
            # All suppliers failed → Service fails with prob 1
            p_fail = 1.0
        else:
            # At least one supplier works → Service stays up
            p_fail = 0.0
        p1_vals.append(p_fail)
        p0_vals.append(1.0 - p_fail)

    return TabularCPD(
        variable=node_name,
        variable_card=2,
        values=[p0_vals, p1_vals],
        evidence=parents,
        evidence_card=[2] * len(parents),
    )

# ----
# Bayesian Network (BN) construction
# ----

def build_bn_with_noisy_or(
    data: Dict[str, Any],
    scenario_severities: Dict[str, Severity],
    use_time_deps: bool,
) -> DiscreteBayesianNetwork:
    raw_nodes: Dict[str, Any] = data.get("nodes", {}) or {}
    hazards_list: List[str] = data.get("hazards", []) or []

    # Normalise nodes dict
    nodes_dict: Dict[str, Dict[str, Any]] = {}
    for name, n in raw_nodes.items():
        if not isinstance(n, dict):
            continue
        n = dict(n)
        n.setdefault("name", name)
        nodes_dict[name] = n

    # Parents and weights
    parents_map: Dict[str, List[str]] = defaultdict(list)
    weight_map: Dict[Tuple[str, str], float] = {}
    rel_type_map: Dict[Tuple[str, str], str] = {}
    
    # BACKUP_FOR metadata: backup_for_map[backup] = [primary1, primary2, ...]
    backup_for_map: Dict[str, List[str]] = defaultdict(list)
    
    # 1) Relationship-based edges from per-node RelationshipMap
    for node_name, node_obj in nodes_dict.items():
        rel_map = node_obj.get("relationships") or {}
        if not isinstance(rel_map, dict):
            continue
        for rel_type, targets in rel_map.items():
            if not isinstance(targets, list):
                continue
            t = rel_type.upper()
            for tgt in targets:
                target = str(tgt).strip()
                if not target:
                    continue
                source = node_name
                # BACKUP_FOR: no direct edge; record metadata
                if t == "BACKUP_FOR":
                    backup_for_map[source].append(target)
                    continue
                # Back to other nodes
                parent, child = determine_edge_direction(source, target, rel_type)
                if parent is None or child is None:
                    continue
                parents_map[child].append(parent)
                w = get_relationship_weight(rel_type)
                key = (parent, child)
                if key in weight_map:
                    weight_map[key] = max(weight_map[key], w)
                else:
                    weight_map[key] = w
                if key not in rel_type_map:
                    rel_type_map[key] = t # Store the normalised (uppercase) type
                    
    # 2) Hazard-based parents from vulnerabilities
    #    Here hazards are themselves nodes; hazardList already names them.
    for node_name, node_obj in nodes_dict.items():
        vulns = node_obj.get("vulnerabilities") or []
        if not isinstance(vulns, list):
            continue
        # Asset environments (LOCATED_IN)
        node_rels = node_obj.get("relationships") or {}
        asset_envs = set(node_rels.get("LOCATED_IN", [])) if isinstance(node_rels, dict) else set()

        for vuln_block in vulns:
            if not isinstance(vuln_block, dict):
                continue
            hazard_name = str(vuln_block.get("hazard", "")).strip()
            if not hazard_name:
                continue

            # Spatial filter using OCCURS_IN / LOCATED_IN
            hazard_obj = nodes_dict.get(hazard_name, {})
            hazard_rels = hazard_obj.get("relationships") or {}
            hazard_envs = set(hazard_rels.get("OCCURS_IN", [])) if isinstance(hazard_rels, dict) else set()
            
            if hazard_envs and asset_envs and hazard_envs.isdisjoint(asset_envs):
                # Hazard does not occur in the same environment as the asset
                continue

            if hazard_name not in hazards_list:
                hazards_list.append(hazard_name)

            # parent = hazard, child = node
            parents_map[node_name].append(hazard_name)

            # Use scenario severity to pick pFailMinor/Moderate/Major
            severity = scenario_severities.get(hazard_name, "Off")
            w = pick_vulnerability_for_severity(vuln_block, severity)
            key = (hazard_name, node_name)
            if key in weight_map:
                weight_map[key] = max(weight_map[key], w)
            else:
                weight_map[key] = w
            # Hazard edges are THREATENS type
            if key not in rel_type_map:
                rel_type_map[key] = "THREATENS"


    hazards = sorted(set(hazards_list))
    all_nodes_for_bn = set(nodes_dict.keys()) | set(hazards)

    # Build BN structure
    model = DiscreteBayesianNetwork()
    for n in all_nodes_for_bn:
        model.add_node(n)

    for child, plist in parents_map.items():
        for parent in set(plist):
            if parent not in all_nodes_for_bn:
                # If there's a reference to a non-existent node, skip it.
                continue
            try:
                model.add_edge(parent, child)
            except ValueError as e:
                # pgmpy: DiscreteBayesianNetwork does not allow cycles.
                # If adding this edge would for a loop, skip it.
                if "Loops are not allowed" in str(e):
                    # Optional debug:
                    import sys
                    print(f"Warning: skipping edge {parent} -> {child} to avoid cycle", file=sys.stderr)
                    continue
                # Any other VAlueError is unexpected: re-raise
                raise

    # Conditional Probability Distributions (CPDs)
    cpds: List[TabularCPD] = []

    # 1) Hazard priors from severities:
    #    - Off => P(hazard=1) = 0
    #    - Minor,Moderate,Major: crude defaults; can be refined later.
    default_severity_prior: Dict[str, float] = {
        "Off": 0.0,
        "Minor": 0.2,
        "Moderate": 0.5,
        "Major": 0.9,
    }

    for h in hazards:
        sev = scenario_severities.get(h, "Off")
        sev_norm = sev.capitalize() if isinstance(sev, str) else "Off"
        prior = default_severity_prior.get(sev_norm, 0.0)
        prior = max(0.0, min(1.0, prior))
        cpds.append(
            TabularCPD(
                variable=h,
                variable_card=2,
                values=[
                    [1.0 - prior],  # P(H=0)
                    [prior],        # P(H=1)
                ],
            )
        )

    # 2) Non-hazard nodes with Noisy-OR
    for node_name in all_nodes_for_bn:
        if node_name in hazards:
            continue

        node_obj = nodes_dict.get(node_name, {})
        node_type = node_obj.get("type")
        # TRUST THE MODEL: use the actual parents in the BN (after cycles/ghosts removed)
        parents = list(model.get_parents(node_name))
    
        leak = adjust_leak_for_time_deps(BASE_LEAK_PROB, node_obj, use_time_deps)
        leak = max(0.0, min(1.0, leak))

        # --- BACKUP_FOR special case for Services ---
        if node_type == "Service"and len(parents) > 1:
            # Check if any of these parents participate in BACKUP_FOR relations
            has_backup = False
            for p in parents:
                primaries = backup_for_map.get(p, [])
                if any(primary in parents for primary in primaries):
                    has_backup = True
                    break
            if has_backup:
                # Service fails only if ALL suppliers (parents) fail
                cpd = build_redundant_service_cpd(node_name, parents)
                cpds.append(cpd)
                continue
            # --- End of special case ---
        if not parents:
            cpds.append(
                TabularCPD(
                    variable=node_name,
                    variable_card=2,
                    values=[
                    [1.0 - leak],
                    [leak],
                    ],
                )
            )
            continue

        parent_cards = [2] * len(parents)
        p0_vals: List[float] = []
        p1_vals: List[float] = []

        for assignment in product([0, 1], repeat=len(parents)):
            p_no_fail = 1.0 - leak
            for parent_name, state in zip(parents, assignment):
                if state == 1:
                    w = weight_map.get((parent_name, node_name), DEFAULT_REL_WEIGHT)
                    w = max(0.0, min(1.0, w))
                    p_no_fail *= (1.0 - w)
            p_fail = 1.0 - p_no_fail
            p_fail = max(0.0, min(1.0, p_fail))
            p1_vals.append(p_fail)
            p0_vals.append(1.0 - p_fail)

        cpd = TabularCPD(
            variable=node_name,
            variable_card=2,
            values=[p0_vals, p1_vals],
            evidence=parents,
            evidence_card=parent_cards,
        )
        cpds.append(cpd)
    # ----
    # Ensure every node in the model has a CPD - unindented to get it 
    # outside the above for loop
    # ----
    cpd_vars = {cpd.variable for cpd in cpds}
    missing_nodes = [n for n in model.nodes() if n not in cpd_vars]

    if missing_nodes:
        import sys
        for n in missing_nodes:
            # Try to respect timeDependencies even for these
            node_obj = nodes_dict.get(n, {})
            leak = adjust_leak_for_time_deps(BASE_LEAK_PROB, node_obj, use_time_deps)
            leak = max(0.0, min(1.0, leak))

            print(f"Warning: adding default prior CPD for node '{n}'", file=sys.stderr)

            cpds.append(
                TabularCPD(
                    variable=n,
                    variable_card=2,
                    values=[
                    [1.0 - leak],  # P(X=0)
                    [leak],        # P(X=1)
                    ],
                )
            )
    model.add_cpds(*cpds)
    model.check_model()
    # Attach metadata for downstream filtering
    model._nodes_dict = nodes_dict
    model._hazards_list = hazards
    model._weight_map = weight_map
    model._rel_type_map = rel_type_map
    return model


# ----
# Inference & output
# ----

def run_inference(model: DiscreteBayesianNetwork) -> Tuple[List[Dict[str, Any]], Dict[str, float]]:
    """
    Run BN inference.

    Returns:
      - plugin_results: list[{name, failureProbability}] for *system* nodes only
        (excludes hazards and consequence nodes).
      - all_probs: dict[name -> p_fail] for ALL nodes (for visualization).
    """
    infer = VariableElimination(model)
    all_probs: Dict[str, float] = {}

    # Compute P(node=1) for every node once
    for node in model.nodes():
        q = infer.query(variables=[node], show_progress=False)
        all_probs[node] = float(q.values[1])

    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards", []) or [])

    plugin_results: List[Dict[str, Any]] = []

    for node in sorted(model.nodes()):
        # Skip explicit hazards
        if node in hazards:
            continue

        node_obj = nodes_dict.get(node, {})
        node_type = node_obj.get("type")

        # Skip ClimateHazard + Consequence nodes from plugin output
        if node_type in {"ClimateHazard", "Consequence"}:
            continue

        p_fail = all_probs[node]
        plugin_results.append(
            {
                "name": node,
                "failureProbability": p_fail,
            }
        )

    return plugin_results, all_probs

# ----
# NEW METRIC 1: Investment Value
# ----

def calculate_investment_value(
    model: DiscreteBayesianNetwork, 
    baseline_probs: Dict[str, float]
) -> Dict[str, float]:
    """
    Measures: If I harden this node (P(fail)=0), how much do consequences decrease?
    
    This uses the full Bayesian Network to propagate the hardening effect through
    all paths to all consequences, capturing the GLOBAL impact of protecting each node.
    
    Returns dict[node_name -> investment_value].
    Higher score = more consequence reduction from hardening this node.
    """
    infer = VariableElimination(model)
    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards_list", []) or [])
    
    # Identify system nodes and consequence nodes
    system_nodes = []
    consequence_nodes = []
    for n in model.nodes():
        if n in hazards:
            continue
        node_obj = nodes_dict.get(n, {})
        node_type = node_obj.get("type")
        if node_type in {"ClimateHazard"}:
            continue
        if node_type == "Consequence":
            consequence_nodes.append(n)
        else:
            system_nodes.append(n)
    
    if not consequence_nodes:
        # No consequences defined, return zeros
        return {n: 0.0 for n in system_nodes}
    
    investment_scores = {}
    
    for node in system_nodes:
        total_value = 0.0
        
        try:
            # Force node to be bulletproof (P(fail)=0)
            for cons in consequence_nodes:
                if cons == node:
                    continue
                
                # Query P(consequence=1 | node=0 [hardened])
                q = infer.query(variables=[cons], evidence={node: 0}, show_progress=False)
                p_cons_if_hardened = float(q.values[1])
                
                # Baseline consequence probability
                p_cons_baseline = baseline_probs.get(cons, 0.0)
                
                # How much does hardening reduce this consequence?
                reduction = p_cons_baseline - p_cons_if_hardened
                total_value += max(0, reduction)
            
            investment_scores[node] = total_value
        except Exception as e:
            print(f"Warning: investment value calc failed for {node}: {e}", file=sys.stderr)
            investment_scores[node] = 0.0
    
    return investment_scores

# ----
# NEW METRIC 2: Path Criticality
# ----

def calculate_path_criticality(
    model: DiscreteBayesianNetwork, 
    baseline_probs: Dict[str, float]
) -> Dict[str, float]:
    """
    Counts how many critical paths pass through each node.
    
    A node that appears in MORE paths to MORE important consequences gets a higher score.
    This captures structural importance in the network topology.
    
    Returns dict[node_name -> path_criticality_score].
    Higher score = more critical paths pass through this node.
    """
    import networkx as nx
    
    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards_list", []) or [])
    
    # Identify system nodes and consequence nodes
    system_nodes = []
    consequence_nodes = []
    for n in model.nodes():
        if n in hazards:
            continue
        node_obj = nodes_dict.get(n, {})
        node_type = node_obj.get("type")
        if node_type in {"ClimateHazard"}:
            continue
        if node_type == "Consequence":
            consequence_nodes.append(n)
        else:
            system_nodes.append(n)
    
    if not consequence_nodes:
        return {n: 0.0 for n in system_nodes}
    
    # Convert to NetworkX for path analysis
    G = nx.DiGraph()
    G.add_nodes_from(model.nodes())
    G.add_edges_from(model.edges())
    
    criticality_scores = {n: 0.0 for n in system_nodes}
    
    # For each consequence, find all paths from any node to it
    for cons in consequence_nodes:
        # Weight by consequence importance (how likely it is to occur)
        cons_importance = baseline_probs.get(cons, 0.0)
        
        # Find all nodes that can reach this consequence
        for node in system_nodes:
            if node == cons:
                continue
            
            # Check if there's any path from node to consequence
            try:
                if nx.has_path(G, node, cons):
                    # This node is on at least one path to this consequence
                    # Give it credit proportional to consequence importance
                    criticality_scores[node] += cons_importance
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue
    
    return criticality_scores

# ----
# NEW METRIC 3: Vulnerability Amplification
# ----

def calculate_vulnerability_amplification(
    model: DiscreteBayesianNetwork, 
    baseline_probs: Dict[str, float]
) -> Dict[str, float]:
    """
    Identifies nodes whose failure probability increases significantly when upstream fails.
    
    Measures: P(node fails | all upstream fails) - P(node fails | baseline)
    
    This captures "nodes with low probability on their own but higher when upstream fails"
    which was a core requirement from the user.
    
    Returns dict[node_name -> amplification_score].
    Higher score = more vulnerable to upstream failures.
    """
    infer = VariableElimination(model)
    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards_list", []) or [])
    
    # Identify system nodes
    system_nodes = []
    for n in model.nodes():
        if n in hazards:
            continue
        node_obj = nodes_dict.get(n, {})
        node_type = node_obj.get("type")
        if node_type in {"ClimateHazard", "Consequence"}:
            continue
        system_nodes.append(n)
    
    amplification_scores = {}
    
    for node in system_nodes:
        # Get upstream dependencies (parents)
        parents = list(model.get_parents(node))
        
        if not parents:
            # No upstream dependencies, no amplification
            amplification_scores[node] = 0.0
            continue
        
        # Baseline P(node fails)
        p_fail_baseline = baseline_probs.get(node, 0.0)
        
        try:
            # P(node fails | all upstream fails)
            upstream_failed = {p: 1 for p in parents}
            q = infer.query(variables=[node], evidence=upstream_failed, show_progress=False)
            p_fail_worst = float(q.values[1])
            
            # Amplification = increase in failure probability
            amplification = p_fail_worst - p_fail_baseline
            amplification_scores[node] = max(0.0, amplification)
        except Exception as e:
            print(f"Warning: amplification calc failed for {node}: {e}", file=sys.stderr)
            amplification_scores[node] = 0.0
    
    return amplification_scores

# ----
# Betweenness Centrality (Bottleneck Identification)
# ----

def calculate_betweenness_centrality(model: DiscreteBayesianNetwork) -> Dict[str, float]:
    """
    Calculate betweenness centrality for each node in the Bayesian Network.
    
    Betweenness centrality measures how many shortest paths pass through a node.
    High betweenness = bottleneck/critical infrastructure that many dependencies flow through.
    
    Returns dict[node_name -> betweenness_score] normalized to [0, 1].
    """
    import networkx as nx
    
    # Convert pgmpy BN to NetworkX directed graph
    G = nx.DiGraph()
    G.add_nodes_from(model.nodes())
    G.add_edges_from(model.edges())
    
    # Calculate betweenness centrality
    # For directed graphs, this counts shortest directed paths
    betweenness = nx.betweenness_centrality(G, normalized=True)
    
    return betweenness

# ----
# Calculate Combined Keystone Score
# ----

def calculate_combined_keystone_score(
    investment_scores: Dict[str, float],
    betweenness_scores: Dict[str, float],
    path_criticality_scores: Dict[str, float],
    vulnerability_amplification_scores: Dict[str, float],
    investment_weight: float = 0.4,
    betweenness_weight: float = 0.2,
    path_criticality_weight: float = 0.2,
    amplification_weight: float = 0.2,
) -> Dict[str, float]:
    """
    Combine four metrics into a unified keystone score:
    
    1. Investment Value: Consequence reduction if node is hardened (uses BN propagation)
    2. Betweenness: Structural bottleneck importance
    3. Path Criticality: How many critical paths pass through this node
    4. Vulnerability Amplification: Increase in P(fail) when upstream fails
    
    Args:
        investment_scores: Consequence reduction from hardening
        betweenness_scores: Structural bottleneck importance
        path_criticality_scores: Number of critical paths through node
        vulnerability_amplification_scores: Vulnerability to upstream failures
        investment_weight: Weight for investment value (default 0.4)
        betweenness_weight: Weight for betweenness (default 0.2)
        path_criticality_weight: Weight for path criticality (default 0.2)
        amplification_weight: Weight for vulnerability amplification (default 0.2)
    
    Returns:
        dict[node_name -> combined_keystone_score]
    """
    all_nodes = (
        set(investment_scores.keys()) | 
        set(betweenness_scores.keys()) | 
        set(path_criticality_scores.keys()) |
        set(vulnerability_amplification_scores.keys())
    )
    
    # Normalize all four metrics to [0, 1]
    max_inv = max(investment_scores.values()) if investment_scores else 1.0
    max_betw = max(betweenness_scores.values()) if betweenness_scores else 1.0
    max_path = max(path_criticality_scores.values()) if path_criticality_scores else 1.0
    max_amp = max(vulnerability_amplification_scores.values()) if vulnerability_amplification_scores else 1.0
    
    # Avoid division by zero
    max_inv = max_inv if max_inv > 0 else 1.0
    max_betw = max_betw if max_betw > 0 else 1.0
    max_path = max_path if max_path > 0 else 1.0
    max_amp = max_amp if max_amp > 0 else 1.0
    
    combined = {}
    for node in all_nodes:
        inv_norm = investment_scores.get(node, 0.0) / max_inv
        betw_norm = betweenness_scores.get(node, 0.0) / max_betw
        path_norm = path_criticality_scores.get(node, 0.0) / max_path
        amp_norm = vulnerability_amplification_scores.get(node, 0.0) / max_amp
        
        combined[node] = (
            investment_weight * inv_norm + 
            betweenness_weight * betw_norm +
            path_criticality_weight * path_norm +
            amplification_weight * amp_norm
        )
    
    return combined

# ----
# Visualisation HTML output
# ----

def write_visualization_html(
    all_probs: Dict[str, float],
    investment_scores: Dict[str, float],
    betweenness_scores: Dict[str, float],
    path_criticality_scores: Dict[str, float],
    vulnerability_amplification_scores: Dict[str, float],
    combined_scores: Dict[str, float],
    model: DiscreteBayesianNetwork,
    output_dir: str,
) -> None:
    """
    Write risk_visualization.html as an interactive Cytoscape.js network:
    
    - Nodes: coloured by failure probability, sized by impact score.
    - Edges: directed arrows, width ~ relationship weight.
    - Click a node to highlight upstream (causes) and downstream (effects).
    """
    os.makedirs(output_dir, exist_ok=True)
    html_path = os.path.join(output_dir, "risk_visualization.html")

    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards", []) or [])
    weight_map = getattr(model, "_weight_map", {}) or {}

    # Build node list
    graph_nodes = []
    for node, p_fail in all_probs.items():
        node_obj = nodes_dict.get(node, {})
        node_type = node_obj.get("type", "")
        is_hazard = node in hazards or node_type == "ClimateHazard"
        is_consequence = node_type == "Consequence"
        investment = investment_scores.get(node, 0.0)
        betweenness = betweenness_scores.get(node, 0.0)
        path_criticality = path_criticality_scores.get(node, 0.0)
        amplification = vulnerability_amplification_scores.get(node, 0.0)
        combined = combined_scores.get(node, 0.0)
        
        graph_nodes.append({
            "data": {
                "id": node,
                "label": node,
                "type": node_type,
                "pFail": round(p_fail, 3),
                "investment": round(investment, 3),
                "betweenness": round(betweenness, 3),
                "pathCriticality": round(path_criticality, 3),
                "amplification": round(amplification, 3),
                "combined": round(combined, 3),
                "isHazard": is_hazard,
                "isConsequence": is_consequence,
            }
        })

    # Build edge list
    rel_type_map = getattr(model, "_rel_type_map", {}) or {}
    graph_edges = []
    for u, v in model.edges():
        w = float(weight_map.get((u, v), DEFAULT_REL_WEIGHT))
        rel_type = rel_type_map.get((u, v), "UNKNOWN")
        graph_edges.append({
            "data": {
                "source": u,
                "target": v,
                "weight": round(w, 2),
                "relType": rel_type # e.g., NEEDS, SHOULD_HAVE, etc
            }
        })

    elements = {"nodes": graph_nodes, "edges": graph_edges}
    elements_json = json.dumps(elements)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Cascade Risk Network</title>
<script src="https://unpkg.com/cytoscape@3.26.0/dist/cytoscape.min.js"></script>
<style>
  body {{ font-family: sans-serif; margin: 0; padding: 0; }}
  #cy {{ width: 100%; height: 90vh; border: 1px solid #ccc; }}
  .legend {{ margin: 8px 16px; font-size: 14px; }}
</style>
</head>
<body>
<h1 style="text-align:center;">Cascade Risk Network</h1>
<div class="legend">
  <p><strong>Node colour:</strong> green (low P(fail)) → red (high P(fail)).</p>
  <p>
    <strong>Node size metric:</strong>
    <select id="metricSelect">
      <option value="combined" selected>Combined Keystone Score</option>
      <option value="investment">Investment Value (Consequence Reduction)</option>
      <option value="betweenness">Betweenness (Structural Bottleneck)</option>
      <option value="pathCriticality">Path Criticality (Critical Paths)</option>
      <option value="amplification">Vulnerability Amplification (Upstream Risk)</option>
    </select>
  </p>
  <p><strong>Click a node</strong> (magenta) to highlight upstream causes (blue) and downstream effects (orange).</p>
  <p><strong>Hazards:</strong> diamond shape. <strong>Consequences:</strong> square shape.</p>
  <p>
    <label>Highlight depth:
      <select id="depthSelect">
        <option value="1">1st order</option>
        <option value="2">Up to 2nd order</option>
        <option value="3">Up to 3rd order</option>
        <option value="4">Up to 4th order</option>
        <option value="999">All connections</option>
      </select>
    </label>
  </p>
  <p>
    <button id="resetLayoutBtn" style="padding: 8px 16px; cursor: pointer; background: #1976d2; color: white; border: none; border-radius: 4px; font-size: 14px;">
      🔄 Reset Layout
    </button>
  </p>
</div>
<div id="keystonePanel" style="position: absolute; top: 120px; right: 20px; background: white; border: 2px solid #333; padding: 12px; border-radius: 8px; max-width: 320px; z-index: 1000;">
  <h3 style="margin-top: 0;">Top 5 Investment Priorities<br><small style="font-weight: normal; font-size: 12px;">(Highest keystone score)</small></h3>
  <ol id="keystoneList" style="padding-left: 20px; margin: 0;"></ol>
</div>
<div id="cy"></div>
<script>
const elements = {elements_json};

function colorFor(p) {{
  const clamped = Math.max(0, Math.min(1, p || 0));
  const hue = 120 * (1 - clamped);
  return `hsl(${{hue}}, 70%, 50%)`;
}}

const cy = cytoscape({{
  container: document.getElementById('cy'),
  elements: elements,
  style: [
    {{
      selector: 'node',
      style: {{
        'label': 'data(label)',
        'background-color': function(ele) {{ return colorFor(ele.data('pFail')); }},
        'width': function(ele) {{ 
          const combined = ele.data('combined') || 0;
          return 30 + 80 * Math.min(1, combined);
        }},
        'height': function(ele) {{ 
          const combined = ele.data('combined') || 0;
          return 30 + 80 * Math.min(1, combined);
        }},
        'text-valign': 'center',
        'text-halign': 'center',
        'font-size': '10px',
        'color': '#fff',
        'text-outline-width': 2,
        'text-outline-color': '#000',
        'shape': function(ele) {{
          if (ele.data('isHazard')) return 'diamond';
          if (ele.data('isConsequence')) return 'rectangle';
          return 'ellipse';
        }}
      }}
    }},
    {{
      selector: 'edge',
      style: {{
        'width': function(ele) {{ return 1 + 4 * (ele.data('weight') || 0); }},
        'line-color': '#999',
        'target-arrow-color': '#999',
        'target-arrow-shape': 'triangle',
        'curve-style': 'bezier',
        'arrow-scale': 1.5
      }}
    }},
    {{
      selector: 'edge[relType = "NEEDS"]',
      style: {{
        'line-color': '#1976d2',
        'target-arrow-color': '#1976d2',
        'width': 3
      }}
    }},
    {{
      selector: 'edge[relType = "SHOULD_HAVE"]',
      style: {{
        'line-color': '#6bb1f5',
        'target-arrow-color': '#6bb1f5',
        'width': 2.5
      }}
    }},
    {{
      selector: 'edge[relType = "NICE_TO_HAVE"]',
      style: {{
        'line-color': '#b8dbfd',
        'target-arrow-color': '#b8dbfd',
        'width': 2  
      }}
    }},
    {{
      selector: 'edge[relType = "SUPPLIES"]',
      style: {{
        'line-color': '#d5a6bd',
        'target-arrow-color': '#d5a6bd'
      }}
    }},
    {{
      selector: 'edge[relType = "CAUSES"]',
      style: {{
        'line-color': '#ff0000',
        'target-arrow-color': '#ff0000'
      }}
    }},
    {{
      selector: 'edge[relType = "THREATENS"]',
      style: {{
        'line-style': 'dashed',
        'line-color': '#f4cccc',
        'target-arrow-color': '#f4cccc',
        'width': 1,
        'opacity': 0.6
        }}
    }},
    {{
      selector: '.dimmed', 
      style: {{
        'background-color': '#cccc',
        'line-color': '#cccc',
        'target-arrow-color': '#cccc',
        'opacity': 0.5
      }}
    }},
    {{
      selector: '.highlighted',
      style: {{
        'background-color': '#61bffc',
        'line-color': '#61bffc',
        'target-arrow-color': '#61bffc',
        'transition-property': 'background-color, line-color, target-arrow-color',
        'transition-duration': '0.3s'
      }}
    }},
    {{
      selector: '.selected',
      style: {{
        'background-color': '#e91e63',
        'border-width': '4px', 
        'border-color': '#000'
      }}
    }},
    {{
      selector: '.downstream',
      style: {{
        'background-color': '#ff9800',
        'line-color': '#ff9800',
        'target-arrow-color': '#ff9800'
      }}
    }}
  ],

  layout: {{
    name: 'cose',
    animate: true,
    animationDuration: 2000,
    refresh: 20,
    fit: true,
    padding: 50,
    nodeDimensionsIncludeLabels: true,
    idealEdgeLength: function(edge) {{ return 120; }},
    nodeOverlap: 80,
    nodeRepulsion: function(node) {{ return 15000; }},
    edgeElasticity: 100,
    gravity: 5,
    numIter: 2000,
    initialTemp: 2000,
    coolingFactor: 0.97,
    minTemp: 0.01
  }}
}});

// Local physics: nudge nearby nodes when dragging
cy.on('drag', 'node', function(evt) {{
  const draggedNode = evt.target;
  const draggedPos = draggedNode.position();
  const repulsionRadius = 200;
  const repulsionStrength = 40;
  
  cy.nodes().forEach(node => {{
    if (node.id() === draggedNode.id()) return;
    
    const nodePos = node.position();
    const dx = nodePos.x - draggedPos.x;
    const dy = nodePos.y - draggedPos.y;
    const distance = Math.sqrt(dx * dx + dy * dy);
    
    if (distance < repulsionRadius && distance > 0) {{
      const forceMagnitude = (1 - distance / repulsionRadius) * repulsionStrength;
      const angle = Math.atan2(dy, dx);
      
      node.position({{
        x: nodePos.x + Math.cos(angle) * forceMagnitude,
        y: nodePos.y + Math.sin(angle) * forceMagnitude
      }});
    }}
  }});
}});

// Populate Top 5 Investment Priorities panel
const keystoneList = document.getElementById('keystoneList');
const sortedNodes = elements.nodes
  .filter(n => n.data.combined > 0)
  .sort((a, b) => b.data.combined - a.data.combined)
  .slice(0, 5);

sortedNodes.forEach(n => {{
  const li = document.createElement('li');
  li.innerHTML = `
    <strong>${{n.data.label}}</strong> <span style="color: ${{colorFor(n.data.pFail)}};">●</span><br>
    <small style="color: #666;">
      Combined: ${{n.data.combined.toFixed(3)}}<br>
      Invest: ${{n.data.investment.toFixed(3)}} | 
      Betw: ${{n.data.betweenness.toFixed(3)}}<br>
      Path: ${{n.data.pathCriticality.toFixed(3)}} | 
      Amp: ${{n.data.amplification.toFixed(3)}}
    </small>
  `;
  li.style.cursor = 'pointer';
  li.style.marginBottom = '8px';
  li.onclick = () => {{
    const node = cy.getElementById(n.data.id);
    highlightNodeWithDepth(node);
    cy.center(node);
  }};
  keystoneList.appendChild(li);
}});

// Dynamic node sizing based on selected metric
document.getElementById('metricSelect').addEventListener('change', function(e) {{
  const metric = e.target.value;
  cy.nodes().forEach(node => {{
    const value = node.data(metric) || 0;
    const size = 30 + 80 * Math.min(1, value);
    node.style({{
      'width': size,
      'height': size
    }});
  }});
}});

// Reset Layout button
document.getElementById('resetLayoutBtn').addEventListener('click', function() {{
  cy.layout({{
    name: 'cose',
    animate: true,
    animationDuration: 2000,
    fit: true,
    padding: 50,
    nodeDimensionsIncludeLabels: true,
    idealEdgeLength: function(edge) {{ return 120; }},
    nodeOverlap: 80,
    nodeRepulsion: function(node) {{ return 15000; }},
    edgeElasticity: 100,
    gravity: 5,
    numIter: 2000,
    initialTemp: 2000,
    coolingFactor: 0.97,
    minTemp: 0.01
  }}).run();
}});

function highlightNodeWithDepth(node) {{
  const depthVal = parseInt(document.getElementById('depthSelect').value, 10) || 1;
  
  cy.elements().removeClass('highlighted downstream dimmed selected');
  cy.nodes().style('border-width', '1px');
  cy.nodes().style('border-color', '#000');
  cy.nodes().removeStyle('background-color');

  cy.nodes().addClass('dimmed');
  cy.edges().addClass('dimmed');

  const visitedUp = new Set([node.id()]);
  const visitedDown = new Set([node.id()]);

  function expandUp(frontier, depth) {{
    if (depth === 0 || frontier.length === 0) return;
    const next = [];
    frontier.forEach(curr => {{
      curr.incomers('edge').forEach(edge => {{
        const src = edge.source();
        const srcId = src.id();
        if (!visitedUp.has(srcId)) {{
          visitedUp.add(srcId);
          src.removeClass('dimmed').addClass('highlighted');
          next.push(src);
        }} 
        edge.removeClass('dimmed');
      }});
    }});
    expandUp(next, depth - 1);
  }}

  function expandDown(frontier, depth) {{
    if (depth === 0 || frontier.length === 0) return;
    const next = [];
    frontier.forEach(curr => {{
      curr.outgoers('edge').forEach(edge => {{
        const tgt = edge.target();
        const tgtId = tgt.id();
        if (!visitedDown.has(tgtId)) {{
          visitedDown.add(tgtId);
          tgt.removeClass('dimmed').addClass('downstream');
          next.push(tgt);
        }} 
        edge.removeClass('dimmed');
      }});
    }});
    expandDown(next, depth - 1);
  }}

  node.removeClass('dimmed highlighted downstream').addClass('selected');

  expandUp([node], depthVal);
  expandDown([node], depthVal);
}}

cy.on('tap', 'node', function(evt) {{
  const node = evt.target;
  highlightNodeWithDepth(node);
}});

cy.on('tap', function (evt) {{
  if (evt.target === cy) {{
    cy.elements().removeClass('highlighted downstream dimmed selected');
    cy.nodes().style('border-width', '1px');
    cy.nodes().style('border-color', '#000');
    cy.nodes().removeStyle('background-color');
    cy.nodes().removeClass('dimmed');
  }}
}});

</script>
</body>
</html>
"""
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    return html_path

# ----
# Command Line Interface (CLI)
# ----

def main() -> None:
    parser = argparse.ArgumentParser(description="BN + Noisy-OR risk engine for Obsidian Cascade plugin (pgmpy).")
    parser.add_argument("input", help="Path to cascade_network.json from plugin")
    parser.add_argument("--scenario", required=False, help='Scenario string like "Hazard:Minor,Other:Major"')
    parser.add_argument(
        "--use-time-deps",
        action="store_true",
        help="Whether to factor timeDependencies into leak probabilities",
    )

    args = parser.parse_args()
    print(f"[DEBUG] input JSON path: {args.input}", file=sys.stderr)

    data = load_json(args.input)
    scenario_str = args.scenario or ""
    scenario_severities = parse_scenario_string(scenario_str)

    model = build_bn_with_noisy_or(
        data=data,
        scenario_severities=scenario_severities,
        use_time_deps=args.use_time_deps,
    )
    plugin_results, all_probs = run_inference(model)

    # Calculate NEW keystone metrics using Bayesian Network analysis
    investment_scores = calculate_investment_value(model, all_probs)
    betweenness_scores = calculate_betweenness_centrality(model)
    path_criticality_scores = calculate_path_criticality(model, all_probs)
    vulnerability_amplification_scores = calculate_vulnerability_amplification(model, all_probs)
    
    # Combine into unified keystone score
    combined_scores = calculate_combined_keystone_score(
        investment_scores, 
        betweenness_scores, 
        path_criticality_scores,
        vulnerability_amplification_scores
    )

    # Write HTML visualization
    script_dir = os.path.dirname(os.path.abspath(__file__))
    write_visualization_html(
        all_probs, 
        investment_scores, 
        betweenness_scores, 
        path_criticality_scores,
        vulnerability_amplification_scores,
        combined_scores, 
        model, 
        script_dir
    )

    # Output results for plugin
    print(json.dumps(plugin_results, indent=2))


if __name__ == "__main__":
    main()
