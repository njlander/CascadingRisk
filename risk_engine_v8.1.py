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
    "NEEDS": 0.9,
    "SHOULD_HAVE": 0.6,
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
# BN construction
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

    # CPDs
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

    # Compute conditional edge propagation probabilities P(child=1 | parent=1)
    edge_probs: Dict[Tuple[str, str], float] = {}
    for u, v in model.edges():
      try:
        q = infer.query(variables=[v], evidence={u: 1}, show_progress=False)
        edge_probs[(u, v)] = float(q.values[1])
      except Exception:
        edge_probs[(u, v)] = 0.0

    # Expose edge-level conditional probabilities for visualization
    model._edge_conditional = edge_probs

    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards_list", []) or [])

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
# Sensitivity Analysis (Keystone Identification)
# ----
def calculate_sensitivity_scores(model: DiscreteBayesianNetwork, baseline_probs: Dict[str, float]) -> Dict[str, float]:
    """
    Sensitivity analysis: For each system node, measure INCREASE in consequence 
    failure probability if this node FAILS (is forced to state=1).
    
    This identifies keystone risks: nodes whose failure causes the most damage.
    
    Returns dict[node_name -> sensitivity_score].
    Higher score = more critical (keystone risk).
    """
    infer = VariableElimination(model)
    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards_list", []) or [])
    
    # Identify system nodes (exclude hazards/consequences) and consequence nodes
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
        # No consequences defined, measure impact on all OTHER system nodes
        consequence_nodes = system_nodes
    
    sensitivity = {}
    
    for target_node in system_nodes:
        # Force target_node to FAIL (state=1) and measure impact on consequences
        try:
            total_increase = 0.0
            for cons_node in consequence_nodes:
                if cons_node == target_node:
                    # Don't measure a node's impact on itself
                    continue
                # Query P(consequence=1 | target_node=1 [failed])
                q = infer.query(variables=[cons_node], evidence={target_node: 1}, show_progress=False)
                p_fail_given_failure = float(q.values[1])
                p_fail_baseline = baseline_probs.get(cons_node, 0.0)
                increase = p_fail_given_failure - p_fail_baseline
                total_increase += max(0, increase)
            sensitivity[target_node] = total_increase
        except Exception as e:
            # If inference fails, score = 0
            print(f"Warning: sensitivity calc failed for {target_node}: {e}", file=sys.stderr)
            sensitivity[target_node] = 0.0
    
    return sensitivity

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
# Weak Link scoring (hazard-aware upstream fragility)
# ----

def _active_hazards_from_scenario(
    model: DiscreteBayesianNetwork,
    scenario_severities: Dict[str, Severity],
) -> List[str]:
    hazards = list(getattr(model, "_hazards_list", []) or [])
    active: List[str] = []
    for h in hazards:
        sev = scenario_severities.get(h, "Off")
        if isinstance(sev, str) and sev.strip().lower() != "off":
            active.append(h)
    return active


def _max_vulnerability_to_active_hazards(
    node_obj: Dict[str, Any],
    active_hazards: List[str],
    scenario_severities: Dict[str, Severity],
    nodes_dict: Dict[str, Dict[str, Any]],
) -> float:
    vulns = node_obj.get("vulnerabilities") or []
    if not isinstance(vulns, list) or not active_hazards:
        return 0.0

    # Get asset environments (LOCATED_IN)
    node_rels = node_obj.get("relationships") or {}
    asset_envs = set(node_rels.get("LOCATED_IN", [])) if isinstance(node_rels, dict) else set()

    active_set = set(active_hazards)
    best = 0.0
    for vuln_block in vulns:
        if not isinstance(vuln_block, dict):
            continue
        hazard_name = str(vuln_block.get("hazard", "")).strip()
        if not hazard_name or hazard_name not in active_set:
            continue
        
        # Apply spatial filter: check if hazard occurs in same environment as asset
        hazard_obj = nodes_dict.get(hazard_name, {})
        hazard_rels = hazard_obj.get("relationships") or {}
        hazard_envs = set(hazard_rels.get("OCCURS_IN", [])) if isinstance(hazard_rels, dict) else set()
        
        if hazard_envs and asset_envs and hazard_envs.isdisjoint(asset_envs):
            # Hazard does not occur in the same environment as the asset - skip
            continue
        
        sev = scenario_severities.get(hazard_name, "Off")
        best = max(best, pick_vulnerability_for_severity(vuln_block, sev))

    return max(0.0, min(1.0, best))


def calculate_weak_link_scores(
    model: DiscreteBayesianNetwork,
    scenario_severities: Dict[str, Severity],
) -> Dict[str, float]:
    """
    Weak Link score = vulnerability to currently active hazards × downstream reach factor.

    - vulnerability: max pFail* for active hazards for this node (0..1)
    - reach factor: based on number of downstream descendants in the BN graph (no distance decay)

    Returns dict[node_name -> weak_link_score] in [0, 1].
    """
    import networkx as nx

    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards_list", []) or [])
    active_hazards = _active_hazards_from_scenario(model, scenario_severities)

    G = nx.DiGraph()
    G.add_nodes_from(model.nodes())
    G.add_edges_from(model.edges())

    # Precompute descendant counts for non-hazard nodes (including consequences)
    descendant_counts: Dict[str, int] = {}
    max_desc = 1
    for n in model.nodes():
        if n in hazards:
            continue
        desc = nx.descendants(G, n)
        desc = {d for d in desc if d not in hazards}
        c = len(desc)
        descendant_counts[n] = c
        if c > max_desc:
            max_desc = c

    scores: Dict[str, float] = {}
    for n in model.nodes():
        node_obj = nodes_dict.get(n, {})
        node_type = node_obj.get("type")

        if n in hazards or node_type in {"ClimateHazard", "Consequence"}:
            scores[n] = 0.0
            continue

        vuln = _max_vulnerability_to_active_hazards(node_obj, active_hazards, scenario_severities, nodes_dict)
        desc_norm = descendant_counts.get(n, 0) / float(max_desc)
        reach_factor = 0.2 + 0.8 * max(0.0, min(1.0, desc_norm))

        scores[n] = max(0.0, min(1.0, vuln * reach_factor))

    return scores


def calculate_combined_keystone_score(
    sensitivity_scores: Dict[str, float],
    betweenness_scores: Dict[str, float],
    weak_link_scores: Optional[Dict[str, float]] = None,
    sensitivity_weight: float = 0.55,
    betweenness_weight: float = 0.15,
    weak_link_weight: float = 0.30,
) -> Dict[str, float]:
    """
    Combine:
      - Sensitivity (consequence impact if node fails)
      - Betweenness (structural bottleneck importance)
      - Weak Link (hazard-aware upstream fragility)

    Returns:
        dict[node_name -> combined_keystone_score]
    """
    weak_link_scores = weak_link_scores or {}

    all_nodes = set(sensitivity_scores.keys()) | set(betweenness_scores.keys()) | set(weak_link_scores.keys())

    # Normalize all metrics to [0, 1]
    max_sens = max(sensitivity_scores.values()) if sensitivity_scores else 1.0
    max_betw = max(betweenness_scores.values()) if betweenness_scores else 1.0
    max_weak = max(weak_link_scores.values()) if weak_link_scores else 1.0

    # Avoid division by zero
    max_sens = max_sens if max_sens > 0 else 1.0
    max_betw = max_betw if max_betw > 0 else 1.0
    max_weak = max_weak if max_weak > 0 else 1.0

    combined: Dict[str, float] = {}
    for node in all_nodes:
        sens_norm = sensitivity_scores.get(node, 0.0) / max_sens
        betw_norm = betweenness_scores.get(node, 0.0) / max_betw
        weak_norm = weak_link_scores.get(node, 0.0) / max_weak

# ----------------
# Some options for the combined score
# ----------------

# ----------------
# Original
#
#   combined[node] = (
#       sensitivity_weight * sens_norm
#       + betweenness_weight * betw_norm
#       + weak_link_weight * weak_norm
#   )
# ----------------

# ----------------
# Hard gate: if weaklink = 0, combined = 0
#
#   base = (
#        sensitivity_weight * sens_norm
#        + betweenness_weight * betw_norm
#        + weak_link_weight * weak_norm
#    )
#
#    floor = 0.15
#    pen = floor + (1.0 - floor) * weak_norm   # in [floor, 1]
#    if weak_link_scores.get(node, 0.0) <= 0.0:
#        combined[node] = 0.0
#    else:
#        combined[node] = base * pen
# ----------------

# ----------------
# Soft gate: scale combined by weaklink. Downgrades nodes impervious to hazard
# ----------------
        base = (
            sensitivity_weight * sens_norm
            + betweenness_weight * betw_norm
            + weak_link_weight * weak_norm
        )
        floor = 0.15 # tune between 0.05 and 0.30
        pen = floor + (1.0 - floor) * weak_norm   # in [floor, 1]
        combined[node] = base * pen

    return combined

# ----
# Visualisation HTML output
# ----
def write_visualization_html(
  all_probs: Dict[str, float],
  sensitivity_scores: Dict[str, float],
  betweenness_scores: Dict[str, float],
  combined_scores: Dict[str, float],
  weak_link_scores: Dict[str, float],
  model: DiscreteBayesianNetwork,
  output_dir: str,
  scenario_severities: Dict[str, Severity],
) -> str:
    """
    Write risk_visualization.html as an interactive Cytoscape.js network:
    
    - Nodes: coloured by failure probability, sized by impact score.
    - Edges: directed arrows, width ~ relationship weight.
    - Click a node to highlight upstream (causes) and downstream (effects).
    """
    os.makedirs(output_dir, exist_ok=True)
    html_path = os.path.join(output_dir, "risk_visualization.html")

    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards_list", []) or [])
    weight_map = getattr(model, "_weight_map", {}) or {}
    scenario_severities = scenario_severities or {}

    # Precompute per-node vulnerability to each hazard under the current scenario
    hazard_list = sorted(list(hazards))

    # Build node list
    graph_nodes = []
    for node, p_fail in all_probs.items():
        node_obj = nodes_dict.get(node, {})
        node_type = node_obj.get("type", "")
        is_hazard = node in hazards or node_type == "ClimateHazard"
        is_consequence = node_type == "Consequence"
        sensitivity = sensitivity_scores.get(node, 0.0)
        betweenness = betweenness_scores.get(node, 0.0)
        combined = combined_scores.get(node, 0.0)
        weak_link = weak_link_scores.get(node, 0.0)

        # compute hazard->vuln mapping for this node under scenario
        hv = {}
        vulns = node_obj.get("vulnerabilities") or []
        for h in hazard_list:
            best = 0.0
            for vuln_block in vulns:
                if not isinstance(vuln_block, dict):
                    continue
                if str(vuln_block.get("hazard", "")).strip() != h:
                    continue
                sev = scenario_severities.get(h, "Off")
                best = max(best, pick_vulnerability_for_severity(vuln_block, sev))
            hv[h] = round(best, 3)

        graph_nodes.append({
            "data": {
                "id": node,
                "label": node,
                "type": node_type,
                "pFail": round(p_fail, 3),
                "sensitivity": round(sensitivity, 3),
                "betweenness": round(betweenness, 3),
                "weakLink": round(weak_link, 3),
                "combined": round(combined, 3),
                "isHazard": is_hazard,
                "isConsequence": is_consequence,
                "hazardVulns": hv,
            }
        })

    # Build edge list
    rel_type_map = getattr(model, "_rel_type_map", {}) or {}
    graph_edges = []
    edge_cond = getattr(model, "_edge_conditional", {}) or {}
    for idx, (u, v) in enumerate(model.edges(), start=1):
      w = float(weight_map.get((u, v), DEFAULT_REL_WEIGHT))
      rel_type = rel_type_map.get((u, v), "UNKNOWN")
      p_edge = float(edge_cond.get((u, v), 0.0))
      p_label = f"{round(p_edge*100,1)}%"
      graph_edges.append({
        "data": {
          "id": f"e{idx}",
          "lineId": idx,
          "source": u,
          "target": v,
          "weight": round(w, 2),
          "relType": rel_type, # e.g., NEEDS, SHOULD_HAVE, etc
          "pEdge": round(p_edge, 3),
          "pLabel": p_label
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
  #cy {{ width: 100%; height: 100vh; border: 1px solid #ccc; }}
  .legend {{ position: absolute; top: 60px; left: 20px; background: rgba(255, 255, 255, 0.95); border: 1px solid #ccc; padding: 12px; border-radius: 8px; max-width: 320px; z-index: 1000; font-size: 12px; }}
  .legend p {{ margin: 6px 0; }}
  .legend select, .legend button {{ font-size: 11px; }}
</style>
</head>
<body>
<div class="legend">
  <div style="font-weight: bold; margin-bottom: 8px; font-size: 13px;">⚙️ Controls</div>
  <p style="margin: 4px 0; font-size: 11px;"><strong>Node colour:</strong> green (low) → red (high)</p>
  <p style="margin: 4px 0;">
    <label style="font-size: 11px;">Size:
      <select id="metricSelect" style="font-size: 10px;">
        <option value="combined" selected>Combined</option>
        <option value="sensitivity">Sensitivity</option>
        <option value="betweenness">Betweenness</option>
      </select>
    </label>
  </p>
  <p style="margin: 4px 0;">
    <label style="font-size: 11px;">Depth:
      <select id="depthSelect" style="font-size: 10px;">
        <option value="1">1st</option>
        <option value="2">2nd</option>
        <option value="3">3rd</option>
        <option value="4">4th</option>
        <option value="999">All</option>
      </select>
    </label>
  </p>
  <p style="margin: 4px 0;"><button id="resetLayoutBtn" style="padding: 4px 8px; font-size: 10px; cursor: pointer; background: #1976d2; color: white; border: none; border-radius: 3px;">🔄 Reset</button></p>
  <p style="margin: 4px 0;"><label style="font-size: 11px;"><input type="checkbox" id="edgeLabelToggle"> Edge labels</label></p>
  <p style="margin: 4px 0;"><button id="highlightRoutesBtn" style="padding: 4px 8px; font-size: 10px; cursor: pointer;">🛣️ Routes: OFF</button></p>
</div>
<div id="keystonePanel" style="position: absolute; top: 60px; right: 20px; background: rgba(255, 255, 255, 0.95); border: 1px solid #ccc; padding: 12px; border-radius: 8px; max-width: 300px; z-index: 1000;">
  <h3 style="margin-top: 0; font-size: 13px;">🔴 Top 5 Keystone Risks</h3>
  <ol id="keystoneList" style="padding-left: 18px; margin: 4px 0; font-size: 11px;"></ol>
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
        'line-color': '#000',
        'target-arrow-color': '#000',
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
        'background-color': '#cccccc',
        'line-color': '#cccccc',
        'target-arrow-color': '#cccccc',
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
      selector: '.mostLikely',
      style: {{
        'line-color': '#e91e63',
        'target-arrow-color': '#e91e63'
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
    animationDuration: 2000, // Slower = smoother
    refresh: 20,
    fit: true,
    padding: 50,
    nodeDimensionsIncludeLabels: true,
    
    // Better spacing
    idealEdgeLength: function(edge) {{ return 120; }},
    nodeOverlap: 80, // More aggressive initial spacing
    nodeRepulsion: function(node) {{ return 15000; }}, // Stronger push
    edgeElasticity: 100,
    gravity: 5, // Less center pull = more spread
    numIter: 2000, // More iterations = better initial layout
    initialTemp: 2000,
    coolingFactor: 0.97,
    minTemp: 0.01
  }}
}});

// Local physics: nudge nearby nodes when dragging
cy.on('drag', 'node', function(evt) {{
  const draggedNode = evt.target;
  const draggedPos = draggedNode.position();
  const repulsionRadius = 200; // How far the "push" effect reaches (pixels)
  const repulsionStrength = 40; // How hard nodes get pushed (pixels)
  
  cy.nodes().forEach(node => {{
    if (node.id() === draggedNode.id()) return; // Don't push self
    
    const nodePos = node.position();
    const dx = nodePos.x - draggedPos.x;
    const dy = nodePos.y - draggedPos.y;
    const distance = Math.sqrt(dx * dx + dy * dy);
    
    // Only affect nodes within repulsion radius
    if (distance < repulsionRadius && distance > 0) {{
      // Calculate push force (stronger when closer)
      const forceMagnitude = (1 - distance / repulsionRadius) * repulsionStrength;
      const angle = Math.atan2(dy, dx);
      
      // Push node away
      node.position({{
        x: nodePos.x + Math.cos(angle) * forceMagnitude,
        y: nodePos.y + Math.sin(angle) * forceMagnitude
      }});
    }}
  }});
}});

// Edge label toggle control
document.getElementById('edgeLabelToggle').addEventListener('change', function(e) {{
  const show = e.target.checked;
  if (show) {{
    cy.edges().forEach(edge => edge.style('label', edge.data('pLabel') || ''));
  }} else {{
    cy.edges().forEach(edge => edge.removeStyle('label'));
  }}
}});

// Build hazard filter UI (checkboxes) dynamically from hazard nodes
((function buildHazardFilter() {{
  const legend = document.querySelector('.legend');
  if (!legend) return;
  const container = document.createElement('div');
  container.id = 'hazardControls';
  container.style = 'margin: 8px 16px; font-size: 13px;';
  container.innerHTML = `<strong>Filter hazards:</strong> <span id="hazardCheckboxes" style="margin-left:8px;"></span>`;
  legend.parentNode.insertBefore(container, legend.nextSibling);

  const hazardNodes = elements.nodes.filter(n => n.data && n.data.isHazard);
  const cbHolder = document.getElementById('hazardCheckboxes');
  hazardNodes.forEach(h => {{
    const lbl = document.createElement('label');
    lbl.style = 'margin-right:10px;';
    lbl.innerHTML = `<input type="checkbox" class="hazardCheckbox" value="${{h.data.id}}" checked> ${{h.data.label}}`;
    cbHolder.appendChild(lbl);
  }});
}}))();

function getSelectedHazards() {{
  const boxes = Array.from(document.querySelectorAll('.hazardCheckbox'));
  return boxes.filter(b => b.checked).map(b => b.value);
}}

function maxHazVulnForNode(nodeEle, selectedHazards) {{
  if (!selectedHazards || selectedHazards.length === 0) return 0;
  const hv = nodeEle.data('hazardVulns') || {{}};
  let best = 0;
  selectedHazards.forEach(h => {{ best = Math.max(best, hv[h] || 0); }});
  return best;
}}

// Route-finding from selected node to endpoints (consequences / leaves) constrained by selected hazards
function findAndHighlightRoutesFrom(node) {{
  // For the given node, follow each outgoing edge and walk forward
  // while the next node has exactly one outgoing unseen edge (chain compression).
  const chains = [];
  const visitedEdges = new Set();

  const startOut = node.outgoers('edge');
  startOut.forEach(e => {{
    if (visitedEdges.has(e.id())) return;
    const chain = {{ nodes: [], edges: [] }};
    chain.nodes.push(node);
    chain.edges.push(e);
    visitedEdges.add(e.id());
    let cur = e.target();
    chain.nodes.push(cur);

    // walk forward while current node has exactly one outgoing unseen edge
    while (true) {{
      const outs = cur.outgoers('edge').filter(ed => !visitedEdges.has(ed.id()));
      if (outs.length !== 1) break;
      const nextEdge = outs[0];
      const nextNode = nextEdge.target();
      if (chain.nodes.some(n => n.id() === nextNode.id())) break; // avoid cycles
      chain.edges.push(nextEdge);
      chain.nodes.push(nextNode);
      visitedEdges.add(nextEdge.id());
      cur = nextNode;
    }}

    chains.push(chain);
  }});

  // Highlight collected chains for this node
  chains.forEach(c => {{
    c.edges.forEach(e => e.addClass('mostLikely'));
    c.nodes.forEach(n => n.addClass('highlighted'));
  }});

  return chains;
  }}

// Toggle: apply route-finding to the currently selected node
let highlightRoutesOn = false;
document.getElementById('highlightRoutesBtn').addEventListener('click', function() {{
  highlightRoutesOn = !highlightRoutesOn;
  if (highlightRoutesOn) {{
    this.textContent = '🛣️ Highlight: ON';
    const sel = cy.nodes('.selected');
    if (!sel || sel.length === 0) {{
      alert('Please click a source node first (it will be outlined).');
      highlightRoutesOn = false;
      this.textContent = '🛣️ Highlight: OFF';
      return;
    }}
    // Apply to all selected nodes (support multi-select expansion)
    sel.forEach(node => {{ findAndHighlightRoutesFrom(node); }});
  }} else {{
    this.textContent = '🛣️ Highlight: OFF';
    cy.edges().removeClass('mostLikely');
    cy.nodes().removeClass('highlighted');
  }}
}});

// Populate Top 5 Keystone Risks panel
const keystoneList = document.getElementById('keystoneList');
const sortedNodes = elements.nodes
  .filter(n => n.data.combined > 0 && n.data.type !== 'Service' && n.data.type !== 'Consequence' && !n.data.isHazard)
  .sort((a, b) => b.data.combined - a.data.combined)
  .slice(0, 5);

sortedNodes.forEach(n => {{
  const li = document.createElement('li');
  li.innerHTML = `<strong>${{n.data.label}}</strong> <span style="color: ${{colorFor(n.data.pFail)}};">●</span>`;
  li.style.cursor = 'pointer';
  li.style.marginBottom = '4px';
  li.style.fontSize = '11px';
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
  
  // Clear previous state
  cy.elements().removeClass('highlighted downstream dimmed selected'); // the fix for retaining magenta on a node is to add 'selected' to the list
  cy.nodes().style('border-width', '1px');
  cy.nodes().style('border-color', '#000');
  cy.nodes().removeStyle('background-color');

  // Start by dimming everything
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
        // Un-dim edge but keep original colour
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
        // Un-dim edge but keep original colour
        edge.removeClass('dimmed');
      }});
    }});
    expandDown(next, depth - 1);
  }}

  // Seed with the clicked node itself
  node.removeClass('dimmed highlighted downstream').addClass('selected');

  expandUp([node], depthVal);
  expandDown([node], depthVal);
}}

// Follow a single starting edge and return the compressed chain (nodes, edges) and score
function followEdgeChain(startEdge, seedScore) {{
  const chain = {{ nodes: [], edges: [] }};
  chain.edges.push(startEdge);
  const src = startEdge.source();
  const tgt = startEdge.target();
  chain.nodes.push(src);
  chain.nodes.push(tgt);

  // compute score: seedScore * product(edge.pEdge)
  let score = seedScore || (src.data('combined') || src.data('pFail') || 0);
  score = score * (startEdge.data('pEdge') || 0);

  let cur = tgt;
  const visited = new Set(chain.nodes.map(n => n.id()));
  while (true) {{
    const outs = cur.outgoers('edge').filter(ed => !chain.edges.some(e => e.id() === ed.id()));
    if (outs.length !== 1) break;
    const nextEdge = outs[0];
    const nextNode = nextEdge.target();
    if (visited.has(nextNode.id())) break;
    chain.edges.push(nextEdge);
    chain.nodes.push(nextNode);
    visited.add(nextNode.id());
    score = score * (nextEdge.data('pEdge') || 0);
    cur = nextNode;
  }}

  return {{ chain: chain, score: score }};
}}

// Create a small popover at a node listing outgoing branches; clicking a branch will expand that chain
let _currentBranchPopover = null;
function removeBranchPopover() {{
  if (_currentBranchPopover) {{
    _currentBranchPopover.remove();
    _currentBranchPopover = null;
  }}
}}

function createBranchPopover(node) {{
  removeBranchPopover();
  const outs = node.outgoers('edge');
  if (!outs || outs.length <= 1) return;

  const seedScore = node.data('combined') || node.data('pFail') || 0;

  const popup = document.createElement('div');
  popup.className = 'branchPopover';
  popup.style.position = 'absolute';
  popup.style.background = 'white';
  popup.style.border = '1px solid #444';
  popup.style.padding = '6px';
  popup.style.borderRadius = '6px';
  popup.style.boxShadow = '0 4px 12px rgba(0,0,0,0.15)';
  popup.style.zIndex = 2000;

  const title = document.createElement('div');
  title.style.fontWeight = 'bold';
  title.style.marginBottom = '6px';
  title.textContent = 'Branches';
  popup.appendChild(title);

  outs.forEach(e => {{
    const tgt = e.target();
    const info = followEdgeChain(e, seedScore);
    const btn = document.createElement('button');
    btn.style.display = 'block';
    btn.style.marginBottom = '6px';
    btn.style.width = '100%';
    btn.style.textAlign = 'left';
    btn.textContent = `${{tgt.data('label') || tgt.id()}} — score: ${{info.score.toFixed(3)}}`;
    btn.onclick = () => {{
      // clear prior highlights and highlight this chain
      cy.edges().removeClass('mostLikely');
      cy.nodes().removeClass('highlighted');
      info.chain.edges.forEach(edge => edge.addClass('mostLikely'));
      info.chain.nodes.forEach(n => n.addClass('highlighted'));
      removeBranchPopover();
      // center on the end of the chain
      const last = info.chain.nodes[info.chain.nodes.length - 1];
      if (last) cy.center(last);
    }};
    popup.appendChild(btn);
  }});

  // add close
  const close = document.createElement('div');
  close.style.textAlign = 'right';
  close.style.marginTop = '4px';
  const closeBtn = document.createElement('button');
  closeBtn.textContent = 'Close';
  closeBtn.onclick = removeBranchPopover;
  close.appendChild(closeBtn);
  popup.appendChild(close);

  document.body.appendChild(popup);
  _currentBranchPopover = popup;

  // position popup near node
  const pos = node.renderedPosition();
  popup.style.left = (pos.x + 20) + 'px';
  popup.style.top = (pos.y + 20) + 'px';
}}

cy.on('tap', 'node', function(evt) {{
  const node = evt.target;
  highlightNodeWithDepth(node);
  // if branch node, show popover to let user pick which branch to expand
  const outs = node.outgoers('edge');
  if (outs && outs.length > 1) {{
    createBranchPopover(node);
  }} else {{
    removeBranchPopover();
  }}
}});

// Click on background
cy.on('tap', function (evt) {{
  if (evt.target === cy) {{
    // Remove all dim/colour classes
    cy.elements().removeClass('highlighted downstream dimmed selected');

    // Reset node borders
    cy.nodes().style('border-width', '1px');
    cy.nodes().style('border-color', '#000');
    cy.nodes().removeStyle('background-color'); // clear active node highlight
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
# CLI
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
    # DEBUG: show where the plugin puts the JSON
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

    # Calculate keystone metrics
    sensitivity_scores = calculate_sensitivity_scores(model, all_probs)
    betweenness_scores = calculate_betweenness_centrality(model)
    weak_link_scores = calculate_weak_link_scores(model, scenario_severities)
    combined_scores = calculate_combined_keystone_score(sensitivity_scores, betweenness_scores, weak_link_scores)

    # Write HTML visualization next to this python script (risk_engine_vx.x.py),
    script_dir = os.path.dirname(os.path.abspath(__file__))
    write_visualization_html(
      all_probs,
      sensitivity_scores,
      betweenness_scores,
      combined_scores,
      weak_link_scores,
      model,
      script_dir,
      scenario_severities,
    )

    # Match plugin expectations: either array [...] or {nodes:[...]}.
    # Your TS can already handle both; I'll pick array for simplicity.
    print(json.dumps(plugin_results, indent=2))


if __name__ == "__main__":
    main()