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


# ---------------------------------------------------------------------------
# Relationship weights (Noisy-OR contribution per active parent)
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Simple helpers
# ---------------------------------------------------------------------------

def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def safe_float(x: Any, default: float = 0.0) -> float:
    try:
        return float(x)
    except Exception:
        return default


# ---------------------------------------------------------------------------
# Scenario parsing: "Hazard:Severity,..."
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Relationship → BN parents
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Vulnerability mapping (table → failure probability by severity)
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Time dependencies → leak inflation
# ---------------------------------------------------------------------------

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
# ---------------------------------------------------------------------------
# Helper for redundant service CPDs (BACKUP_FOR)
# ---------------------------------------------------------------------------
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

# ---------------------------------------------------------------------------
# BN construction
# ---------------------------------------------------------------------------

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
                if any(primaries in parents for primary in primaries):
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
    # ----------------------------------------------------------------------
    # Ensure every node in the model has a CPD - unindented to get it 
    # outside the above for loop
    # ----------------------------------------------------------------------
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
    return model


# ---------------------------------------------------------------------------
# Inference & output
# ---------------------------------------------------------------------------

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

# ---------------------------------------------------------------------------
# Visualisation HTML output
# ---------------------------------------------------------------------------
def write_visualization_html(
    all_probs: Dict[str, float],
    model: DiscreteBayesianNetwork,
    output_dir: str,
) -> str:
    """
    Write risk_visualization.html as a simple network diagram:

    - Nodes: coloured by failure probability (green→red), sized by risk.
    - Edges: lines between parent/child in the BN, width ~ relationship weight.
    - Top 10 highest-risk *system* nodes are marked as weak points (thick outline).
    """
    os.makedirs(output_dir, exist_ok=True)
    html_path = os.path.join(output_dir, "risk_visualization.html")

    nodes_dict = getattr(model, "_nodes_dict", {}) or {}
    hazards = set(getattr(model, "_hazards", []) or [])
    weight_map = getattr(model, "_weight_map", {}) or {}

    # Build node list for visualization
    graph_nodes: List[Dict[str, Any]] = []
    for node, p_fail in all_probs.items():
        node_obj = nodes_dict.get(node, {})
        node_type = node_obj.get("type", "")
        is_hazard = node in hazards or node_type == "ClimateHazard"
        is_consequence = node_type == "Consequence"
        graph_nodes.append(
            {
                "id": node,
                "label": node,
                "type": node_type,
                "failureProbability": p_fail,
                "isHazard": is_hazard,
                "isConsequence": is_consequence,
                "isWeakPoint": False,
            }
        )

    # Edges from the BN structure
    graph_edges: List[Dict[str, Any]] = []
    for u, v in model.edges():
        w = float(weight_map.get((u, v), DEFAULT_REL_WEIGHT))
        graph_edges.append({"source": u, "target": v, "weight": w})

    # Mark weak points: top 10 non-hazard/non-consequence nodes by failureProbability
    system_nodes = [n for n in graph_nodes if not n["isHazard"] and not n["isConsequence"]]
    system_nodes_sorted = sorted(system_nodes, key=lambda n: n["failureProbability"], reverse=True)
    for n in system_nodes_sorted[:10]:
        n["isWeakPoint"] = True

    # Simple circular layout
    N = len(graph_nodes)
    cx, cy, R = 500, 400, 300
    for idx, node in enumerate(graph_nodes):
        angle = 2 * math.pi * idx / max(N, 1)
        node["x"] = cx + R * math.cos(angle)
        node["y"] = cy + R * math.sin(angle)

    nodes_json = json.dumps(graph_nodes)
    edges_json = json.dumps(graph_edges)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Cascade Risk Network</title>
<style>
  body {{ font-family: sans-serif; margin: 0; padding: 0; }}
  #network {{ width: 1000px; height: 800px; border: 1px solid #ccc; display: block; margin: 8px auto; }}
  .legend {{ margin: 8px 16px; font-size: 14px; }}
</style>
</head>
<body>
<h1 style="text-align:center;">Cascade Risk Network</h1>
<div class="legend">
  <p>Node colour: green (low failure probability) → red (high failure probability).</p>
  <p>Thick outline = top weak points (highest failure probability among system nodes).</p>
  <p>Circles with black outline = hazards; grey outline = consequences.</p>
</div>
<svg id="network" width="1000" height="800"></svg>
<script>
const nodes = {nodes_json};
const edges = {edges_json};

function colorFor(p) {{
  const clamped = Math.max(0, Math.min(1, p || 0));
  const hue = 120 * (1 - clamped); // 120 = green, 0 = red
  return `hsl(${{hue}}, 70%, 50%)`;
}}

const svg = document.getElementById('network');
const svgns = 'http://www.w3.org/2000/svg';

// Draw edges first
edges.forEach(e => {{
  const src = nodes.find(n => n.id === e.source);
  const tgt = nodes.find(n => n.id === e.target);
  if (!src || !tgt) return;
  const line = document.createElementNS(svgns, 'line');
  line.setAttribute('x1', src.x);
  line.setAttribute('y1', src.y);
  line.setAttribute('x2', tgt.x);
  line.setAttribute('y2', tgt.y);
  const w = 1 + 4 * Math.max(0, Math.min(1, e.weight || 0));
  line.setAttribute('stroke-width', w);
  line.setAttribute('stroke', '#999');
  line.setAttribute('stroke-opacity', 0.7);
  svg.appendChild(line);
}});

// Draw nodes on top
nodes.forEach(n => {{
  const circle = document.createElementNS(svgns, 'circle');
  circle.setAttribute('cx', n.x);
  circle.setAttribute('cy', n.y);
  const p = Math.max(0, Math.min(1, n.failureProbability || 0));
  const r = 6 + 14 * p;
  circle.setAttribute('r', r);
  circle.setAttribute('fill', colorFor(p));

  const strokeColor = n.isHazard ? '#000000'
                      : (n.isConsequence ? '#555555' : '#333333');
  const strokeWidth = n.isWeakPoint ? 3 : 1;
  circle.setAttribute('stroke', strokeColor);
  circle.setAttribute('stroke-width', strokeWidth);

  const title = document.createElementNS(svgns, 'title');
  title.textContent = `${{n.label}} [${{n.type || 'Unknown'}}]\\nP(fail)=${{p.toFixed(3)}}`;
  circle.appendChild(title);

  svg.appendChild(circle);
}});
</script>
</body>
</html>
"""
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    return html_path
# -
# DEBUG
# --------------------------------------------------------------------------
def debug_write_path_marker(output_dir: str) -> None:
    """
    Write a small marker file 'cascade_path_marker.txt' into output_dir so you can
    locate where the plugin is writing JSON/HTML.
    """
    try:
        os.makedirs(output_dir, exist_ok=True)
        marker_path = os.path.join(output_dir, "cascade_path_marker.txt")
        with open(marker_path, "w", encoding="utf-8") as f:
            f.write(f"This folder is used by the Cascade risk engine.\nPath: {output_dir}\n")
    except Exception:
        # If even this fails, ignore; it's just debug.
        pass
# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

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

    # Write HTML visualization next to this python script (risk_engine_vx.x.py),
    script_dir = os.path.dirname(os.path.abspath(__file__))
    write_visualization_html(all_probs, model, script_dir)

    # Match plugin expectations: either array [...] or {nodes:[...]}.
    # Your TS can already handle both; I'll pick array for simplicity.
    print(json.dumps(plugin_results, indent=2))


if __name__ == "__main__":
    main()