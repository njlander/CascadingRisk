#!/usr/bin/env python3
"""
Risk Engine for MVP Network
- Loads risk_network_unified.json (from unified_risk_parser.py)
- Provides:
    * Monte Carlo simulation of cascading failures
    * Minimal Bayesian Network using pgmpy

Assumptions (MVP):
- Each node has at most one vulnerability entry per hazard.
- Scenario is a mapping from hazard name -> severity in {"off","minor","moderate","major"}.
- For Monte Carlo, dependency effects (NEEDS) are handled as a simple multiplier.
- Bayesian Network is very minimal and only models direct hazard->node influence,
  plus one generic "dependency" parent flag per node.
"""

import json
import random
import argparse
from collections import defaultdict, Counter
from typing import Dict, List, Any, Tuple

# For Bayesian Network
from pgmpy.models import DiscreteBayesianNetwork
from pgmpy.factors.discrete import TabularCPD
from pgmpy.inference import VariableElimination


SEVERITY_LEVELS = ["off", "minor", "moderate", "major"]


class RiskNetwork:
    def __init__(self, path: str):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.metadata = data["metadata"]
        self.nodes_list = data["nodes"]
        self.rels_list = data["relationships"]

        # Index nodes by id
        self.nodes: Dict[str, Dict[str, Any]] = {n["id"]: n for n in self.nodes_list}

        # Vulnerabilities: node -> hazard -> vulnerability_record
        self.vuln: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
        for node in self.nodes_list:
            nid = node["id"]
            for v in node.get("vulnerabilities", []):
                h = v["hazard"]
                self.vuln[nid][h] = v

        # Relationships by type
        self.by_type: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in self.rels_list:
            self.by_type[r["relationship"]].append(r)

        # Convenience: adjacency for dependency relationships
        self.needs = defaultdict(list)      # A NEEDS B   => needs[A].append(B)
        self.provides = defaultdict(list)   # A PROVIDES B
        self.serves = defaultdict(list)     # A SERVES B
        self.enables = defaultdict(list)    # A ENABLES B
        self.causes = defaultdict(list)     # A CAUSES B
        self.threatened_by = defaultdict(list)  # A THREATENED_BY HAZARD

        for r in self.rels_list:
            s, t, rel = r["source"], r["target"], r["relationship"]
            if rel == "NEEDS":
                self.needs[s].append(t)
            elif rel == "PROVIDES":
                self.provides[s].append(t)
            elif rel == "SERVES":
                self.serves[s].append(t)
            elif rel == "ENABLES":
                self.enables[s].append(t)
            elif rel == "CAUSES":
                self.causes[s].append(t)
            elif rel == "THREATENED_BY":
                self.threatened_by[s].append(t)

        # Collect hazards explicitly from node types
        self.hazards = [
            n["id"] for n in self.nodes_list
            if n["type"] == "ClimateHazard"
        ]

    def get_nodes(self) -> List[str]:
        return list(self.nodes.keys())

    def get_node_type(self, node: str) -> str:
        return self.nodes[node]["type"]

    def get_hazards(self) -> List[str]:
        return self.hazards

    def get_vulnerability(self, node: str, hazard: str) -> Dict[str, Any]:
        return self.vuln.get(node, {}).get(hazard)

    def get_dependents(self, node: str) -> List[str]:
        """
        Return nodes that depend on `node` (reverse of NEEDS).
        Not used yet but useful later.
        """
        dependents = []
        for a, needs_list in self.needs.items():
            if node in needs_list:
                dependents.append(a)
        return dependents


# ----
# Monte Carlo Engine
# ----

class MonteCarloEngine:
    def __init__(self, net: RiskNetwork, scenario: Dict[str, str]):
        """
        scenario: dict of {hazard_name: severity in {"off","minor","moderate","major"}}
        """
        self.net = net
        self.scenario = scenario

    def _hazard_active_prob(self, severity: str) -> float:
        """
        Map severity label to probability that a given hazard attempt causes
        a failure, before considering dependencies.

        This is a simple mapping; you can tune it.
        """
        if severity == "off":
            return 0.0
        if severity == "minor":
            return 0.33
        if severity == "moderate":
            return 0.66
        if severity == "major":
            return 1.0
        return 0.0

    def _node_failure_prob_from_hazards(self, node: str) -> float:
        """
        Combine all hazards affecting `node` under the current scenario.
        We use Excel probabilities for each hazard and the scenario's severity
        to pick the right column. Then we combine using "noisy OR":
            p_fail = 1 - Π (1 - p_fail_from_each_hazard)
        """
        total_fail_prob = 0.0
        # Accumulate in a 1 - Π(1-p) form
        product_term = 1.0

        for hazard in self.net.get_hazards():
            if hazard not in self.scenario:
                continue
            severity = self.scenario[hazard]
            if severity == "off":
                continue

            v = self.net.get_vulnerability(node, hazard)
            if not v:
                continue

            probs = v["probabilities"]
            if severity == "minor":
                p = probs["minor"]
            elif severity == "moderate":
                p = probs["moderate"]
            elif severity == "major":
                p = probs["major"]
            else:
                p = 0.0

            # Noisy OR
            product_term *= (1.0 - p)

        total_fail_prob = 1.0 - product_term
        return total_fail_prob

    def _dependency_multiplier(self, node: str, failure_state: Dict[str, bool]) -> float:
        """
        Simple rule: for each NEEDS dependency that has failed, boost
        the node's failure probability.

        E.g. if base p_fail=0.3 and two dependencies failed, multiplier=1.5
        => adjusted p_fail=0.45.

        This is intentionally simple and easy to tune.
        """
        needs_list = self.net.needs.get(node, [])
        if not needs_list:
            return 1.0

        failed_deps = sum(1 for dep in needs_list if failure_state.get(dep, False))
        if failed_deps == 0:
            return 1.0

        # Adjust this factor as desired
        per_failed_dep = 0.25
        return min(2.0, 1.0 + per_failed_dep * failed_deps)

    def simulate_once(self) -> Dict[str, bool]:
        """
        Simulate one realization of the scenario.
        Returns a dict: node_id -> failed (True/False)
        """
        nodes = self.net.get_nodes()
        # We will iterate until the failure set stabilizes (simple propagation).
        failure = {n: False for n in nodes}

        # First pass: fail based on hazards only
        for n in nodes:
            base_p = self._node_failure_prob_from_hazards(n)
            if random.random() < base_p:
                failure[n] = True

        # Propagate via dependencies a few iterations (MVP: fixed small number)
        for _ in range(3):  # limited iterations to avoid complex cycles handling
            updated = failure.copy()
            for n in nodes:
                if updated[n]:
                    continue  # already failed
                base_p = self._node_failure_prob_from_hazards(n)
                mult = self._dependency_multiplier(n, failure)
                p = min(1.0, base_p * mult)
                if random.random() < p:
                    updated[n] = True
            if updated == failure:
                break
            failure = updated

        return failure

    def run(self, runs: int = 10000) -> Dict[str, float]:
        """
        Run N Monte Carlo simulations.
        Return: node -> estimated P(fail)
        """
        counts = Counter()
        nodes = self.net.get_nodes()

        for i in range(runs):
            state = self.simulate_once()
            for n in nodes:
                if state[n]:
                    counts[n] += 1

        probs = {n: counts[n] / float(runs) for n in nodes}
        return probs


# ----
# Minimal Bayesian Network using pgmpy
# ----

class BayesianRiskEngine:
    def __init__(self, net: RiskNetwork, scenario: Dict[str, str]):
        self.net = net
        self.scenario = scenario

        self.model = DiscreteBayesianNetwork()
        self.node_vars = {}   # node_id -> variable name (same for now)
        self.hazard_vars = {} # hazard name -> variable name

        self._build_structure()
        self._build_cpds()
        self.infer = VariableElimination(self.model)

    def _build_structure(self):
        """
        Create:
        - One binary variable per hazard: H_<name>
        - One binary variable per node: N_<name> (fail=1, ok=0)
        - For each node:
            * parents: its hazards + a generic "dependency" flag (if it has NEEDS)
        For simplicity, we will NOT explicitly model each dependency as a separate BN node;
        instead, we treat "any dependency failed" as a single parent binary.
        """
        # Hazard variables
        for h in self.net.get_hazards():
            var_h = f"H_{h}"
            self.hazard_vars[h] = var_h
            self.model.add_node(var_h)

        # Node and "dependency" flags
        for n in self.net.get_nodes():
            var_n = f"N_{n}"
            self.node_vars[n] = var_n
            self.model.add_node(var_n)

        # Add edges: hazard -> node
        for n in self.net.get_nodes():
            var_n = self.node_vars[n]
            # hazards that actually have vulnerability entries for this node
            for h in self.net.hazards:
                if self.net.get_vulnerability(n, h):
                    var_h = self.hazard_vars[h]
                    self.model.add_edge(var_h, var_n)

            # We will not add explicit dependency parents as nodes here to keep
            # the CPTs small. Instead, we bake a "dependency effect" into the
            # hazard->node mapping when building CPDs (see below).

    def _hazard_state_prob_from_severity(self, hazard: str) -> Tuple[float, float]:
        """
        Given scenario severity for hazard, return (P(H=0), P(H=1)).
        """
        sev = self.scenario.get(hazard, "off")
        if sev == "off":
            p1 = 0.0
        elif sev == "minor":
            p1 = 0.33
        elif sev == "moderate":
            p1 = 0.66
        elif sev == "major":
            p1 = 1.0
        else:
            p1 = 0.0
        return (1 - p1, p1)

    def _build_cpds(self):
        """
        Build CPDs for:
        - Each hazard H_h as a Bernoulli with probability determined by scenario
        - Each node N_n as a noisy-OR of its hazards:
              P(N_n=1 | hazards) = 1 - Π (1 - p_i) for each hazard i that is ON
          where p_i is taken from Excel vulnerability for a "reference severity".
        To keep tables small, we treat hazard variables as cause/no-cause flags
        and don't distinguish between minor/moderate/major *inside* the BN;
        severity is baked into the hazard's Bernoulli probability.
        """
        # Hazard CPDs
        for h in self.net.get_hazards():
            var_h = self.hazard_vars[h]
            p0, p1 = self._hazard_state_prob_from_severity(h)
            cpd_h = TabularCPD(
                variable=var_h,
                variable_card=2,
                values=[[p0], [p1]],
            )
            self.model.add_cpds(cpd_h)

        # Node CPDs
        for n in self.net.get_nodes():
            var_n = self.node_vars[n]

            # Parents: all hazards that have vulnerability data for this node
            parents = []
            hazard_parents = []
            for h in self.net.hazards:
                if self.net.get_vulnerability(n, h):
                    parents.append(self.hazard_vars[h])
                    hazard_parents.append(h)

            if not parents:
                # If no hazards affect this node, set a tiny base failure probability
                base_p = 0.01
                cpd_n = TabularCPD(
                    variable=var_n,
                    variable_card=2,
                    values=[[1 - base_p], [base_p]],
                )
                self.model.add_cpds(cpd_n)
                continue

            # For each hazard parent, choose a representative p_fail when H is ON
            # We use "moderate" severity column as the reference.
            parent_cards = [2] * len(parents)
            num_combinations = 2 ** len(parents)

            # Build table in pgmpy order: rows = N_n states (0,1), cols = parent configs
            vals_fail = []
            vals_ok = []

            for config in range(num_combinations):
                # config is an integer 0..2^k-1; bits indicate hazard on/off
                product_term = 1.0
                for i, h in enumerate(hazard_parents):
                    bit = (config >> i) & 1
                    if bit == 1:
                        v = self.net.get_vulnerability(n, h)
                        probs = v["probabilities"]
                        p = probs["moderate"]  # reference severity
                        product_term *= (1.0 - p)
                p_fail = 1.0 - product_term

                vals_ok.append(1.0 - p_fail)
                vals_fail.append(p_fail)

            cpd_n = TabularCPD(
                variable=var_n,
                variable_card=2,
                values=[vals_ok, vals_fail],
                evidence=parents,
                evidence_card=parent_cards,
            )

            self.model.add_cpds(cpd_n)

        # Check model consistency
        assert self.model.check_model(), "Bayesian model is not consistent"

    def query_node_failure_prob(self, node: str) -> float:
        """
        Return P(node fails) = P(N_node=1).
        """
        var_n = self.node_vars[node]
        q = self.infer.query(variables=[var_n])
        return float(q.values[1])  # index 1 = fail

    def query_all_nodes(self) -> Dict[str, float]:
        return {n: self.query_node_failure_prob(n) for n in self.net.get_nodes()}
    
    def get_scenario_evidence(self) -> Dict[str, int]:
        """
        Build evidence dict for pgmpy inference from the scenario.
        Returns: {variable_name: state} where state is 0 (off) or 1 (on)
        """
        evidence = {}
        for hazard, severity in self.scenario.items():
            var_h = self.hazard_vars.get(hazard)
            if var_h:
                # Map severity to binary: off=0, anything else=1
                evidence[var_h] = 0 if severity == "off" else 1
        return evidence


# ----
# Visualization
# ----

def visualize_bn_with_probabilities(
    net: RiskNetwork,
    bn_engine,
    scenario_evidence: dict,
    output_file: str = "bn_risk_visualization.html"
):
    """
    Create interactive visualization of Bayesian Network with:
    - Node failure probabilities (from BN inference)
    - Edge weights showing contribution to downstream failure
    - Relationship types colored by cascade strength
    """
    try:
        from pyvis.network import Network
    except ImportError:
        print("Warning: pyvis not installed. Skipping visualization.")
        print("Install with: pip install pyvis")
        return
    
    print(f"\nGenerating BN visualization with failure probabilities...")
    
    # Query all node failure probabilities under the scenario
    node_probs = {}
    for node_id in net.nodes:
        try:
            p_fail = bn_engine.query_node_failure_prob(node_id)
            node_probs[node_id] = p_fail
        except:
            node_probs[node_id] = 0.0
    
    # Query hazard states
    hazard_probs = {}
    for hazard in net.get_hazards():
        var_h = bn_engine.hazard_vars.get(hazard)
        if var_h and var_h in scenario_evidence:
            hazard_probs[hazard] = 1.0 if scenario_evidence[var_h] == 1 else 0.0
        else:
            hazard_probs[hazard] = 0.0
    
    # Create PyVis network
    vis_net = Network(height="1000px", width="100%", directed=True, notebook=False)
    
    vis_net.set_options("""
    var options = {
        "physics": {
            "enabled": true,
            "barnesHut": {
                "gravitationalConstant": -12000,
                "centralGravity": 0.3,
                "springLength": 200,
                "springConstant": 0.02,
                "damping": 0.4,
                "avoidOverlap": 0.8
            },
            "minVelocity": 0.75,
            "stabilization": {
                "enabled": true,
                "iterations": 300
            }
        },
        "interaction": {
            "hover": true,
            "zoomView": true,
            "dragView": true,
            "dragNodes": true,
            "tooltipDelay": 100
        }
    }
    """)
    
    # Add hazard nodes
    for hazard in net.get_hazards():
        p_active = hazard_probs.get(hazard, 0.0)
        
        # Color: red if active, gray if not
        color = "#ff4444" if p_active > 0.5 else "#cccccc"
        size = 30 if p_active > 0.5 else 20
        
        title = (
            f"<b>HAZARD: {hazard}</b><br>"
            f"Active: {'YES' if p_active > 0.5 else 'NO'}<br>"
            f"P(active) = {p_active:.3f}"
        )
        
        vis_net.add_node(
            hazard,
            label=hazard,
            color=color,
            shape="star",
            size=size,
            title=title,
            group="hazard"
        )
    
    # Add asset/service/people nodes
    for node_id, node_data in net.nodes.items():
        p_fail = node_probs.get(node_id, 0.0)
        node_type = node_data.get('type', 'Unknown')
        
        # Color gradient: green (low risk) -> yellow -> red (high risk)
        if p_fail < 0.2:
            color = "#44ff44"
        elif p_fail < 0.5:
            color = "#ffff44"
        elif p_fail < 0.8:
            color = "#ff8844"
        else:
            color = "#ff4444"
        
        # Size proportional to failure probability
        size = 15 + (p_fail * 35)
        
        # Shape by type
        if node_type == "Consequence":
            shape = "triangle"
        elif "Asset" in node_type:
            shape = "square"
        elif node_type == "People":
            shape = "diamond"
        else:
            shape = "dot"
        
        title = (
            f"<b>{node_id}</b><br>"
            f"Type: {node_type}<br>"
            f"<b>P(fail) = {p_fail:.3f}</b>"
        )
        
        vis_net.add_node(
            node_id,
            label=f"{node_id}\n{p_fail:.2f}",
            color=color,
            shape=shape,
            size=size,
            title=title,
            group=node_type
        )
    
    # Add edges with contribution analysis
    edge_contributions = []
    
    for node_id in net.nodes:
        var_target = bn_engine.node_vars.get(node_id)
        if not var_target:
            continue
        
        # Get parents in the BN
        parents = bn_engine.model.get_parents(var_target)
        
        if not parents:
            continue
        
        # Baseline: P(target fails | scenario)
        try:
            q_base = bn_engine.infer.query(variables=[var_target], evidence=scenario_evidence)
            p_base = float(q_base.values[1])
        except:
            continue
        
        # For each parent, compute delta if parent is forced to OK (0)
        for parent_var in parents:
            # Find the source node/hazard name
            source_name = None
            for h, v in bn_engine.hazard_vars.items():
                if v == parent_var:
                    source_name = h
                    break
            if not source_name:
                for n, v in bn_engine.node_vars.items():
                    if v == parent_var:
                        source_name = n
                        break
            
            if not source_name:
                continue
            
            # Compute P(target fails | parent=OK, scenario)
            evidence_no_parent = scenario_evidence.copy()
            evidence_no_parent[parent_var] = 0
            
            try:
                q_no_parent = bn_engine.infer.query(
                    variables=[var_target],
                    evidence=evidence_no_parent
                )
                p_no_parent = float(q_no_parent.values[1])
                delta = p_base - p_no_parent
            except:
                delta = 0.0
            
            # Find relationship type from network
            rel_type = "UNKNOWN"
            if source_name in net.get_hazards():
                rel_type = "THREATENS"
            else:
                # Check NEEDS, PROVIDES, etc.
                if node_id in net.needs and source_name in net.needs[node_id]:
                    rel_type = "NEEDS"
                elif node_id in net.provides and source_name in net.provides[node_id]:
                    rel_type = "PROVIDES"
                elif node_id in net.enables and source_name in net.enables[node_id]:
                    rel_type = "ENABLES"
            
            edge_contributions.append({
                'source': source_name,
                'target': node_id,
                'relationship': rel_type,
                'delta': delta,
                'p_base': p_base,
                'p_no_parent': p_no_parent
            })
    
    # Add edges to visualization
    rel_colors = {
        'THREATENS': '#ff6600',
        'NEEDS': '#00cc00',
        'PROVIDES': '#66ff66',
        'ENABLES': '#009900',
        'CAUSES': '#cc00cc',
        'IMPACTED_BY': '#ff0000',
        'UNKNOWN': '#888888'
    }
    
    for edge in edge_contributions:
        source = edge['source']
        target = edge['target']
        rel = edge['relationship']
        delta = edge['delta']
        
        # Edge width proportional to contribution
        width = max(1, min(10, abs(delta) * 20))
        
        # Color by relationship type
        color = rel_colors.get(rel, '#888888')
        
        # Skip negligible edges
        if abs(delta) < 0.01:
            continue
        
        title = (
            f"<b>{source} → {target}</b><br>"
            f"Relationship: {rel}<br>"
            f"Contribution: Δ = {delta:+.3f}<br>"
            f"P(fail | with {source}) = {edge['p_base']:.3f}<br>"
            f"P(fail | without {source}) = {edge['p_no_parent']:.3f}"
        )
        
        vis_net.add_edge(
            source,
            target,
            color=color,
            width=width,
            title=title,
            arrows="to"
        )
    
    # Save
    vis_net.save_graph(output_file)
    
    # Add legend
    legend_html = """
    <div id="legend" style="position: absolute; right: 20px; top: 20px; 
                background-color: rgba(255,255,255,0.95); 
                border: 2px solid #333; border-radius: 8px;
                padding: 15px; font-family: Arial; 
                font-size: 11px; box-shadow: 0 4px 8px rgba(0,0,0,0.2);
                max-width: 250px;">
        <b style="font-size: 14px;">Bayesian Network Risk Map</b><br><br>
        <b>Node Colors (P_fail):</b><br>
        <span style="color: #44ff44;">●</span> Low (&lt;0.2)<br>
        <span style="color: #ffff44;">●</span> Medium (0.2-0.5)<br>
        <span style="color: #ff8844;">●</span> High (0.5-0.8)<br>
        <span style="color: #ff4444;">●</span> Critical (&gt;0.8)<br><br>
        <b>Hazards:</b><br>
        <span style="color: #ff4444;">★</span> Active<br>
        <span style="color: #cccccc;">★</span> Inactive<br><br>
        <b>Edge Relationships:</b><br>
        <span style="color: #ff6600;">━</span> THREATENS<br>
        <span style="color: #00cc00;">━</span> NEEDS<br>
        <span style="color: #66ff66;">━</span> PROVIDES<br>
        <span style="color: #009900;">━</span> ENABLES<br>
        <span style="color: #cc00cc;">━</span> CAUSES<br>
        <span style="color: #ff0000;">━</span> IMPACTED_BY<br><br>
        <i>Edge width = contribution strength</i><br>
        <i>Node size = failure probability</i>
    </div>
    """
    
    try:
        with open(output_file, 'r', encoding='utf-8') as f:
            html_content = f.read()
        
        if "</body>" in html_content:
            html_content = html_content.replace("</body>", legend_html + "\n</body>")
        else:
            html_content += legend_html
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"✓ BN visualization saved to: {output_file}")
    except Exception as e:
        print(f"Warning: Could not add legend: {e}")


# ----
# CLI / Orchestration
# ----

def parse_scenario_arg(hazards: List[str], scenario_str: str) -> Dict[str, str]:
    """
    Parse a scenario string like:
        "MVP Flood:major,MVP Storms:off,MVP Extreme Temperature:moderate"

    If scenario_str is empty, default all hazards to "off".
    """
    scenario = {h: "off" for h in hazards}
    if not scenario_str:
        return scenario

    for part in scenario_str.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" not in part:
            continue
        h, sev = part.split(":", 1)
        h = h.strip()
        sev = sev.strip().lower()
        if h in scenario and sev in SEVERITY_LEVELS:
            scenario[h] = sev
    return scenario


def main():
    parser = argparse.ArgumentParser(description="MVP Risk Engine (MC + BN)")
    parser.add_argument("network_json", help="Path to risk_network_unified.json")
    parser.add_argument(
        "--engine",
        choices=["mc", "bayes", "both"],
        default="both",
        help="Which engine to run"
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=5000,
        help="Monte Carlo runs (if MC is used)"
    )
    parser.add_argument(
        "--scenario",
        type=str,
        default="",
        help=(
            "Scenario string, e.g. "
            "\"MVP Flood:major,MVP Storms:off,MVP Extreme Temperature:moderate\""
        ),
    )

    args = parser.parse_args()

    net = RiskNetwork(args.network_json)
    hazards = net.get_hazards()
    scenario = parse_scenario_arg(hazards, args.scenario)

    print("Loaded network from:", args.network_json)
    print("Hazards:", hazards)
    print("Scenario:", scenario)
    print("Nodes:", len(net.get_nodes()))

    results = {}

    if args.engine in ("mc", "both"):
        print("\n=== Running Monte Carlo ===")
        mc_engine = MonteCarloEngine(net, scenario)
        mc_probs = mc_engine.run(runs=args.runs)
        results["monte_carlo"] = mc_probs
        print("Monte Carlo estimated failure probabilities (top 10 by risk):")
        for n, p in sorted(mc_probs.items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"  {n:30s}  {p:.3f}")

    if args.engine in ("bayes", "both"):
        print("\n=== Building Bayesian Network ===")
        bn_engine = BayesianRiskEngine(net, scenario)
        bn_probs = bn_engine.query_all_nodes()
        results["bayesian"] = bn_probs
        print("Bayesian estimated failure probabilities (top 10 by risk):")
        for n, p in sorted(bn_probs.items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"  {n:30s}  {p:.3f}")
        
        # Generate visualization
        scenario_evidence = bn_engine.get_scenario_evidence()
        visualize_bn_with_probabilities(
            net=net,
            bn_engine=bn_engine,
            scenario_evidence=scenario_evidence,
            output_file="bn_risk_visualization.html"
        )

    # Save results for visualisation
    out_json = "risk_engine_results.json"
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved combined results to {out_json}")

    # Also write a flat CSV for easy plotting
    try:
        import csv
        with open("risk_engine_results.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["node", "mc_failure_prob", "bn_failure_prob"])
            nodes = net.get_nodes()
            mc_probs = results.get("monte_carlo", {})
            bn_probs = results.get("bayesian", {})
            for n in nodes:
                writer.writerow([n, mc_probs.get(n, ""), bn_probs.get(n, "")])
        print("Saved CSV results to risk_engine_results.csv")
    except Exception as e:
        print("Could not write CSV results:", e)


if __name__ == "__main__":
    main()