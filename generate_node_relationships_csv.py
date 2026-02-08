#!/usr/bin/env python3
"""
Generate a CSV table of immediate upstream and downstream nodes for each node.
Uses cascade_network.json as the data source.
"""

import json
import csv
import sys
from collections import defaultdict
import os

def load_json(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def main():
    # Load the network
    data = load_json("C:/Users/njlan/AppData/Local/Temp/cascade_network.json")
    nodes_dict = data.get("nodes", {}) or {}
    
    # Build upstream and downstream maps
    upstream = defaultdict(set)   # node -> set of parents
    downstream = defaultdict(set) # node -> set of children
    
    rel_types_seen = set()
    for node_name, node_obj in nodes_dict.items():
        relationships = node_obj.get("relationships", {}) or {}
        if not isinstance(relationships, dict):
            continue
        
        for rel_type, targets in relationships.items():
            if not isinstance(targets, list):
                continue
            
            t = rel_type.upper()
            rel_types_seen.add(t)
            
            # Determine direction based on semantics
            # NOTE: If you change this mapping, update the definitions check below.
            if t in {"NEEDS", "SHOULD_HAVE", "NICE_TO_HAVE", "THREATENED_BY"}:
                # target -> node (target is upstream of node)
                for tgt in targets:
                    target = str(tgt).strip()
                    if target:
                        upstream[node_name].add(target)
                        downstream[target].add(node_name)

            elif t in {"SUPPLIES", "CAUSES", "THREATENS"}:
                # node -> target (target is downstream of node)
                for tgt in targets:
                    target = str(tgt).strip()
                    if target:
                        downstream[node_name].add(target)
                        upstream[target].add(node_name)
            
            # BACKUP_FOR, LOCATED_IN, OCCURS_IN are structural, ignore for direct edges
    
    # Quick diagnostics: report relationship types found and our assumed directions
    mapping = {
        "NEEDS": "upstream (target -> node)",
        "SHOULD_HAVE": "upstream",
        "NICE_TO_HAVE": "upstream",
        "THREATENED_BY": "upstream",
        "SUPPLIES": "downstream (node -> target)",
        "CAUSES": "downstream",
        "THREATENS": "downstream",
    }

    print("Relationship types discovered in JSON:")
    for t in sorted(rel_types_seen):
        assumed = mapping.get(t, "(unknown - ignored in edge mapping)")
        print(f" - {t}: {assumed}")

    # Try to find a definitions file in the current folder to confirm semantics
    possible_defs = [
        "_DEFINITIONS.md", "_Definitions.md", "_definitions.md",
        "DEFINITIONS.md", "Definitions.md", "definitions.md",
    ]
    defs_path = None
    search_dirs = [os.getcwd()]
    try:
        basedir = os.path.dirname(__file__)
        if basedir:
            search_dirs.insert(0, basedir)
    except NameError:
        pass

    for d in search_dirs:
        for name in possible_defs:
            p = os.path.join(d, name)
            if os.path.exists(p):
                defs_path = p
                break
        if defs_path:
            break

    if defs_path:
        print(f"Found definitions file: {defs_path}")
        try:
            with open(defs_path, "r", encoding="utf-8") as df:
                defs_text = df.read().lower()
        except Exception as e:
            defs_text = ""
            print(f"Could not read definitions file: {e}")

        # Check for presence of our mapped keywords
        for k in mapping.keys():
            present = (k.lower() in defs_text)
            print(f"  definitions contains '{k}': {'yes' if present else 'no'}")
    else:
        print("No _DEFINITIONS file found in script or current directory; please confirm mapping manually.")

    # Write CSV with one row per node: Immediate Upstream | Node | Immediate Downstream
    output_path = "node_relationships.csv"
    try:
        f = open(output_path, "w", newline="", encoding="utf-8")
    except PermissionError:
        output_path = "node_relationships_updated.csv"
        f = open(output_path, "w", newline="", encoding="utf-8")
    with f:
        writer = csv.writer(f)
        writer.writerow(["Immediate Upstream", "Node", "Immediate Downstream"])

        # Sort by node name for readability
        for node_name in sorted(nodes_dict.keys()):
            ups = sorted(upstream.get(node_name, set()))
            downs = sorted(downstream.get(node_name, set()))

            # Produce N rows where N = max(len(ups), len(downs), 1).
            # This ensures each antecedent and each downstream item appears only once per node.
            rows = max(len(ups), len(downs), 1)
            for i in range(rows):
                u = ups[i] if i < len(ups) else ""
                d = downs[i] if i < len(downs) else ""
                writer.writerow([u, node_name, d])
    
    print(f"✓ CSV written to: {output_path}")
    print(f"✓ Total nodes: {len(nodes_dict)}")

if __name__ == "__main__":
    main()
