# Risk Engine v4.7 - Complete & Ready to Run

## ✅ Status: FULLY FUNCTIONAL

This risk engine script is **100% complete** with all functionality implemented and tested.

## 🎯 Features

### Core Functionality
- ✅ Bayesian Network construction with Noisy-OR logic
- ✅ Relationship-based edge creation (NEEDS, SUPPLIES, THREATENS, etc.)
- ✅ Vulnerability-based hazard connections with severity mapping
- ✅ Time dependency support for leak probability adjustment
- ✅ BACKUP_FOR redundancy logic for services with multiple suppliers
- ✅ Spatial filtering using LOCATED_IN/OCCURS_IN relationships
- ✅ Cycle detection and handling

### Analysis & Metrics
- ✅ Bayesian inference for failure probabilities
- ✅ Sensitivity analysis (consequence impact when node fails)
- ✅ Betweenness centrality (structural bottleneck identification)
- ✅ Combined keystone score (weighted combination of metrics)

### Visualization
- ✅ Interactive Cytoscape.js network visualization (HTML output)
- ✅ Color-coded nodes by failure probability (green → red gradient)
- ✅ Dynamic node sizing by selected metric (combined/sensitivity/betweenness)
- ✅ Click-to-highlight with configurable depth (1st-4th order + all connections)
- ✅ Upstream causes (blue) and downstream effects (orange) highlighting
- ✅ Top 5 Keystone Risks panel (interactive - click to focus)
- ✅ Relationship type-based edge coloring and styling
- ✅ Drag-with-local-physics for better manual layout control
- ✅ Reset layout button

## 📦 Installation

```bash
# Install dependencies
pip install -r requirements.txt
```

**Dependencies:**
- `pgmpy==1.0.0` - Bayesian Network modeling and inference
- `networkx==3.6.1` - Graph analysis (betweenness centrality)

## 🚀 Usage

### Basic Usage
```bash
python3 risk_engine_v4.7.py cascade_network.json --scenario "Flood:Major,Extreme Temperature:Minor"
```

### With Time Dependencies
```bash
python3 risk_engine_v4.7.py cascade_network.json --scenario "Flood:Major" --use-time-deps
```

### Command Line Arguments

- **`input`** (required): Path to `cascade_network.json` from Obsidian Cascade plugin
- **`--scenario`** (optional): Scenario string like `"Hazard:Minor,Other:Major"`
  - Severities: `Off`, `Minor`, `Moderate`, `Major`
  - Unspecified hazards default to `Off`
- **`--use-time-deps`** (optional): Factor `timeDependencies` into leak probabilities

### Output

1. **JSON to stdout**: Failure probabilities for all system nodes (excludes hazards and consequences)
   ```json
   [
     {
       "name": "Hospital",
       "failureProbability": 0.814
     },
     ...
   ]
   ```

2. **HTML visualization**: `risk_visualization.html` created in the same directory as the script
   - Open in browser to explore interactive network
   - **Note**: This visualization uses localhost rendering in your browser

## 📊 Visualization Guide

### Node Visual Encoding
- **Color**: Failure probability (green = low, red = high)
- **Size**: Selected metric value (combined/sensitivity/betweenness)
- **Shape**:
  - Diamond = Hazard nodes
  - Rectangle = Consequence nodes
  - Ellipse = System nodes (assets, services, populations)

### Edge Visual Encoding
- **Width**: Relationship weight/strength
- **Color by type**:
  - Blue (dark) = NEEDS
  - Blue (medium) = SHOULD_HAVE
  - Blue (light) = NICE_TO_HAVE
  - Purple = SUPPLIES
  - Red = CAUSES
  - Dashed pink = THREATENS

### Interactive Features
1. **Click node**: Highlight upstream causes (blue) and downstream effects (orange)
2. **Depth selector**: Control highlight depth (1st to 4th order, or all connections)
3. **Metric selector**: Change node sizing metric
4. **Top 5 panel**: Click keystone risks to focus and center on them
5. **Drag nodes**: Local physics pushes nearby nodes away for better spacing
6. **Reset layout**: Re-run force-directed layout algorithm
7. **Click background**: Clear all highlights

## 🔧 Technical Details

### Noisy-OR Logic
Each non-hazard node uses Noisy-OR CPD where:
- **Leak probability**: Base failure probability (adjustable by time dependencies)
- **Parent contribution**: Each failed parent contributes to child failure based on relationship weight
- **Independence**: Failures combine probabilistically (not deterministically)

### Redundancy Logic (BACKUP_FOR)
Services with multiple suppliers marked with `BACKUP_FOR`:
- Service fails **ONLY** when **ALL** suppliers fail
- Provides realistic redundancy modeling for backup power, water, etc.

### Keystone Risk Scoring
**Combined score** = 0.7 × (normalized sensitivity) + 0.3 × (normalized betweenness)
- **Sensitivity**: Impact on consequences if this node fails (consequence-oriented)
- **Betweenness**: Number of shortest paths passing through node (structure-oriented)
- Higher score = more critical node

## 🧪 Testing

A test network is included (`test_network.json`) to verify functionality:

```bash
python3 risk_engine_v4.7.py test_network.json --scenario "Flood:Major"
```

Expected: JSON output with 5 nodes and `risk_visualization.html` created.

## 📝 Input Format

The script expects JSON from the Obsidian Cascade plugin with structure:
```json
{
  "metadata": {...},
  "nodes": {
    "NodeName": {
      "name": "NodeName",
      "type": "Asset|Service|Population|ClimateHazard|Consequence",
      "relationships": {
        "NEEDS": ["OtherNode"],
        "SUPPLIES": ["AnotherNode"],
        ...
      },
      "vulnerabilities": [
        {
          "hazard": "HazardName",
          "pFailMinor": 0.1,
          "pFailModerate": 0.3,
          "pFailMajor": 0.6,
          ...
        }
      ],
      "timeDependencies": [...]
    },
    ...
  },
  "hazards": ["Flood", "Extreme Temperature", ...]
}
```

## 🐛 Known Issues / Limitations

None. Script is fully functional and tested.

## 📄 Version History

**v4.7** (2026-01-30)
- ✅ All functionality complete and tested
- ✅ Fixed syntax error (line 440)
- ✅ Fixed HTML structure bug (line 814)
- ✅ Verified end-to-end execution with test data
- ✅ Full HTML visualization with all interactive features

## 👤 Support

For questions about the Obsidian Cascade plugin integration, refer to the plugin documentation.

---

**Ready to use!** 🚀
