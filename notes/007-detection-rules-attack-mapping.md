---
layout: post
title: MITRE ATT&CK mapping, pt 1
date: 2026-08-13
tags:
    - sentinel
    - xdr
    - microsoft
    - log analytics
    - tables
    - python
    - kql
    - pandas
    - data enrichment
    - MITRE
    - ATT&CK
    - tactics
    - techniques
    - network graph
---
This will be a short series based on the work done in the *Analyzing Active Table* field notes.

The normalization was pretty trivial and while it punctuated the series on active tables, it was more of a comma than a period. I think there's an opportunity to wrap up this series by transferring the work we've done in mapping tables to detection rules and look at the coverage we're getting when overlaid with MITRE's ATT&CK framework.

<!--more-->

## Table of contents
- [Introduction](#introduction)
- [Dependencies](#dependencies)
- [What is a graph network?](#what-is-a-graph-network)
- [Concerns](#concerns)
- [Starting point](#starting-point)
- [References](#references)

## Introduction
The work we've done gives us an idea of what tables are being used and how many rules are associated with them; a type of operational coverage. But, this coverage doesn't give us a good idea of what techniques and tactics are addressed by our detection rules.

What we're going to do in this post is step back, before aggregating the unified DataFrame, to the `analytics_rules_df` and `detection_rules_df` DataFrames. We'll unpack the ATT&CK tactics and techniques IDs from the two platforms and create a graph network to visualize our detection coverage. To prevent the visualization from becoming a hairball, we'll look at tables, tactics, and their weights (the number of rules that reference both that table and tactic).

MITRE's ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) framework catalogs real-world adversary tactics, techniques, and procedures. If you're unfamiliar with ATT&CK please read up on it. We'll be referring to ATT&CK v19.1, it was released on May 12, 2026.

**Note**: To support this note, I added additional analytics rules and detection rules to the environment used for this series. The counts from notes 1-5 will not align with what's presented here.

## Dependencies
Import the necessary dependencies from the previous notes. 

We'll need the `pyvis` and `pathlib` libraries.

```python
from pathlib import Path
from pyvis.network import Network
```

## What is a graph network
Graph networks allow us to process data structured as graphs, consisting of nodes (entities) and edges (relationships). The nodes will be represented by detection rules and tactics associated with detection rules. The edges will connect the detection rule node with the associated tactic.

We'll use `pyvis` to build the graph network and export it as an HTML file. 

## Concerns
We must acknowledge that the tactic names in the detection rules reflect the ATT&CK version at the time the rule was authored and not necessarily the current framework version, we cannot assume that the author of the rule has maintained the tactics names. The *DefenseEvasion* tactic is a great example as it was split into *Stealth* and *Defense Impairment* in version 19.

This introduces some ambiguity because we can't programmatically remap a *DefenseEvasion* tag to *Stealth* or *Defense Impairment* without reading the rule to understand which tactic it actually covers. 

We acknowledge this limitation, but we'll proceed with the data we have. 

## Starting point 
We will start with the `analytics_rules_df` and `detection_rules_df` DataFrames. Both of these DataFrames list the detection rules, the tables required for the detection rule, and the alert and run counts.

We'll use `tactics` and `techniques` as the column names for the MITRE ATT&CK tactics and techniques. 

### Sentinel - ATT&CK mapping
Let's start by looking  at the column names.

```python
analytics_rules_df.columns
```

We'll see `properties.techniques` and `properties.tactics`. Sentinel is very straight forward as the tactics and techniques columns are lists, so we just need to create the columns. The code below implements defensive techniques and may be a little overkill since Sentinel formats the tactics in a list.

```python
analytics_rules_df["tactics"] = analytics_rules_df["properties.tactics"].apply(lambda x: x if isinstance(x, list) else [])
analytics_rules_df["techniques"] = analytics_rules_df["properties.techniques"].apply(lambda x: x if isinstance(x, list) else [])
analytics_rules_df[["name", "tactics", "techniques"]]
```

This is a sample of DataFrame.

|       | name                             | tactics  | techniques |
| ----- | -------------------------------- | -------- | ---------- |
| 0     | Detect Suspicious Commands...    | [Execution, DefenseEvasion, Discovery]          | [T1059, T1574, T1087, T1082]           | 
| 1     | Risky User Sign-In               |          |            | 
| 2     | New Executable via Office...     | [CommandAndControl, LateralMovement]        | [T1105, T1570]           | 
| ...   | ...                              |          |            |
| 6     | Authentication Methods Change... | [Persistence]         | [T1098]           |
| ...   | ...                              |    ...   |   ...      |

### Sentinel - Build network graph DataFrame

For a DataFrame to be used for a network graph each rule needs to be associated with each unique tactic to which it maps. For that we'll use the `explode` method. 

```python
rule_tactic_edges_df = analytics_rules_df.explode("tactics")[["name", "tactics"]].dropna().copy()
rule_tactic_edges_df
```

|       | name                             | tactics  |
| ----- | -------------------------------- | -------- |
| 0     | Detect Suspicious Commands...    | Execution         |
| 0     | Detect Suspicious Commands...   | DefenseEvasion |
| 0     | Detect Suspicious Commands...   | Discovery |
| 1     | New Executable via Office...    | CommandAndControl |
| 1     | New Executable via Office...    | LateralMovement |
| ...   | ...                              |    ...   | 

We already dropped rows with `NaN` columns. Now, define the graph network DataFrame by implementing some defensive coding and creating a new DataFrame. We rename the column to `tactic`, ensure clean string values, and remove any rows where both columns are empty. 

```python
graph_df = (
    rule_tactic_edges_df[["name", "tactics"]]
    .dropna(subset=["name", "tactics"])
    .drop_duplicates()
    .rename(columns={"tactics": "tactic"})
    .reset_index(drop=True)
)

graph_df["name"] = graph_df["name"].astype(str).str.strip()
graph_df["tactic"] = graph_df["tactic"].astype(str).str.strip()

graph_df = graph_df.loc[
    graph_df["name"].ne("")
    & graph_df["tactic"].ne("")
].copy()
```

If you're thinking "this looks the same as above." Yes, it does. The indices changed and a row or two may have been dropped from your DataFrame, depending on the available data.

### Sentinel - Build network graph

We've already normalized the data such that the detection rule data is associated with every ATT&CK tactic it maps to and we flattened it into a rule-to-tactic edge list. Lastly, we cleaned the data a bit more to remove any duplicates and empty rows.

Now we will build the graph network. First we need a summary of how often each tactic appears across all of the rules. These values will allows us to add weights to the tactics. A tactic with many associated rules will be more heavily represented in the network graph.

Next, we initialize the `PyVis` network object by essentially defining the canvas on which the network graph will exist. We will use a directed graph to show the relationship from a detection rule to the ATT&CK tactic it maps to.

We now add the detection rule and tactic nodes by iterating through each unique detection rule in the data and create a node for it. For every rule, we get the associated tactics ad store them in the node's tooltip, allowing the user to hover over the node and see the mapping. The size of the tactic nodes are determined by how many rules map to it.

Finally, we connect each detection rule node to its corresponding tactic nodes with an edge. Each row in the `graph_df` DataFrame represents one rule-to-tactic relationship.

```python
# Calculate tactic coverage

tactic_rule_counts = (
    graph_df.groupby("tactic")["name"]
    .nunique()
    .sort_values(ascending=False)
)

# Create the PyVis network

network = Network(
    height="750px",
    width="100%",
    directed=True,
    bgcolor="#0f172a",
    font_color="#f8fafc",
    cdn_resources="in_line",
)

# Add detection-rule nodes

for rule_name in sorted(graph_df["name"].unique()):

    rule_tactics = sorted(
        graph_df.loc[
            graph_df["name"].eq(rule_name),
            "tactic",
        ].unique()
    )

    rule_node_id = f"rule::{rule_name}"

    network.add_node(
        rule_node_id,
        label=rule_name,
        title=(
            f"Detection rule {rule_name}"
            f"\nMITRE tactics"
            + "".join(rule_tactics)
        ),
        group="detection-rules",
        shape="dot",
        color="#2563eb",
        size=12,
    )

# Add tactic nodes

for tactic, rule_count in tactic_rule_counts.items():

    tactic_node_id = f"tactic::{tactic}"

    network.add_node(
        tactic_node_id,
        label=tactic,
        title=(
            f"MITRE tactic {tactic}"
            f"Mapped rules: {rule_count}"
        ),
        group="mitre-tactics",
        shape="hexagon",
        value=max(int(rule_count) * 8, 30),
        color={
            "background": "#7c3aed",
            "border": "#c4b5fd",
            "highlight": {
                "background": "#8b5cf6",
                "border": "#ffffff",
            },
            "hover": {
                "background": "#8b5cf6",
                "border": "#ffffff",
            },
        },
        font={
            "color": "#ffffff",
            "size": 18,
        },
    )

# Add edges

for row in graph_df.itertuples(index=False):

    network.add_edge(
        f"rule::{row.name}",
        f"tactic::{row.tactic}",
        title=f"{row.name} maps to {row.tactic}",
    )
```

The last step is to configure the readability and interaction settings.

```python
network.set_options(
    """
    {
      "nodes": {
        "borderWidth": 1,
        "font": {
          "size": 13,
          "face": "Arial",
          "color": "#f8fafc"
        }
      },
      "edges": {
        "width": 1,
        "color": {
          "color": "#64748b",
          "highlight": "#f8fafc"
        },
        "arrows": {
          "to": {
            "enabled": true,
            "scaleFactor": 0.45
          }
        },
        "smooth": {
          "enabled": true,
          "type": "dynamic"
        }
      },
      "physics": {
        "enabled": true,
        "solver": "forceAtlas2Based",
        "forceAtlas2Based": {
          "gravitationalConstant": -70,
          "centralGravity": 0.01,
          "springLength": 175,
          "springConstant": 0.06,
          "damping": 0.5,
          "avoidOverlap": 0.8
        },
        "stabilization": {
          "enabled": true,
          "iterations": 1000,
          "updateInterval": 50
        }
      },
      "interaction": {
        "hover": true,
        "navigationButtons": true,
        "keyboard": true,
        "multiselect": true,
        "tooltipDelay": 100
      }
    }
    """
)
```

### Export network graph
To easily view the network graph, export it as an HTML file.

```python
output_path = Path(
    "rule-tactic-coverage.html"
)

output_path.parent.mkdir(
    parents=True,
    exist_ok=True,
)

network.write_html(
    str(output_path),
    notebook=False,
    open_browser=False,
)

print(f"Created: {output_path.resolve()}")
```

## The network graph

<iframe
  src="{{ '/assets/graphs/rule-tactic-coverage.html' | relative_url }}"
  width="100%"
  height="1000"
  style="border: 0;"
  title="MITRE tactic coverage graph">
</iframe>

## Wrap up
As we've seen, Defender detection rules have a different schema. Next time I'll pull in detection rules and we'll go through a similar exercise, but with both Sentinel and Defender detection rules.

We could flip this network graph to map tables to tactics and use the weight of the edges as the number of detection rules using that table that map to that tactic. But, we would need to acknowledge that a high edge weight concentration, that is many rules mapping from a single table to a specific tactic, is a different risk than sparse coverage. If that one table goes dark, we lose all of that coverage.

## References
MITRE. (n.d.). ATT&CK, https://attack.mitre.org/

Raheja, M. (September 30, 2025).Introducing Microsoft Sentinel graph (Public Preview), https://techcommunity.microsoft.com/blog/microsoft-security-blog/introducing-microsoft-sentinel-graph-public-preview/4456368

MITRE. (May 12, 2026). Changelog, https://attack.mitre.org/resources/changelog.html

Robertson, A. L. (April 28, 2026). ATT&CK v19: The Defense Evasion Split, ICS Sub-Techniques, New AI & Social Engineering Coverage, and Detection Strategies for Mobile, https://medium.com/mitre-attack/attack-v19-ff329cb65d66

Pyvis. (n.d.). Interactive network visualizations, https://pyvis.readthedocs.io/en/latest