# MALPA

MALPA loads a MAL language and model, generates an attack graph, stores the graphs in Neo4j, runs simulations, and analyzes security patterns.

Patterns can be evaluated at two scopes:

- **asset** — evaluated once against the deterministic asset graph;
- **simulation** — evaluated after each simulation against the simulation graph.

Mitigations are optional and can be selected explicitly from the command line.

## Requirements

The project uses:

```text
py2neo==2021.2.4
mal-toolbox==2.10.2
mal-simulator==3.2.0
```

Python 3.10+ is recommended.

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Neo4j configuration

Configure Neo4j through environment variables:

```bash
export NEO4J_URI="bolt://localhost:7687"
export NEO4J_USERNAME="neo4j"
export NEO4J_PASSWORD="your-password"
export NEO4J_DATABASE="neo4j"
```

Do not commit a real `.env` file or real credentials.

## Basic run

The application needs a MAL language, a model, and a pattern file:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50
```

This runs the analysis **without applying mitigations**.

## List available patterns

Before selecting mitigations, inspect the pattern IDs and scopes:

```bash
python -m malpa.main \
    --patterns examples/patterns/patterns_simple.json \
    --list-patterns
```

Example output:

```text
Available patterns:

  singleCredential
    name: singleCredential
    scope: asset
    mitigation: yes

  credentialReuse
    name: credentialReuse
    scope: asset
    mitigation: yes

  firewallAdminReachable
    name: firewallAdminReachable
    scope: simulation
    mitigation: no
```

`--list-patterns` only needs the pattern file; it does not connect to Neo4j or run simulations.

## Run without mitigations

This is the normal analysis mode:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50
```

No mitigation queries are executed.

Asset-level patterns run once. Simulation-level patterns run for each simulation.

## Select specific mitigations

Use `--mitigate-pattern` to select individual patterns. Repeat the option to select more than one:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50 \
    --mitigate-pattern singleCredential
```

Multiple patterns:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50 \
    --mitigate-pattern singleCredential \
    --mitigate-pattern credentialReuse
```

Mitigations are applied only when the selected pattern was actually found.

If a selected pattern has no mitigation defined, the run continues and a warning is logged; no mitigation query is executed for that pattern.

## Apply all available mitigations

For backwards compatibility, `--apply-mitigations` is still supported:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50 \
    --apply-mitigations
```

This selects every pattern that has a non-empty mitigation.

Do not combine `--apply-mitigations` with `--mitigate-pattern`.

For new experiments, `--mitigate-pattern` is preferred because it makes the selected mitigations explicit.

## Asset and simulation pattern phases

The pattern `scope` determines when it is evaluated.

Example:

```json
{
  "firewallAdminReachable": {
    "name": "firewallAdminReachable",
    "description": "Firewall administration should not be reachable from an external network.",
    "scope": "simulation",
    "badPattern": [
      "MATCH ...",
      "RETURN p1, p2"
    ],
    "mitigation": []
  }
}
```

An `asset` pattern is evaluated once before attack-graph generation. A `simulation` pattern is evaluated after each simulation has been ingested into Neo4j.

An empty mitigation is valid. For example:

```json
"mitigation": []
```

It means the pattern can still be detected, but there is no mitigation query to execute.

## Pattern matching output

The normal output reports each pattern once rather than printing every matching path repeatedly.

For example:

```text
INFO  ASSET-LEVEL pattern 'credentialReuse': FOUND (1 matching result(s))
INFO    p1: WebApp - credentials - SharedAdminCredential - usedByApplications - DatabaseApp

INFO  SIMULATION-LEVEL [simulation 17/50] pattern 'firewallAdminReachable': FOUND (1 matching result(s))
INFO    p1: FirewallAdminApp - managedFirewall - ProductionFirewall
INFO    p2: WebServer:access -> WebApp:access -> FirewallAdminApp:access
```

The detailed log retains all matching rows and full path information at `DEBUG` level.

## Run one simulation

Useful for debugging:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 1
```

## Run a larger experiment

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 1000
```

With selected mitigations:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 1000 \
    --mitigate-pattern firewallAdminReachable
```

## Keep the existing Neo4j database

By default, model ingestion clears the previous graph contents used by the application.

To keep the existing database contents:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50 \
    --keep-database
```

Use this carefully because old graph data can affect later queries and simulations.

## Logging

The terminal shows concise operational information. A detailed timestamped log is written to `logs/` by default.

For more detailed output in a separate directory:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50 \
    --log-dir ./experiment-logs
```

The detailed log includes Cypher queries, raw query results, simulator recordings, and every returned `p1`/`p2` match.

## Environment variables for input paths

The language, model, and patterns can also be provided through environment variables:

```bash
export MALPA_LANGUAGE="$HOME/mal/my-language.mal"
export MALPA_MODEL="$HOME/models/my-model.json"
export MALPA_PATTERNS="$HOME/patterns/my-patterns.json"
```

Then:

```bash
python -m malpa.main --simulations 50
```

Command-line flags take precedence over the environment variables.

## Experiment reports

Use `--report` to write a summary of the experiment. A `.md` file is written as a human-readable Markdown report; a path ending in `.json` produces a machine-readable JSON report.

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50 \
    --report reports/baseline.md
```

The report includes:

- asset-level pattern status, match count, affected assets, and a representative `p1`;
- simulation-level occurrence count and occurrence rate;
- total matching paths and average paths per occurrence;
- minimum, average, and maximum matching path length;
- representative `p1` and `p2`;
- selected, applied, missing, and not-found mitigations.

For a machine-readable report:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 50 \
    --report reports/baseline.json
```

To compare a mitigated run against a baseline, first save the baseline as JSON:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 100 \
    --report reports/baseline.json
```

Then run the selected mitigations and compare against that baseline:

```bash
python -m malpa.main \
    --language examples/languages/minimal_network.mal \
    --model examples/models/netsec-classic-network-model.json \
    --patterns examples/patterns/patterns_simple.json \
    --simulations 100 \
    --mitigate-pattern credentialReuse \
    --report reports/mitigated.md \
    --compare-report reports/baseline.json
```

The report will show baseline occurrence rate, current occurrence rate, absolute reduction, and relative reduction for each simulation-level pattern.

## Check command-line options

```bash
python -m malpa.main --help
```

## Testing

Run the test suite:

```bash
pytest
```

For verbose output:

```bash
pytest -v
```

## Simulation match classification

For simulation-level patterns, MALPA distinguishes four outcomes for each simulation:

```text
POSITIVE       The complete p2 attack path matched.
NEGATIVE       The full p2 path did not match, but every p2p* checkpoint was observed.
INCOMPLETE       The full p2 path did not match, but at least one p2p* checkpoint was observed.
NO_MATCH        Neither the full path nor any p2p* checkpoint was observed.
```

The `p2p*` checkpoints are inferred automatically from `MATCH p2p... =` aliases in the same `badPattern` query. You do not need another JSON field to list them. Each checkpoint is tested independently; the order of the checkpoints does not matter.

### Pattern match threshold

For each simulation-level pattern, MALPA reports:

```text
match threshold = positive / (positive + negative)
```

`INCOMPLETE` and `NO_MATCH` simulations are deliberately excluded from the threshold. The report also shows `Decisive` and `Coverage`:

```text
Decisive = positive + negative
Coverage = (positive + negative) / total simulations
```

A threshold based on very few decisive simulations should not be interpreted as highly reliable. For example, 1 positive and 0 negative simulations gives a 100% threshold, but the coverage is only 1%.
