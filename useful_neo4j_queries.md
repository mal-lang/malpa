# Return all graph
MATCH (n)-[r]->(m) RETURN n,r,m;

# Return Asset Graph

MATCH (n)-[r]->(m) WHERE n.graph_type = 'asset' RETURN n,r,m;


# Return Attack Graph
MATCH (n)  WHERE n.graph_type = 'attackgraph' RETURN n

# Return Simulation Graph
MATCH (n)-[r]->(m) WHERE n.graph_type = 'simulation' RETURN n,r,m;

# Return Simulation Graph nr. 36
MATCH (n)-[r]->(m) WHERE n.graph_type = 'simulation' AND n.simulation_id = 37 RETURN n,r,m;

# Reachability graph
MATCH (target {nodeid: 'FolderB:accessFolder'})
MATCH (source)
WHERE source.nodeid IN [
  'ComputerA:compromise',
  'FolderA:accessFolder'
]

MATCH p = (source)-[*]->(target)
RETURN p


// another example

MATCH (target {nodeid: 'FolderB:accessFolder'})
MATCH (source)
WHERE source.nodeid IN [
  'ComputerB:access',
  'ComputerC:connect'
]

MATCH p = (source)-[*]->(target)
RETURN p
