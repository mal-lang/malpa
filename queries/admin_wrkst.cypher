MATCH p1 = (adminComputer:Computer {graph_type: 'asset', name: 'AdminWorkstation'})
             -[:network]->
             (adminNetwork:Network {graph_type: 'asset'})

// Find a simulation in which AdminWorkstation is compromised.
MATCH (adminSim:Computer)
WHERE adminSim.graph_type = 'simulation'
  AND adminSim.asset_name = adminComputer.name
  AND adminSim.asset_type = 'Computer'
  AND adminSim.atkname = 'compromise'

// Find the access step for the network connected to AdminWorkstation.
MATCH (firstNetworkSim:Network)
WHERE firstNetworkSim.graph_type = 'simulation'
  AND firstNetworkSim.asset_type = 'Network'
  AND firstNetworkSim.simulation_id = adminSim.simulation_id
  AND firstNetworkSim.asset_name = adminNetwork.name
  AND firstNetworkSim.atkname = 'access'
  AND firstNetworkSim.step_index < adminSim.step_index

// No other network may have an earlier access step in the same simulation.
  AND NOT EXISTS {
      MATCH (earlierNetworkSim:Network)
      WHERE earlierNetworkSim.graph_type = 'simulation'
        AND earlierNetworkSim.asset_type = 'Network'
        AND earlierNetworkSim.simulation_id = adminSim.simulation_id
        AND earlierNetworkSim.atkname = 'access'
        AND earlierNetworkSim.step_index < firstNetworkSim.step_index
  }

MATCH p2 = (firstNetworkSim)-[*1..]->(adminSim)
RETURN p1, p2, adminSim.simulation_id AS simulation_id
ORDER BY simulation_id, firstNetworkSim.step_index
