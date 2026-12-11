CREATE (app1Cred:Credential {name: app1.name + '-Credential'})
CREATE (app1)-[:credentials]->(app1Cred)
CREATE (app1Cred)-[:usedByApplications]->(app1)

CREATE (app2Cred:Credential {name: app2.name + '-Credential'})
CREATE (app2)-[:credentials]->(app2Cred)
CREATE (app2Cred)-[:usedByApplications]->(app2)

DETACH DELETE cred
