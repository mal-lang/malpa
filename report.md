========================================================================================================================
                                                MALPA EXPERIMENT REPORT                                                 
========================================================================================================================

Simulations: 50

ASSET-LEVEL PATTERNS
--------------------

Pattern          |  Status  | Matches | Affected assets
-----------------+----------+---------+----------------
singleCredential | POSITIVE |       4 |               7
credentialReuse  | POSITIVE |       1 |               3

SIMULATION-LEVEL PATTERNS
-------------------------

Pattern                 | Positive | Negative | Incomplete | No match | Threshold | Decisive | Coverage | Paths | Avg paths/positive | Min |  Avg | Max
------------------------+----------+----------+------------+----------+-----------+----------+----------+-------+--------------------+-----+------+----
firewallAdminReachable  |       50 |        0 |          0 |        0 |    100.0% |       50 |   100.0% |    50 |               1.00 |   3 | 3.72 |   8
backupInternetReachable |        0 |        0 |         50 |        0 |       N/A |        0 |     0.0% |     0 |               0.00 |   - |    - |   -

Threshold = positive / (positive + negative).
Coverage = (positive + negative) / simulations.

MITIGATIONS
-----------

Selected: none

No mitigations applied.
