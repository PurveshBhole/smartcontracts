"""Project-level repair for business-logic benchmarks (EVMbench, CyberChainBench).

The pilot's arms (``patchwarden.pilot_v2``) repair one Solidity 0.4/0.5 file. Real DeFi projects have many files,
modern compilers, dependencies and their own test suites, so this package generalizes them:

* ``edits``     -- changes as SEARCH/REPLACE edit blocks (whole files do not fit in a reply);
* ``keccak``    -- pure-Python Keccak-256, so the package runs inside benchmark containers without extra wheels;
* ``workspace`` -- a project on disk: build, the project's own test suite, Foundry property runs and traces;
* ``arms``      -- control_direct, control_compiler and patchwarden_v2 (property-gated) on a project;
* ``evmbench_main``      -- the entry point the EVMbench agent runs inside an audit container;
* ``cyberchainbench``    -- an agent adapter for CyberChainBench's runner.

Only the Python standard library is needed at run time (plus forge / npx inside the project's environment).
"""
