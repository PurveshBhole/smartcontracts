"""PatchWarden — Evidence-guided smart-contract vulnerability discovery and verified repair.

The Phase 1 foundation is deterministic static analysis (Slither), bounded symbolic
property checking (Halmos + Z3), and concrete counterexample confirmation
(Foundry / Anvil). The repository also contains later research extensions for
property inference, benchmark evaluation, and experimental patch generation/repair.
Those later components are separate from the original Phase 1 scope.
"""

__version__ = "0.1.0"

SCHEMA_PREFIX = "patchwarden"
