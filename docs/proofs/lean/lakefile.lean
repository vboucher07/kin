import Lake
open Lake DSL

-- The Aeneas Lean library, pinned to the Aeneas commit whose `aeneas` binary generates
-- `KinNet/Generated/`. Bump both together (`scripts/lean-proofs.sh` checks the match).
require aeneas from git
  "https://github.com/AeneasVerif/aeneas.git" @ "0a8562fa5bf989a4ecfd7d89af51f6b70509142b" / "backends/lean"

package «kin_proofs» where

@[default_target] lean_lib «KinNet» {}
