#!/usr/bin/env bash
# patchwarden Phase 1 environment setup.
#
# Installs the Python package and the external toolchain (Foundry, Slither, Halmos/Z3,
# solc-select), vendors the pinned Solidity libraries, and clones the datasets at pinned
# revisions. Safe to re-run.
#
# Requirements: Python >= 3.11, git, a C toolchain, and network access to PyPI, GitHub and
# binaries.soliditylang.org.

set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
echo "patchwarden root: $ROOT"

# --- Python environment -----------------------------------------------------------------
PY="${PYTHON:-python3}"
if [ ! -d .venv ]; then
  if command -v uv >/dev/null 2>&1; then
    uv venv --python 3.12 .venv
  else
    "$PY" -m venv .venv
  fi
fi
# shellcheck disable=SC1091
source .venv/bin/activate
if command -v uv >/dev/null 2>&1; then
  uv pip install -e ".[dev]"
else
  pip install --upgrade pip
  pip install -e ".[dev]"
fi

# --- Foundry (forge / anvil / cast) -----------------------------------------------------
if ! command -v forge >/dev/null 2>&1 && [ ! -x "$HOME/.foundry/bin/forge" ]; then
  echo "Installing Foundry..."
  curl -fsSL https://foundry.paradigm.xyz | bash || true
  # foundryup installs into ~/.foundry/bin
  "$HOME/.foundry/bin/foundryup" || foundryup || true
fi
export PATH="$HOME/.foundry/bin:$PATH"
forge --version || { echo "ERROR: Foundry not installed; see https://book.getfoundry.sh/"; exit 1; }

# --- solc versions used by the demo ------------------------------------------------------
solc-select install 0.4.25 0.8.28 0.8.30 >/dev/null 2>&1 || true

# --- vendored Solidity libraries (pinned) ------------------------------------------------
mkdir -p vendor
clone_pinned () {  # url ref dir
  local url="$1" ref="$2" dir="vendor/$3"
  if [ ! -d "$dir/src" ]; then
    git clone --quiet "$url" "$dir"
    git -C "$dir" checkout --quiet "$ref"
  fi
  echo "  $3 @ $(git -C "$dir" rev-parse --short HEAD)"
}
echo "Vendoring Solidity libraries:"
clone_pinned https://github.com/foundry-rs/forge-std v1.11.0 forge-std
clone_pinned https://github.com/a16z/halmos-cheatcodes 6da4e692c357ba6d641a2e677a28298cac9f76ab halmos-cheatcodes

# --- datasets (pinned revisions) ---------------------------------------------------------
mkdir -p data/datasets
clone_dataset () {  # url ref dir
  local url="$1" ref="$2" dir="data/datasets/$3"
  if [ ! -d "$dir/.git" ]; then
    git clone --quiet "$url" "$dir"
  fi
  git -C "$dir" checkout --quiet "$ref" 2>/dev/null || echo "  (warning: could not checkout $ref in $3)"
  echo "  $3 @ $(git -C "$dir" rev-parse --short HEAD)"
}
echo "Cloning datasets:"
clone_dataset https://github.com/ASSERT-KTH/sb-heists ac0fbc21196e98f5f074a646e23b6d159a7451e3 sb-heists
clone_dataset https://github.com/shenyimings/FORGE-Curated c2829d451d37581dae71aba610506ba3b161e371 FORGE-Curated

echo
echo "Verifying toolchain:"
patchwarden doctor >/dev/null && echo "  OK" || echo "  Some required tools are missing (run: patchwarden doctor)"
echo
echo "Setup complete. Try:  patchwarden demo --quick"
