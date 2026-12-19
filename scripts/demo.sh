#!/usr/bin/env sh
set -eu
python -m pip install -e .
dtf demo --agents "${DTF_DEMO_AGENTS:-2}"
