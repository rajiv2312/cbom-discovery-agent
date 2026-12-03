#!/bin/bash
# Demo clip 2: the lab test suite, proving the agent against known configurations.
cd "$(dirname "$0")"
export PS1='$ '
export PYTHONDONTWRITEBYTECODE=1
clear
echo '$ # verify against 4 servers with KNOWN crypto configs (not a cherry-picked demo)'
sleep 1.6
echo '$ ./test_agent_lab.py'
sleep 1.2
python3 test_agent_lab.py
sleep 2.5
