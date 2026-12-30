#!/bin/sh
set -eu
cd "$(dirname "$0")"

rev=$(cat revision)
if ! grep -Fxq "libp2p @ git+https://github.com/libp2p/py-libp2p.git@$rev" requirements.lock; then
    echo 'py-libp2p revision and requirements.lock disagree' >&2
    exit 1
fi

uv venv --allow-existing --python 3.12 .venv
uv pip sync --python .venv/bin/python --strict requirements.lock
