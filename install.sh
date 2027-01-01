#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd "$(dirname "$0")"
exec /usr/bin/python3 -EBs lifecycle.py install "$@"
