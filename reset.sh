#!/usr/bin/env bash
# Reset the demo between rehearsals / before going on stage
cp demo_repo/app.py.orig demo_repo/app.py
rm -f audit_log.jsonl
echo "demo reset"
