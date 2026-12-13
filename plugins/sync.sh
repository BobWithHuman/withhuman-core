#!/bin/sh
# Copies the hook files the plugin shares with deploy/client into it: an installed plugin is its
# own folder alone. plugins/test_plugin.py fails when a copy has fallen behind.
set -e
cd "$(dirname "$0")/.."
cp deploy/client/hooks/pre-tool-use.py deploy/client/hooks/withhuman_bridge.py \
  deploy/client/codex/withhuman-hook.py deploy/client/codex/codex_transcript.py \
  plugins/withhuman/hooks/
cp LICENSE plugins/withhuman/LICENSE
