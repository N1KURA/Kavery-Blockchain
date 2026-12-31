#!/usr/bin/env bash
set -u
cd /home/z/my-project/work/src/teststand-a
python3 scripts/mock_stand.py > /tmp/mock_stand.log 2>&1 &
MOCK=$!
sleep 1
AB="agent-browser"
$AB open http://127.0.0.1:7080/ > /dev/null
sleep 1
$AB eval "openExplorer('http://127.0.0.1:7002/wallet'); 'ok'"
sleep 2
echo "== try frame by selector"; $AB frame "#explorer-frame"; $AB eval "document.title + ' | ' + location.href"
echo "== try frame by index 0";  $AB frame 0 2>/dev/null || true; $AB eval "document.title + ' | ' + location.href" 2>&1 | head -3
echo "== list tabs"; $AB tab
$AB close > /dev/null 2>&1
kill $MOCK 2>/dev/null
echo "== done"
