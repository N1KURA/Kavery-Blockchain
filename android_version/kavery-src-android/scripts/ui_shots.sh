#!/usr/bin/env bash
set -u
cd /home/z/my-project/work/src/teststand-a
python3 scripts/mock_stand.py > /tmp/mock_stand.log 2>&1 &
MOCK=$!
sleep 1
AB="agent-browser"
OUT=/tmp/render
rm -rf $OUT && mkdir -p $OUT
PRIV=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(format(mock_stand.ME_PRIV,'064x'))")
ME_ADDR=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(mock_stand.ME_ADDR)")
FRIEND_ADDR=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(mock_stand.FRIEND_ADDR)")

# 1. панель: шапка + открытое меню «Страницы»
$AB open http://127.0.0.1:7002/panel > /dev/null; sleep 1
$AB eval "openExplorer('http://127.0.0.1:7002/'); document.getElementById('btn-pages').click(); 'ok'" > /dev/null; sleep 0.5
$AB set viewport 1280 800 > /dev/null
$AB screenshot $OUT/panel-menu.png > /dev/null
$AB eval "document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'})); showTab('explorer'); 'ok'" > /dev/null; sleep 1
$AB screenshot $OUT/panel-explorer.png > /dev/null

# 2. кошелёк: ошибка неизвестного адреса
$AB open http://127.0.0.1:7002/wallet > /dev/null; sleep 1
$AB eval "document.getElementById('privkey').value='$PRIV'; document.getElementById('btn-unlock').click(); 'ok'" > /dev/null; sleep 1
$AB eval "document.getElementById('tabbtn-lk').click(); 'ok'" > /dev/null; sleep 0.5
$AB eval "document.getElementById('lk-pass').value='test123'; document.getElementById('lk-pass2').value='test123'; document.getElementById('lk-btn-unlock').click(); 'ok'" > /dev/null; sleep 1
$AB eval "document.getElementById('lk-new-addr').value='0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef'; document.getElementById('lk-btn-newchat').click(); 'ok'" > /dev/null; sleep 0.8
$AB screenshot $OUT/wallet-err.png > /dev/null

# 3. кошелёк: успешный диалог
$AB eval "document.getElementById('lk-new-addr').value='$FRIEND_ADDR'; document.getElementById('lk-btn-newchat').click(); 'ok'" > /dev/null; sleep 0.8
$AB screenshot $OUT/wallet-dialog.png > /dev/null

$AB close > /dev/null 2>&1
kill $MOCK 2>/dev/null
ls -la $OUT
