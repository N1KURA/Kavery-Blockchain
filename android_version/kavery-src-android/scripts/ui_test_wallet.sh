#!/usr/bin/env bash
# UI-тест wallet.html (Личный кабинет): unlock -> кабинет -> адрес -> «＋».
# Запускает мок-стенд, гоняет agent-browser, убивает стенд. Всё — один вызов.
set -u
cd /home/z/my-project/work/src/teststand-a
python3 scripts/mock_stand.py > /tmp/mock_stand.log 2>&1 &
MOCK=$!
sleep 1

AB="agent-browser"
ME_ADDR=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(mock_stand.ME_ADDR)")
FRIEND_ADDR=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(mock_stand.FRIEND_ADDR)")
PRIV=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(format(mock_stand.ME_PRIV,'064x'))")

run() { echo "== $1"; shift; "$@"; }

run "open wallet"   $AB open http://127.0.0.1:7002/wallet
sleep 1
run "page errors"   $AB errors
run "unlock wallet" $AB eval "document.getElementById('privkey').value='$PRIV'; document.getElementById('btn-unlock').click(); 'ok'"
sleep 1
run "account shown" $AB eval "document.getElementById('panel-account').style.display"
run "to lk tab"     $AB eval "document.getElementById('tabbtn-lk').click(); 'ok'"
sleep 1
run "lk lock shown" $AB eval "document.getElementById('lk-lock').style.display"
run "create pass"   $AB eval "document.getElementById('lk-pass').value='test123'; document.getElementById('lk-pass2').value='test123'; document.getElementById('lk-btn-unlock').click(); 'ok'"
sleep 1
run "lk main shown" $AB eval "document.getElementById('lk-main').style.display"
run "type address"  $AB eval "document.getElementById('lk-new-addr').value='$FRIEND_ADDR'; 'ok'"
run "click +"       $AB eval "document.getElementById('lk-btn-newchat').click(); 'ok'"
sleep 1
run "dialog state"  $AB eval "JSON.stringify({dlg: document.getElementById('lk-dialog').style.display, addr: document.getElementById('lk-dlg-addr').textContent, contacts: document.getElementById('lk-contacts').children.length})"
run "toast text"    $AB eval "(document.getElementById('toast').style.display==='block' ? document.getElementById('toast').textContent : '(нет тоста)')"
run "errors"        $AB errors

$AB close > /dev/null 2>&1
kill $MOCK 2>/dev/null
echo "== done"
