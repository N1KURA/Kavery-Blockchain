#!/usr/bin/env bash
# Полный UI-тест правок v1.5.2:
#  A) wallet.html «＋»: кривой адрес / свой адрес / неизвестный ключ / успешный диалог
#  B) панель: меню «Страницы» открывается, «Кошелёк» грузит /wallet в iframe, шапка одна
# Один вызов: стартует мок-стенд, гоняет agent-browser, гасит стенд.
set -u
cd /home/z/my-project/work/src/teststand-a
python3 scripts/mock_stand.py > /tmp/mock_stand.log 2>&1 &
MOCK=$!
sleep 1

AB="agent-browser"
PRIV=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(format(mock_stand.ME_PRIV,'064x'))")
ME_ADDR=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(mock_stand.ME_ADDR)")
FRIEND_ADDR=$(python3 -c "import sys; sys.path.insert(0,'scripts'); import mock_stand; print(mock_stand.FRIEND_ADDR)")

run() { echo "== $1"; shift; "$@"; }
lk_unlock() {
  $AB eval "document.getElementById('privkey').value='$PRIV'; document.getElementById('btn-unlock').click(); 'ok'" > /dev/null
  sleep 0.5
  $AB eval "document.getElementById('tabbtn-lk').click(); 'ok'" > /dev/null
  sleep 0.5
  $AB eval "document.getElementById('lk-pass').value='test123'; document.getElementById('lk-pass2').value='test123'; document.getElementById('lk-btn-unlock').click(); 'ok'" > /dev/null
  sleep 0.8
}
newchat() {
  $AB eval "document.getElementById('lk-new-addr').value='$1'; document.getElementById('lk-btn-newchat').click(); 'ok'" > /dev/null
  sleep 0.6
  $AB eval "JSON.stringify({err: document.getElementById('lk-new-err').textContent || '(пусто)', errShown: document.getElementById('lk-new-err').style.display, kept: document.getElementById('lk-new-addr').value, dlg: document.getElementById('lk-dialog').style.display})"
}

echo "────────── A. Кошелёк: кнопка «＋» ──────────"
run "open wallet"   $AB open http://127.0.0.1:7002/wallet
sleep 1
run "load errors"   $AB errors
lk_unlock
run "кабинет открыт" $AB eval "document.getElementById('lk-main').style.display"
echo "== A1 кривой адрес";        newchat "0x1234"
echo "== A2 свой адрес";          newchat "$ME_ADDR"
echo "== A3 адрес без ключа";     newchat "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
echo "== A4 рабочий адрес";       newchat "$FRIEND_ADDR"
run "A5 поле после успеха" $AB eval "document.getElementById('lk-new-addr').value"
run "errors после A"       $AB errors

echo "────────── B. Панель: меню «Страницы» ──────────"
run "open panel"    $AB open http://127.0.0.1:7080/
sleep 1
run "load errors"   $AB errors
run "шапок topbar"  $AB eval "document.querySelectorAll('.topbar').length"
run "меню закрыто"  $AB eval "getComputedStyle(document.getElementById('pages-menu')).display"
run "клик Страницы" $AB eval "document.getElementById('btn-pages').click(); 'ok'"
sleep 0.3
run "меню открыто"  $AB eval "getComputedStyle(document.getElementById('pages-menu')).display"
run "пункты меню"   $AB eval "[...document.querySelectorAll('#pages-menu a')].map(a=>a.textContent.trim()).join(' | ')"
run "текущий узел"  $AB eval "openExplorer('http://127.0.0.1:7002/'); 'ok'"
sleep 0.5
run "клик Страницы→Кошелёк" $AB eval "[...document.querySelectorAll('#pages-menu a')].find(a=>a.dataset.page==='/wallet').click(); 'ok'"
sleep 1
run "iframe url"    $AB eval "document.getElementById('explorer-frame').src"
run "меню закрылось" $AB eval "getComputedStyle(document.getElementById('pages-menu')).display"
run "tab=explorer"  $AB eval "document.getElementById('tab-explorer').classList.contains('active')"
run "Escape закрывает меню" $AB eval "document.getElementById('btn-pages').click(); document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'})); getComputedStyle(document.getElementById('pages-menu')).display"
run "errors после B"  $AB errors

echo "────────── B2. Панель + кошелёк в iframe (same-origin) ──────────"
run "open panel@node" $AB open http://127.0.0.1:7002/panel
sleep 1
run "iframe загрузился" $AB eval "const f=document.getElementById('explorer-frame'); f.src='http://127.0.0.1:7002/wallet'; 'ok'"
sleep 2
IF="document.getElementById('explorer-frame').contentDocument"
run "kv-embed класс"  $AB eval "document.getElementById('explorer-frame').contentDocument.documentElement.className"
run "шапка iframe скрыта" $AB eval "getComputedStyle($IF.querySelector('header')).display"
run "unlock в iframe" $AB eval "(() => { const d = $IF; d.getElementById('privkey').value='$PRIV'; d.getElementById('btn-unlock').click(); return 'ok'; })()"
sleep 1
run "lk-таб в iframe" $AB eval "(() => { const d = $IF; d.getElementById('tabbtn-lk').click(); return 'ok'; })()"
sleep 0.5
run "пароль в iframe" $AB eval "(() => { const d = $IF; d.getElementById('lk-pass').value='test123'; d.getElementById('lk-pass2').value='test123'; d.getElementById('lk-btn-unlock').click(); return 'ok'; })()"
sleep 1
run "B2 адрес→＋ в iframe" $AB eval "(() => { const d = $IF; d.getElementById('lk-new-addr').value='$FRIEND_ADDR'; d.getElementById('lk-btn-newchat').click(); return 'ok'; })()"
sleep 1
run "B2 итог в iframe" $AB eval "(() => { const d = $IF; return JSON.stringify({dlg: d.getElementById('lk-dialog').style.display, addr: d.getElementById('lk-dlg-addr').textContent, err: d.getElementById('lk-new-err').textContent}); })()"
run "errors после B2" $AB errors

echo "────────── C. Цель «кошелёк сети» (bugfix v1.5.3) ──────────"
run "open panel"    $AB open http://127.0.0.1:7080/
sleep 1
run "выбор цели net" $AB eval "(() => { const s = document.getElementById('explorer-target'); const net = [...s.options].find(o => o.value === 'net'); if (!net) return 'NET OPTION MISSING'; s.value = 'net'; s.dispatchEvent(new Event('change')); return net.textContent.trim(); })()"
sleep 1
run "iframe url = кошелёк n1" $AB eval "document.getElementById('explorer-frame').src"
run "tab=explorer"  $AB eval "document.getElementById('tab-explorer').classList.contains('active')"
run "errors после C"  $AB errors

$AB close > /dev/null 2>&1
kill $MOCK 2>/dev/null
echo "== done"
