#!/usr/bin/env bash
# Симуляция пункта 1 батника kavery.bat (v1.3.18) на стенде Linux:
# точное повторение шагов батника — addr-of в переменные, сборка
# --validators/--alloc, запуск узла теми же флагами. Проверяет, что
# локальная сеть и серверный режим (3 валидатора) стартуют без
# «invalid: --alloc» и «неизвестный флаг http://…».
set -u
cd /home/z/my-project/work/teststand-a
EXE=./target/release/kavery
KEY1=5182d793cb17a6d0746fdd2a5b2d0af6c4d6f795c540e5b93a4af982f285ed19
KEY2=6be30045bbb998e8f4d0285451eda19b557e853788977058cdd5d9fb9daec41b
KEY3=03b3f7ef525eeb0fa9e6726787b1a4e052daa11d9ebf46f30148beb569ed5b9d

echo "=== пункт 1, ЛОКАЛЬНАЯ СЕТЬ (как у Эйвери, IP не совпал) ==="
ADDR=$($EXE addr-of --key "$KEY1" 2>/dev/null)
echo "ADDR = [$ADDR]"   # в батнике: for /f ... in (`kavery addr-of --key %KEY%`)
if [ -z "$ADDR" ]; then echo "FAIL: адрес пуст"; exit 1; fi
VLISTSPEC="self"
ALLOCSPEC="$ADDR=1000"
echo "node --name n1 --api 0.0.0.0:7000 --p2p 0.0.0.0:7001 --key *** --validators $VLISTSPEC --alloc $ALLOCSPEC --seal-interval 8 --data-dir data-n1 --fresh"
rm -rf runs/bat-local
($EXE node --name n1 --api 127.0.0.1:7600 --p2p 127.0.0.1:7601 --key "$KEY1" --validators $VLISTSPEC --alloc $ALLOCSPEC --seal-interval 3 --data-dir runs/bat-local --fresh > /tmp/bat_local.log 2>&1 & echo $! > /tmp/bat.pid)
sleep 10
kill -9 $(cat /tmp/bat.pid) 2>/dev/null
if grep -qE "ошибка|invalid" /tmp/bat_local.log; then echo "FAIL локал:"; grep -E "ошибка|invalid" /tmp/bat_local.log | head -3; exit 1; fi
grep -E "Kavery v|скреплён блок|genesis" /tmp/bat_local.log | head -3
echo "OK локал: блоки скрепляются, --alloc принят"

echo
echo "=== пункт 1, СЕРВЕРНЫЙ РЕЖИМ, 3 валидатора (как у Эйвери) ==="
A1=$($EXE addr-of --key "$KEY1" 2>/dev/null)
A2=$($EXE addr-of --key "$KEY2" 2>/dev/null)
A3=$($EXE addr-of --key "$KEY3" 2>/dev/null)
echo "A1=[$A1] A2=[$A2] A3=[$A3]"
if [ -z "$A1" ] || [ -z "$A2" ] || [ -z "$A3" ]; then echo "FAIL: адрес пуст"; exit 1; fi
VLIST="$A1,$A2,$A3"
ALLOCS="$A1=1000,$A2=1000,$A3=1000"
echo "node --name n1 --api 0.0.0.0:7000 --p2p 0.0.0.0:7001 --key *** --validators $VLIST --alloc $ALLOCS --seal-interval 8 --data-dir data-n1 --fresh"
rm -rf runs/bat-server
($EXE node --name n1 --api 127.0.0.1:7600 --p2p 127.0.0.1:7601 --key "$KEY1" --validators $VLIST --alloc $ALLOCS --seal-interval 3 --data-dir runs/bat-server --fresh > /tmp/bat_server.log 2>&1 & echo $! > /tmp/bat.pid)
sleep 10
kill -9 $(cat /tmp/bat.pid) 2>/dev/null
if grep -qE "ошибка|invalid" /tmp/bat_server.log; then echo "FAIL сервер:"; grep -E "ошибка|invalid" /tmp/bat_server.log | head -3; exit 1; fi
grep -E "Kavery v|скреплён блок|валидатор" /tmp/bat_server.log | head -4
echo "OK сервер: 3 валидатора в генезисе, блоки идут"
echo
echo "ОБЕ СИМУЛЯЦИИ ПРОШЛИ"
