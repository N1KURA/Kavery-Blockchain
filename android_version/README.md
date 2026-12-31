# Kavery Android (v1.5.15.0)

Приложение-кошелёк: узел-реплика без ключа внутри APK + кошелёк/чат на
встроенных страницах узла (`127.0.0.1:9000`).

## Что изменилось в 1.5.15 (почему телефон больше не «запихивает всю историю»)

Раньше APK выкачивал ВСЮ цепь: инкрементальный догон от genesis валидировал
каждый блок и на каждой чекпоинтной высоте порождал сборку zk-эпохи
(~61 с CPU даже на десктопе, на телефоне — минуты) и восстановление снапшотов.
Телефон замирал на десятках тысяч блоков (лог n1 31.12.2026: останов на 78271).

Теперь реплика без ключа (телефон):

- НЕ строит zk-эпохи вообще (`Node::spawn_epoch_zk_builds` — ранний выход при
  `keypair.is_none()`); доказанные эпохи приходят ГОТОВЫМИ от валидатора;
- входит в сеть ТОЛЬКО быстрым синком «шаг Г»: чекпоинты с zk-эпохами
  (кворум + проверка доказательств) → снапшот состояния из последнего
  чекпоинта → хвост блоков ПОСЛЕ чекпоинта. Блоки до чекпоинта не
  запрашиваются вовсе (`fast_sync_historyless`);
- НИКОГДА не уходит в полный ресинк от genesis (все ветки
  `GetBlocks { from_height: 0 }` для реплики закрыты); при отставании
  ≥ CHECKPOINT_INTERVAL (20 блоков) опрос переносит догон в быстрый синк.

Переводы KERY и чат работают от состояния вершины: транзакция подписывается
локально, уходит в mempool узла и гущами к валидаторам (`NewTx`), чат
достраивается от пиров с проверкой подписей (v1.5.4).

## Состав

| Каталог | Что там |
|---|---|
| `kavery-src-android/` | ядро Kavery (Rust, крейт `kavery` 1.5.15) |
| `kavery-bridge/` | JNI-мост `app.kavery.wallet.NodeBridge` (крейт `kavery_android`) |
| `app-android/` | Java-часть APK: MainActivity / NodeService / NodeBridge + манифест |
| `scripts/build_so_android.sh` | сборка `libkavery_android.so` для arm64 + armv7 |
| `scripts/build_apk.sh` | javac → d8 → aapt2 → zipalign → apksigner (без Gradle) |
| `keystore/` | НЕ хранится в git. Ключ подписи APK лежит в GitHub Secrets репозитория: `ANDROID_KEYSTORE_B64` (base64 keystore) и `ANDROID_KEYSTORE_PASS`. Для локальной сборки положите `kavery-release.keystore` и `keystore.txt` (пароль) в этот каталог вручную. |

APK собирает GitHub Action **APK Build** (`.github/workflows/apk-build.yml`):
артефакт `kavery-1.5.15.0-apk` в запуске воркфлоу.

## Локальная сборка

```bash
export ANDROID_NDK_ROOT=/path/to/android-ndk-r27c
export BUILD_TOOLS=/path/to/sdk/build-tools/34.0.0
export PLATFORM_JAR=/path/to/sdk/platforms/android-34/android.jar
bash scripts/build_so_android.sh
bash scripts/build_apk.sh      # → dist/kavery-1.5.15.0.apk
```

## Первый запуск на телефоне

1. Установить APK, открыть.
2. На экране настройки ввести адрес главного узла (хост, на котором крутится
   n1/n2…; ядро само отсканирует его порты 7000,7002,…,7014 по API и
   подключится к P2P-портам 7001,7003,…).
3. Кошелёк откроется на `/dash`: до присоединения к сети — страница `/boot`,
   после входа (чекпоинт + хвост) — обычный кошелёк. Синк занимает секунды.
