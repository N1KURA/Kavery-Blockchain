package app.kavery.wallet;

/**
 * JNI-мост к ядру Kavery (libkavery_android.so).
 *
 * Контракт (kavery-bridge/src/lib.rs):
 * - start(dataDir, server, apiPort) -> 0 запущен, 1 уже работает, 2 ошибка;
 * - stop()          -> узел сохраняет цепь и закрывает API;
 * - isRunning()     -> жив ли поток узла;
 * - lastError()     -> последняя ошибка ("" — ошибок нет).
 *
 * Узел — реплика без ключа: API 127.0.0.1:apiPort, P2P 127.0.0.1:apiPort+1.
 * Вход в сеть — быстрый синк (чекпоинты + снапшот + хвост), полную историю
 * телефон не выкачивает (v1.5.15).
 */
public final class NodeBridge {
    static {
        System.loadLibrary("kavery_android");
    }

    private NodeBridge() {}

    public static native int start(String dataDir, String server, int apiPort);

    public static native int stop();

    public static native boolean isRunning();

    public static native String lastError();
}
