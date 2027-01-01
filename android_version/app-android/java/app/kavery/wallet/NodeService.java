package app.kavery.wallet;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

/**
 * Служба узла: держит ядро Kavery живым, пока приложение свёрнуто.
 *
 * Узел сам догоняет сеть (быстрый синк), API кошелька — 127.0.0.1:9000.
 * Останов: onDestroy (пользователь закрыл приложение из «недавних») —
 * узел сохраняет цепь и завершается.
 */
public class NodeService extends Service {

    private static final String CHANNEL_ID = "kavery_node";
    private static final int NOTIFICATION_ID = 1;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private Runnable ticker;

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        try {
            startForeground(NOTIFICATION_ID, buildNotification());
        } catch (Exception e) {
            // рестарт из фона без права foreground — работаем как обычный сервис
        }

        String server = getSharedPreferences(MainActivity.PREFS, MODE_PRIVATE)
                .getString(MainActivity.KEY_SERVER, "");
        try {
            if (!server.isEmpty() && !NodeBridge.isRunning()) {
                int rc = NodeBridge.start(getFilesDir().getPath(), server, MainActivity.API_PORT);
                if (rc == 2) {
                    updateNotification();
                }
            }
        } catch (Throwable t) {
            // UnsatisfiedLinkError и пр.: служба не должна падать циклом —
            // статус покажет экран диагностики MainActivity
            android.util.Log.e("kavery", "node start failed", t);
        }

        // раз в 5 с обновляем статус в уведомлении (ошибка/высота не критичны,
        // но «узел умер» пользователь должен видеть без открытия кошелька)
        ticker = new Runnable() {
            @Override
            public void run() {
                if (!NodeBridge.isRunning()) {
                    updateNotification();
                }
                handler.postDelayed(this, 5000);
            }
        };
        handler.postDelayed(ticker, 5000);

        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        if (ticker != null) {
            handler.removeCallbacks(ticker);
        }
        NodeBridge.stop();
        super.onDestroy();
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "Узел Kavery",
                    NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Синхронизация сети Kavery и работа кошелька");
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification() {
        Notification.Builder b =
                Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(this, CHANNEL_ID)
                                            : new Notification.Builder(this);
        String status;
        try {
            status = NodeBridge.isRunning() ? "Узел работает"
                    : "Узел: " + (NodeBridge.lastError().isEmpty() ? "запуск…" : NodeBridge.lastError());
        } catch (Throwable t) {
            status = "Ядро не загрузилось: " + t.getClass().getSimpleName();
        }
        b.setContentTitle("Kavery")
         .setContentText(status)
         .setSmallIcon(android.R.drawable.stat_notify_sync)
         .setOngoing(true);
        return b.build();
    }

    private void updateNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        nm.notify(NOTIFICATION_ID, buildNotification());
    }
}
