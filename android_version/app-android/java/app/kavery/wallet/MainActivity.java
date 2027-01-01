package app.kavery.wallet;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

/**
 * Kavery Wallet.
 *
 * Первый запуск: экран настройки адреса главного узла. Дальше — кошелёк на
 * WebView (страницы отдаёт сам узел на 127.0.0.1:9000, как и в оригинальном
 * приложении 1.5.x).
 *
 * v1.5.15.2: вместо глухого «Не удалось открыть веб-страницу» — экран
 * диагностики: жив ли узел (NodeBridge), последняя ошибка ядра, кнопки
 * «Открыть кошелёк» / «Перезапустить узел» / «Сменить адрес».
 */
public class MainActivity extends Activity {

    public static final String PREFS = "kavery";
    public static final String KEY_SERVER = "server";
    /** API-порт локального узла (P2P — 9001). */
    public static final int API_PORT = 9000;

    private static final int MODE_SETUP = 0;
    private static final int MODE_WALLET = 1;
    private static final int MODE_DIAG = 2;

    private int mode = MODE_SETUP;

    private LinearLayout setupView;
    private TextView statusLine;
    private LinearLayout diagView;
    private TextView diagLine;
    private WebView web;

    private final android.os.Handler ui = new android.os.Handler();
    /** Последняя ошибка загрузки библиотеки ядра (JNI), если есть. */
    private String libError = "";
    /** Сколько секунд подряд узел «не живой» (для авто-перехода в диагностику). */
    private int nodeDownSecs = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (prefs().getString(KEY_SERVER, "").isEmpty()) {
            showSetup();
        } else {
            showWallet();
        }
        startNodeService();
        startWatchdog();
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    /** Жив ли узел; false + libError при невозможности загрузить ядро. */
    private boolean nodeOk() {
        try {
            return NodeBridge.isRunning() && NodeBridge.lastError().isEmpty();
        } catch (Throwable t) {
            if (libError.isEmpty()) {
                libError = "библиотека ядра не загрузилась: " + t.getClass().getSimpleName();
            }
            return false;
        }
    }

    private String nodeError() {
        if (!libError.isEmpty()) {
            return libError;
        }
        try {
            return NodeBridge.lastError();
        } catch (Throwable t) {
            return t.getClass().getSimpleName();
        }
    }

    // ── сторожевой опрос узла раз в 2 с ─────────────────────────────────────

    private void startWatchdog() {
        ui.postDelayed(new Runnable() {
            @Override
            public void run() {
                boolean ok = nodeOk();
                nodeDownSecs = ok ? 0 : nodeDownSecs + 2;
                if (mode == MODE_WALLET && nodeDownSecs >= 12) {
                    showDiag();
                } else if (mode == MODE_DIAG && ok) {
                    showWallet();
                } else if (mode == MODE_SETUP) {
                    String err = nodeError();
                    if (statusLine != null) {
                        statusLine.setText(ok ? "узел запущен, подключаюсь к сети…"
                                : (err.isEmpty() ? "узел запускается…" : "ошибка: " + err));
                    }
                } else if (mode == MODE_DIAG && diagLine != null) {
                    diagLine.setText(diagText());
                }
                ui.postDelayed(this, 2000);
            }
        }, 2000);
    }

    private String diagText() {
        boolean running;
        try {
            running = NodeBridge.isRunning();
        } catch (Throwable t) {
            running = false;
        }
        StringBuilder b = new StringBuilder();
        b.append(running ? "узел: работает" : "узел: НЕ работает");
        String err = nodeError();
        if (!err.isEmpty()) {
            b.append("\nошибка: ").append(err);
        }
        b.append("\n\nЕсли ошибки нет — проверьте, что главный узел доступен:\n")
         .append("откройте в браузере телефона http://")
         .append(prefs().getString(KEY_SERVER, ""))
         .append(":7000/api/stats — должен прийти JSON.");
        return b.toString();
    }

    // ── экран настройки ─────────────────────────────────────────────────────

    private void showSetup() {
        mode = MODE_SETUP;
        setupView = new LinearLayout(this);
        setupView.setOrientation(LinearLayout.VERTICAL);
        setupView.setBackgroundColor(Color.rgb(12, 14, 18));
        setupView.setGravity(Gravity.CENTER);
        setupView.setPadding(dp(24), dp(24), dp(24), dp(24));

        TextView title = new TextView(this);
        title.setText("Kavery\nby N1KURA LAB");
        title.setTextColor(Color.WHITE);
        title.setTextSize(22);
        title.setGravity(Gravity.CENTER);
        setupView.addView(title, pad(0, dp(0), 0, dp(24)));

        final EditText serverEdit = new EditText(this);
        serverEdit.setHint("Адрес главного узла (например 192.168.1.10)");
        serverEdit.setSingleLine(true);
        serverEdit.setTextColor(Color.WHITE);
        serverEdit.setHintTextColor(Color.GRAY);
        String saved = prefs().getString(KEY_SERVER, "");
        if (!saved.isEmpty()) {
            serverEdit.setText(saved);
        }
        setupView.addView(serverEdit);

        Button startBtn = new Button(this);
        startBtn.setText("Подключиться");
        startBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String server = serverEdit.getText().toString().trim();
                if (server.isEmpty()) {
                    Toast.makeText(MainActivity.this, "Введите адрес узла", Toast.LENGTH_SHORT).show();
                    return;
                }
                prefs().edit().putString(KEY_SERVER, server).apply();
                startNodeService();
                showWallet();
            }
        });
        setupView.addView(startBtn, pad(dp(0), dp(16), dp(0), dp(8)));

        statusLine = new TextView(this);
        statusLine.setTextColor(Color.rgb(140, 200, 140));
        statusLine.setTextSize(12);
        setupView.addView(statusLine);

        setContentView(setupView);
    }

    private void startNodeService() {
        Intent i = new Intent(this, NodeService.class);
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            startForegroundService(i);
        } else {
            startService(i);
        }
    }

    // ── кошелёк (страницы узла) ─────────────────────────────────────────────

    private void showWallet() {
        mode = MODE_WALLET;
        setupView = null;
        diagView = null;
        nodeDownSecs = 0;

        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedError(WebView view, int code, String desc, String url) {
                // узел ещё не поднялся (запуск/синк) — перезагружаемся;
                // если он не поднимается дольше 12 с — сторож покажет диагностику
                ui.postDelayed(new Runnable() {
                    @Override
                    public void run() {
                        if (mode == MODE_WALLET && web != null) {
                            web.loadUrl("http://127.0.0.1:" + API_PORT + "/dash");
                        }
                    }
                }, 2500);
            }
        });
        web.loadUrl("http://127.0.0.1:" + API_PORT + "/dash");
        setContentView(web);
    }

    // ── экран диагностики ───────────────────────────────────────────────────

    private void showDiag() {
        mode = MODE_DIAG;
        diagView = new LinearLayout(this);
        diagView.setOrientation(LinearLayout.VERTICAL);
        diagView.setBackgroundColor(Color.rgb(12, 14, 18));
        diagView.setGravity(Gravity.CENTER);
        diagView.setPadding(dp(24), dp(24), dp(24), dp(24));

        TextView title = new TextView(this);
        title.setText("Kavery — узел не отвечает");
        title.setTextColor(Color.WHITE);
        title.setTextSize(18);
        title.setGravity(Gravity.CENTER);
        diagView.addView(title, pad(0, dp(0), 0, dp(12)));

        diagLine = new TextView(this);
        diagLine.setTextColor(Color.rgb(230, 170, 120));
        diagLine.setTextSize(13);
        diagView.addView(diagLine);
        diagLine.setText(diagText());

        Button open = new Button(this);
        open.setText("Открыть кошелёк");
        open.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                nodeDownSecs = 0;
                showWallet();
            }
        });
        diagView.addView(open, pad(dp(0), dp(16), dp(0), dp(4)));

        Button restart = new Button(this);
        restart.setText("Перезапустить узел");
        restart.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    NodeBridge.stop();
                } catch (Throwable ignored) {
                }
                startNodeService();
                nodeDownSecs = 0;
                showWallet();
            }
        });
        diagView.addView(restart, pad(dp(0), dp(4), dp(0), dp(4)));

        Button change = new Button(this);
        change.setText("Сменить адрес узла");
        change.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showSetup();
            }
        });
        diagView.addView(change, pad(dp(0), dp(4), dp(0), dp(0)));

        setContentView(diagView);
    }

    // ── жизненный цикл ──────────────────────────────────────────────────────

    @Override
    protected void onResume() {
        super.onResume();
        if (mode == MODE_WALLET && web != null) {
            web.reload();
        }
    }

    @Override
    public void onBackPressed() {
        if (mode == MODE_WALLET && web != null && web.canGoBack()) {
            web.goBack();
        } else if (mode == MODE_WALLET) {
            super.onBackPressed();
        }
        // в диагностике/настройке «назад» ничего не делает — выход по «домой»
    }

    @Override
    protected void onDestroy() {
        ui.removeCallbacksAndMessages(null);
        // узел НЕ останавливаем: его держит NodeService
        web = null;
        super.onDestroy();
    }

    // ── утилиты разметки ────────────────────────────────────────────────────

    private int dp(int v) {
        return Math.round(getResources().getDisplayMetrics().density * v);
    }

    private LinearLayout.LayoutParams pad(int l, int t, int r, int b) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        p.setMargins(l, t, r, b);
        return p;
    }
}
