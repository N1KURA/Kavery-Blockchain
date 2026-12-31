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
 * Первый запуск: экран настройки адреса главного узла (server:7000 API,
 * скан портов 7000..7014 делает ядро). Дальше — кошелёк на WebView
 * (страницы отдаёт сам узел на 127.0.0.1:9000).
 */
public class MainActivity extends Activity {

    public static final String PREFS = "kavery";
    public static final String KEY_SERVER = "server";
    /** API-порт локального узла (P2P — 9001). */
    public static final int API_PORT = 9000;

    private LinearLayout setupView;
    private TextView statusLine;
    private WebView web;
    private boolean walletShown = false;

    private final android.os.Handler ui = new android.os.Handler();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        String server = prefs().getString(KEY_SERVER, "");
        if (server.isEmpty()) {
            showSetup();
        } else {
            showWallet();
        }
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    // ── экран настройки ─────────────────────────────────────────────────────

    private void showSetup() {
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

        startNodeService();
        // статус узла на экране настройки: жив/ошибка
        ui.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (setupView != null) {
                    String err = NodeBridge.lastError();
                    statusLine.setText(err.isEmpty()
                            ? (NodeBridge.isRunning() ? "узел запущен, подключаюсь к сети…" : "узел запускается…")
                            : "ошибка: " + err);
                    ui.postDelayed(this, 2000);
                }
            }
        }, 1500);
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
        walletShown = true;
        setupView = null;

        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedError(WebView view, int code, String desc, String url) {
                // узел ещё не поднялся (запуск/синк) —/boot сам повторит попытку;
                // перезагружаемся через пару секунд
                ui.postDelayed(new Runnable() {
                    @Override
                    public void run() {
                        if (web != null) {
                            web.loadUrl("http://127.0.0.1:" + API_PORT + "/dash");
                        }
                    }
                }, 2500);
            }
        });
        web.loadUrl("http://127.0.0.1:" + API_PORT + "/dash");
        setContentView(web);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (web != null) {
            web.reload();
        }
    }

    @Override
    public void onBackPressed() {
        if (web != null && web.canGoBack()) {
            web.goBack();
        } else {
            super.onBackPressed();
        }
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
