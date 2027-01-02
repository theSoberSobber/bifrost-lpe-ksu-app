package com.pavit.bifrostlpe;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.FileReader;

public class MainActivity extends Activity {
    private TextView status;
    private TextView logView;
    private final Handler ui = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        status = new TextView(this);
        status.setTextSize(14f);
        root.addView(status);

        Button run = new Button(this);
        run.setText("Run exploit + load KernelSU");
        run.setOnClickListener(v -> {
            LogBus.clear();
            logView.setText("");
            startForegroundService(new Intent(this, LoadService.class));
        });
        root.addView(run);

        SharedPreferences sp = getSharedPreferences(BootReceiver.PREFS, Context.MODE_PRIVATE);
        CheckBox boot = new CheckBox(this);
        boot.setText("Run at boot");
        boot.setChecked(sp.getBoolean(BootReceiver.KEY_BOOT, false));
        boot.setOnCheckedChangeListener((b, checked) ->
                sp.edit().putBoolean(BootReceiver.KEY_BOOT, checked).apply());
        root.addView(boot);

        Button refresh = new Button(this);
        refresh.setText("Refresh status");
        refresh.setOnClickListener(v -> refreshStatus());
        root.addView(refresh);

        ScrollView scroll = new ScrollView(this);
        logView = new TextView(this);
        logView.setTextSize(11f);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        logView.setText(LogBus.dump());
        scroll.addView(logView);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);

        LogBus.addListener(line -> ui.post(() -> logView.append(line + "\n")));
        refreshStatus();
        if (getIntent() != null && getIntent().getBooleanExtra("autorun", false)) {
            LogBus.clear();
            logView.setText("");
            startForegroundService(new Intent(this, LoadService.class));
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshStatus();
    }

    private void refreshStatus() {
        StringBuilder sb = new StringBuilder();
        sb.append("SELinux: ").append(readFile("/sys/fs/selinux/enforce").trim().equals("0")
                ? "Permissive" : "Enforcing").append('\n');
        String modules = readFile("/proc/modules");
        sb.append("kernelsu module: ").append(modules.contains("kernelsu ") ? "loaded" : "not loaded").append('\n');
        sb.append("ksud: ").append(new java.io.File("/data/adb/ksud").exists() ? "present" : "absent").append('\n');
        status.setText(sb.toString());
    }

    private static String readFile(String path) {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new FileReader(path))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
        } catch (Throwable t) {
            return "";
        }
        return sb.toString();
    }
}
