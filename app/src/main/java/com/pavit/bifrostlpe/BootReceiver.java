package com.pavit.bifrostlpe;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

/** Re-runs the GPU exploit + KernelSU loader at boot when enabled in the UI. */
public class BootReceiver extends BroadcastReceiver {
    public static final String PREFS = "bifrostlpe";
    public static final String KEY_BOOT = "run_at_boot";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        SharedPreferences sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (!sp.getBoolean(KEY_BOOT, false)) return;
        LogBus.log("BOOT_COMPLETED: starting loader");
        Intent svc = new Intent(context, LoadService.class);
        svc.putExtra("from_boot", true);
        context.startForegroundService(svc);
    }
}
