package com.kfp3.server;

import android.app.Activity;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public class MainActivity extends Activity {
    private TextView status, logView;
    private final Handler h = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override public void run() {
            status.setText(ServerService.running ? "Server: RUNNING  127.0.0.1:" + KfpServer.PORT : "Server: stopped");
            logView.setText(KfpServer.dumpLog());
            h.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
        }
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(32, 48, 32, 32);
        status = new TextView(this); status.setTextSize(18);
        Button start = new Button(this); start.setText("START");
        Button stop = new Button(this); stop.setText("STOP");
        logView = new TextView(this); logView.setTextSize(12);
        start.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Intent i = new Intent(MainActivity.this, ServerService.class);
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(i); else startService(i);
            }
        });
        stop.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                startService(new Intent(MainActivity.this, ServerService.class).setAction("STOP"));
            }
        });
        ScrollView sv = new ScrollView(this);
        sv.addView(logView);
        root.addView(status); root.addView(start); root.addView(stop); root.addView(sv);
        setContentView(root);
    }

    @Override protected void onResume() { super.onResume(); h.post(tick); }
    @Override protected void onPause() { super.onPause(); h.removeCallbacks(tick); }
  }
          
