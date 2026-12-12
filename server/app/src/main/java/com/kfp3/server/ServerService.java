package com.kfp3.server;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;
import fi.iki.elonen.NanoHTTPD;

public class ServerService extends Service {
    public static volatile boolean running = false;
    private KfpServer server;

    @Override public IBinder onBind(Intent i) { return null; }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && "STOP".equals(intent.getAction())) {
            stopServer();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        Notification.Builder b;
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel("kfp3", "KFP3 server", NotificationManager.IMPORTANCE_LOW);
            ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).createNotificationChannel(ch);
            b = new Notification.Builder(this, "kfp3");
        } else {
            b = new Notification.Builder(this);
        }
        b.setContentTitle("KFP3 local server").setContentText("127.0.0.1:" + KfpServer.PORT)
         .setSmallIcon(android.R.drawable.stat_notify_sync);
        startForeground(1, b.build());
        if (server == null) {
            try {
                server = new KfpServer();
                server.start(NanoHTTPD.SOCKET_READ_TIMEOUT, false);
                running = true;
                KfpServer.log("server started on 127.0.0.1:" + KfpServer.PORT);
            } catch (Exception e) {
                server = null;
                KfpServer.log("start failed: " + e);
            }
        }
        return START_STICKY;
    }

    private void stopServer() {
        if (server != null) { server.stop(); server = null; }
        running = false;
        KfpServer.log("server stopped");
    }

    @Override public void onDestroy() { stopServer(); super.onDestroy(); }
    }
