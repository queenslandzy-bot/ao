package com.kfp3.server;

import fi.iki.elonen.NanoHTTPD;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedList;
import java.util.Locale;

/** Fake NetEase update/serverlist endpoints for Kung Fu Panda 3 (g49). Formats decoded from the game's own scripts. */
public class KfpServer extends NanoHTTPD {
    public static final int PORT = 18080;
    public static final String LOCAL_VERSION = "1.0.3.57554";
    private static final LinkedList<String> LOG = new LinkedList<>();

    public KfpServer() { super("127.0.0.1", PORT); }

    private static KfpServer instance;

    /** Call from the game process (smali hook) so the server lives inside the game and is never frozen by the OS. */
    public static synchronized void startOnce() {
        android.util.Log.i("KFP3NET", "startOnce called");
        try {
            GameServer.start();
        } catch (Throwable t) {
            android.util.Log.e("KFP3NET", "GameServer.start failed", t);
        }
        if (instance != null) return;
        try {
            KfpServer s = new KfpServer();
            s.start(NanoHTTPD.SOCKET_READ_TIMEOUT, false);
            instance = s;
            log("embedded http server started");
        } catch (Throwable t) {
            android.util.Log.e("KFP3NET", "http server start failed", t);
        }
    }

    static synchronized void log(String s) {
        String t = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        LOG.addFirst(t + "  " + s);
        while (LOG.size() > 100) LOG.removeLast();
    }

    public static synchronized String dumpLog() {
        StringBuilder sb = new StringBuilder();
        for (String l : LOG) sb.append(l).append('\n');
        return sb.toString();
    }

    @Override
    public Response serve(IHTTPSession session) {
        String uri = session.getUri();
        String body;
        if (uri.startsWith("/npk_version_")) {
            // file list (none) + separator + JSON; last line "##!" = accepted by dns_helper.lvs_validate
            body = "##########\n{\"client_version\":\"" + LOCAL_VERSION + "\",\"new_version\":\"" + LOCAL_VERSION
                 + "\",\"min_engine_version\":\"1.0.0.0\",\"min_patch_version\":\"1.0.0.0\"}\n##!";
        } else if (uri.startsWith("/serverlist_")) {
            // [auth] ip,port   [game] id,group,name,ip,port,is_new,status
            body = "[auth]\n127.0.0.1,18100\n[game]\n1,1,Local Server,127.0.0.1,18200,1,2\n##!";
        } else if (uri.equals("/")) {
            body = "KFP3 local server OK";
        } else {
            log("404 " + uri);
            return newFixedLengthResponse(Response.Status.NOT_FOUND, "text/plain", "not found");
        }
        log("200 " + uri);
        return newFixedLengthResponse(Response.Status.OK, "text/plain", body);
    }
}
