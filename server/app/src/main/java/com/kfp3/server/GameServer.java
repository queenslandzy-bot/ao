package com.kfp3.server;

import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Protocol explorer for Kung Fu Panda 3 (NeoX "SOF" network layer), decoded from libclient.so + scripts.
 * Frame: varint(serialize_id) varint(len) payload  (payload RC4-encrypted after c_encrypt_start)
 * Payload: protoid (1 byte if <256, else 0x00 + u16 BE) + fields.
 * string/bytes = varint len + data; intN = big endian.
 * RC4 key = f(seed [+ "d0ef"]) : reversed bytes, rotr(i%5), xor 0x7e. Flag auto-detected.
 */
public class GameServer {
    static final String TAG = "KFP3NET";
    static final byte[] SEED = "kfp3seed20261213".getBytes();
    private static boolean started;

    static void log(String s) {
        Log.i(TAG, s);
        KfpServer.log(s);
    }

    public static synchronized void start() {
        if (started) return;
        started = true;
        listen(18100, true);
        listen(18200, false);
    }

    private static void listen(final int port, final boolean auth) {
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    ServerSocket ss = new ServerSocket(port, 8, InetAddress.getByName("127.0.0.1"));
                    log((auth ? "auth" : "game") + " tcp listening on " + port);
                    while (true) {
                        Socket s = ss.accept();
                        log((auth ? "auth" : "game") + " client connected");
                        Thread c = new Thread(new Conn(s, auth));
                        c.setDaemon(true);
                        c.start();
                    }
                } catch (Throwable e) {
                    log("listen " + port + " failed: " + e);
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    // ---------- crypto ----------
    static byte[] key(byte[] seed, int flag) {
        byte[] kb;
        if (flag == 0) {
            kb = seed;
        } else {
            kb = new byte[seed.length + 4];
            System.arraycopy(seed, 0, kb, 0, seed.length);
            kb[seed.length] = 'd';
            kb[seed.length + 1] = '0';
            kb[seed.length + 2] = 'e';
            kb[seed.length + 3] = 'f';
        }
        int n = kb.length;
        byte[] k = new byte[n];
        for (int i = 0; i < n; i++) {
            int b = kb[n - 1 - i] & 0xff;
            int r = i % 5;
            int v = ((b >> r) | (b << (8 - r))) & 0xff;
            k[i] = (byte) (v ^ 0x7e);
        }
        return k;
    }

    static class Rc4 {
        int[] s = new int[256];
        int i, j;
        Rc4(byte[] key) {
            for (int a = 0; a < 256; a++) s[a] = a;
            int jj = 0;
            for (int a = 0; a < 256; a++) {
                jj = (jj + s[a] + (key[a % key.length] & 0xff)) & 255;
                int t = s[a]; s[a] = s[jj]; s[jj] = t;
            }
        }
        byte[] crypt(byte[] d) {
            byte[] o = new byte[d.length];
            for (int n = 0; n < d.length; n++) {
                i = (i + 1) & 255;
                j = (j + s[i]) & 255;
                int t = s[i]; s[i] = s[j]; s[j] = t;
                o[n] = (byte) (d[n] ^ s[(s[i] + s[j]) & 255]);
            }
            return o;
        }
    }

    // ---------- encoding ----------
    static void putVarint(ByteArrayOutputStream o, int v) {
        while ((v & ~0x7f) != 0) {
            o.write((v & 0x7f) | 0x80);
            v >>>= 7;
        }
        o.write(v);
    }

    static void putProto(ByteArrayOutputStream o, int pid) {
        if (pid > 0 && pid < 256) {
            o.write(pid);
        } else {
            o.write(0);
            o.write((pid >> 8) & 0xff);
            o.write(pid & 0xff);
        }
    }

    static void putString(ByteArrayOutputStream o, byte[] d) {
        putVarint(o, d.length);
        o.write(d, 0, d.length);
    }

    static void putU32(ByteArrayOutputStream o, long v) {
        o.write((int) (v >> 24) & 0xff);
        o.write((int) (v >> 16) & 0xff);
        o.write((int) (v >> 8) & 0xff);
        o.write((int) v & 0xff);
    }

    // client -> server message layouts: s=string/bytes u8 i8 u16 u32 i32 u64
    static final Map<Integer, String[]> AUTH_MSGS = new HashMap<Integer, String[]>();
    static final Map<Integer, String[]> GAME_MSGS = new HashMap<Integer, String[]>();
    static {
        AUTH_MSGS.put(201, new String[]{"s"});
        GAME_MSGS.put(1, new String[]{});
        GAME_MSGS.put(2, new String[]{"u32", "s"});
        GAME_MSGS.put(3, new String[]{"i32"});
        GAME_MSGS.put(4, new String[]{});
        GAME_MSGS.put(200, new String[]{"s", "u32", "u32", "s"});
        GAME_MSGS.put(201, new String[]{"s", "s", "s", "s", "s", "s", "s", "s", "s", "s", "s", "s", "s", "u8"});
        GAME_MSGS.put(203, new String[]{"s", "s", "s", "s", "s", "s", "s", "s", "s", "s", "u8", "u8"});
        GAME_MSGS.put(204, new String[]{});
        GAME_MSGS.put(208, new String[]{"u32", "u32"});
    }

    /** returns [pid, values...] or null when the payload is not a valid known message. */
    static List<Object> parse(byte[] p, boolean auth) {
        if (p.length == 0) return null;
        int pos = 0;
        int pid = p[pos++] & 0xff;
        if (pid == 0) {
            if (p.length < 3) return null;
            pid = ((p[1] & 0xff) << 8) | (p[2] & 0xff);
            pos = 3;
        }
        String[] lay = (auth ? AUTH_MSGS : GAME_MSGS).get(pid);
        if (lay == null) return null;
        List<Object> out = new ArrayList<Object>();
        out.add(Integer.valueOf(pid));
        for (String t : lay) {
            if (t.equals("s")) {
                int len = 0, shift = 0, n = 0;
                while (true) {
                    if (pos >= p.length || n >= 4) return null;
                    int b = p[pos++] & 0xff;
                    len |= (b & 0x7f) << shift;
                    shift += 7;
                    n++;
                    if ((b & 0x80) == 0) break;
                }
                if (len < 0 || pos + len > p.length) return null;
                out.add(new String(p, pos, len));
                pos += len;
            } else {
                int w = t.equals("u8") || t.equals("i8") ? 1 : t.equals("u16") ? 2 : t.equals("u64") ? 8 : 4;
                if (pos + w > p.length) return null;
                long v = 0;
                for (int k = 0; k < w; k++) v = (v << 8) | (p[pos + k] & 0xff);
                pos += w;
                out.add(Long.valueOf(v));
            }
        }
        return pos == p.length ? out : null;
    }

    static String hex(byte[] d) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < d.length && i < 96; i++) sb.append(String.format("%02x", d[i] & 0xff));
        return sb.toString();
    }

    // ---------- connection ----------
    static class Conn implements Runnable {
        final Socket sock;
        final boolean auth;
        InputStream in;
        OutputStream out;
        Rc4 in0, in1, out0, out1, rcIn, rcOut;
        int flag = -1;

        Conn(Socket s, boolean a) { sock = s; auth = a; }

        synchronized void sendFrame(byte[] payload, boolean encrypt) throws IOException {
            byte[] body = encrypt ? rcOut.crypt(payload) : payload;
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            putVarint(o, 0);
            putVarint(o, body.length);
            o.write(body, 0, body.length);
            out.write(o.toByteArray());
            out.flush();
        }

        void send(int pid, ByteArrayOutputStream fields) throws IOException {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            putProto(o, pid);
            byte[] f = fields.toByteArray();
            o.write(f, 0, f.length);
            sendFrame(o.toByteArray(), true);
            log("-> pid " + pid + " " + hex(f));
        }

        int readVarint() throws IOException {
            int r = 0, shift = 0;
            for (int n = 0; n < 4; n++) {
                int b = in.read();
                if (b < 0) throw new EOFException();
                r |= (b & 0x7f) << shift;
                if ((b & 0x80) == 0) return r;
                shift += 7;
            }
            throw new IOException("varint too long");
        }

        @Override public void run() {
            try {
                in = sock.getInputStream();
                out = sock.getOutputStream();
                sock.setTcpNoDelay(true);
                // plain c_encrypt_start(seed): auth id 201, game id 5
                ByteArrayOutputStream f = new ByteArrayOutputStream();
                putProto(f, auth ? 201 : 5);
                putString(f, SEED);
                sendFrame(f.toByteArray(), false);
                in0 = new Rc4(key(SEED, 0));
                in1 = new Rc4(key(SEED, 1));
                out0 = new Rc4(key(SEED, 0));
                out1 = new Rc4(key(SEED, 1));
                log("sent c_encrypt_start, waiting for client");
                while (true) {
                    int serial = readVarint();
                    int len = readVarint();
                    if (len < 0 || len > 0x64000) throw new IOException("bad length " + len);
                    byte[] enc = new byte[len];
                    int got = 0;
                    while (got < len) {
                        int r = in.read(enc, got, len - got);
                        if (r < 0) throw new EOFException();
                        got += r;
                    }
                    byte[] plain;
                    if (flag < 0) {
                        byte[] p0 = in0.crypt(enc);
                        byte[] p1 = in1.crypt(enc);
                        boolean v0 = parse(p0, auth) != null;
                        boolean v1 = parse(p1, auth) != null;
                        log("first frame serial=" + serial + " len=" + len + " raw=" + hex(enc)
                                + " | flag0=" + v0 + " " + hex(p0) + " | flag1=" + v1 + " " + hex(p1));
                        if (v0) { flag = 0; rcIn = in0; rcOut = out0; plain = p0; }
                        else if (v1) { flag = 1; rcIn = in1; rcOut = out1; plain = p1; }
                        else { log("cannot decode first frame with either key"); continue; }
                        log("rc4 flag detected = " + flag);
                    } else {
                        plain = rcIn.crypt(enc);
                    }
                    List<Object> m = parse(plain, auth);
                    if (m == null) {
                        log("<- undecodable serial=" + serial + " " + hex(plain));
                        continue;
                    }
                    log("<- serial=" + serial + " " + m);
                    handle(m);
                }
            } catch (Throwable e) {
                log("connection ended: " + e);
            } finally {
                try { sock.close(); } catch (Throwable ignore) { }
            }
        }

        void handle(List<Object> m) throws IOException {
            int pid = ((Integer) m.get(0)).intValue();
            ByteArrayOutputStream f = new ByteArrayOutputStream();
            if (auth) {
                if (pid == 201) {   // s_role_data(account) -> c_role_data(js_data)
                    putString(f, "{}".getBytes());
                    send(202, f);
                }
                return;
            }
            switch (pid) {
                case 1:     // s_connect_game -> c_connect_game_succ
                    send(8, f);
                    break;
                case 4:     // heartbeat
                    send(13, f);
                    break;
                case 200:   // s_verify_version -> c_verify_version(result=1)
                    f.write(1);
                    send(201, f);
                    break;
                case 201:   // s_verify_sdk -> c_verify_sdk_succ(ticket, uid, access_token)
                    putString(f, new byte[]{1, 2, 3, 4, 5, 6, 7, 8});
                    putString(f, "10001".getBytes());
                    putString(f, "kfp3token".getBytes());
                    send(9, f);
                    break;
                case 203:   // s_enter_game -> c_login_succ(guid, server_timestamp)
                    putU32(f, 10001L);
                    putU32(f, System.currentTimeMillis() / 1000L);
                    send(204, f);
                    break;
                default:
                    break;
            }
        }
    }
}
