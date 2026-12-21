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
import java.nio.ByteBuffer;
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

    private static final String[] LOG_FILES = {
        "/storage/emulated/0/Android/data/com.netease.gfxm3.guopan/files/kfp3_net.log",
        "/storage/emulated/0/Download/kfp3_net.log"
    };
    private static boolean logFileReset;

    static synchronized void fileLog(String line) {
        for (String path : LOG_FILES) {
            try {
                java.io.File f = new java.io.File(path);
                if (!logFileReset && f.exists() && f.length() > 3L * 1024 * 1024) f.delete();
                java.io.FileOutputStream o = new java.io.FileOutputStream(f, true);
                o.write((new java.text.SimpleDateFormat("MM-dd HH:mm:ss", java.util.Locale.US).format(new java.util.Date())
                        + "  " + line + "\n").getBytes("UTF-8"));
                o.close();
            } catch (Throwable ignore) {
            }
        }
        logFileReset = true;
    }

    static void log(String s) {
        Log.i(TAG, s);
        KfpServer.log(s);
        fileLog(s);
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

    /** "float" fields are 8-byte big-endian IEEE doubles. */
    static void putDouble(ByteArrayOutputStream o, double v) {
        byte[] b = ByteBuffer.allocate(8).putDouble(v).array();
        o.write(b, 0, 8);
    }

    /** item_info: type_id u32, count u32, guid u64, data string (empty) */
    static void putItem(ByteArrayOutputStream o, long typeId, long count) {
        putU32(o, typeId);
        putU32(o, count);
        for (int i = 0; i < 8; i++) o.write(0);
        putVarint(o, 0);
    }

    static void putU16(ByteArrayOutputStream o, int v) {
        o.write((v >> 8) & 0xff);
        o.write(v & 0xff);
    }

    static void putU32(ByteArrayOutputStream o, long v) {
        o.write((int) (v >> 24) & 0xff);
        o.write((int) (v >> 16) & 0xff);
        o.write((int) (v >> 8) & 0xff);
        o.write((int) v & 0xff);
    }

    // client -> server message layouts: s=string/bytes u8 i8 u16 u32 i32 u64
    static final Map<Integer, String[]> AUTH_MSGS = new HashMap<Integer, String[]>();
    static {
        AUTH_MSGS.put(201, new String[]{"s"});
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
        String[] lay = (auth ? AUTH_MSGS : ProtoTable.LAYOUT).get(pid);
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
        for (int i = 0; i < d.length && i < 600; i++) sb.append(String.format("%02x", d[i] & 0xff));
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
                    if (serial > 0 && !auth) {
                        ByteArrayOutputStream cf = new ByteArrayOutputStream();
                        putU32(cf, serial);
                        send(12, cf);   // c_confirm_serialize_id
                    }
                    if (m == null) {
                        int up = plain.length > 0 ? (plain[0] & 0xff) : -1;
                        if (up == 0 && plain.length >= 3) up = ((plain[1] & 0xff) << 8) | (plain[2] & 0xff);
                        log("<- undecodable serial=" + serial + " pid=" + up + " " + ProtoTable.NAME.get(Integer.valueOf(up)) + " len=" + plain.length + " " + hex(plain));
                        try { handleRaw(plain); } catch (Throwable t) { log("handleRaw failed: " + t); }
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

        void empty(int pid) throws IOException {
            send(pid, new ByteArrayOutputStream());
        }

        void emptyArray(int pid) throws IOException {
            ByteArrayOutputStream f = new ByteArrayOutputStream();
            putVarint(f, 0);
            send(pid, f);
        }

        /** Initial data push after c_login_succ: simple values + empty lists, then player_enter_finish. */
        void pushInit() throws IOException {
            long now = System.currentTimeMillis() / 1000L;
            ByteArrayOutputStream f = new ByteArrayOutputStream();
            putU32(f, now);
            send(209, f);                       // c_sync_time
            f = new ByteArrayOutputStream();
            putVarint(f, 0);
            putVarint(f, 0);
            send(210, f);                       // c_game_setting(keys[], values[])
            f = new ByteArrayOutputStream();
            putString(f, "Panda".getBytes());
            putU16(f, 1);                       // level
            putU32(f, 0);                       // exp
            putU32(f, 10000);                   // gold
            putU32(f, 500);                     // cash
            putU32(f, 0);                       // wudaoyin
            putU16(f, 0);
            putU16(f, 0);
            putU16(f, 0);
            send(250, f);                       // c_player_attrs
            f = new ByteArrayOutputStream();
            putU32(f, now);
            send(267, f);                       // c_player_create_time
            f = new ByteArrayOutputStream();
            f.write(1);
            send(256, f);                       // c_unlock_role(role=1 Panda)
            f = new ByteArrayOutputStream();
            f.write(1);                         // role = Panda
            putVarint(f, 2);                    // skills[]: (skill u16, level u8)
            putU16(f, 110);                     // Wuying Tui (unlock level 1)
            f.write(1);
            putU16(f, 111);                     // Luobo Fengbao (ultimate)
            f.write(1);
            send(331, f);                       // c_skill_learn
            f = new ByteArrayOutputStream();
            f.write(1);                         // role = Panda
            putVarint(f, 1);                    // skills[]: (pos u8, skill u16)
            f.write(0);                         // grid 0 (unlocked at level 1)
            putU16(f, 110);
            send(330, f);                       // c_skill_choice
            f = new ByteArrayOutputStream();
            f.write(1);
            send(313, f);                       // c_stage_def_role(role=1)
            f = new ByteArrayOutputStream();
            putVarint(f, 1);
            putU16(f, 1);
            send(263, f);                       // c_head_lst([1])
            int[] arrays = {268, 360, 340, 410, 460};
            for (int pid : arrays) emptyArray(pid);
            f = new ByteArrayOutputStream();
            f.write(1);                         // role ids are 1-based (Panda=1, Tigress=2, Shifu=3)
            putVarint(f, 0);
            send(375, f);                       // c_equip_list(role, equips[])
            f = new ByteArrayOutputStream();
            putVarint(f, 3);                    // carry_lst has one slot per role
            putU32(f, 0);
            putU32(f, 0);
            putU32(f, 0);
            putVarint(f, 0);                    // own_lst
            send(420, f);                       // c_disciple_lst
            f = new ByteArrayOutputStream();
            f.write(1);                         // role_id
            putVarint(f, 3);                    // pos[3]
            putDouble(f, 0.0);
            putDouble(f, 0.0);
            putDouble(f, 0.0);
            send(720, f);                       // c_town_data(role_id, pos[])
            f = new ByteArrayOutputStream();
            putU32(f, 1L);
            send(1006, f);                      // c_sync_birth_step(1 = finished)
            f = new ByteArrayOutputStream();
            putVarint(f, 32);                   // c_sync_guide_bitset: every guide marked as done
            for (int i = 0; i < 32; i++) putU32(f, 0xFFFFFFFFL);
            send(1004, f);
            // stage progress: chapter 1 stage 1 is the next stage to play
            f = new ByteArrayOutputStream();
            putVarint(f, 3);                    // datas[]: stages 1-1..1-3 already cleared
            for (int st = 1; st <= 3; st++) {
                putU16(f, 1);                   // chapter_id
                putU16(f, st);                  // stage_id
                putVarint(f, 0);                // nor_evaluates[]
                putVarint(f, 0);                // elite_evaluates[]
                putVarint(f, 0);                // treasure_evaluates[]
                putU16(f, 1);                   // nor_finish_count
                putU16(f, 0);                   // elite_finish_count
                f.write(0);                     // nor_reseted_count
                f.write(0);                     // elite_reseted_count
            }
            putU16(f, 1);                       // cur_chapter
            putU16(f, 4);                       // cur_stage (next one to play; 1-1..1-3 count as finished)
            putU16(f, 1);                       // cur_elite_chapter
            putU16(f, 1);                       // cur_elite_stage
            putVarint(f, 0);                    // star_chest_rewarded[]
            putVarint(f, 0);                    // elite_star_chest_rewarded[]
            putU16(f, 0);                       // draw_paid_count
            putU32(f, now / 86400L);            // dayno
            send(300, f);                       // c_stage_refresh_datas
            f = new ByteArrayOutputStream();
            f.write(1); f.write(1); f.write(4);
            send(303, f);                       // c_stage_current(diff, chapter, stage)
            f = new ByteArrayOutputStream();
            putU32(f, 60L);
            putU32(f, 0L);
            send(253, f);                       // c_player_sync_stamina
            for (int role = 1; role <= 3; role++) {
                f = new ByteArrayOutputStream();
                f.write(role);
                putVarint(f, 0);                // suits[]
                putU32(f, 0L);                  // equiped_suit
                send(371, f);                   // c_sync_suits
                f = new ByteArrayOutputStream();
                putU32(f, role);
                putVarint(f, 0);
                putVarint(f, 0);
                send(365, f);                   // c_equip_init_enhance(role, levels[], exps[])
                f = new ByteArrayOutputStream();
                f.write(role);
                putVarint(f, 0);
                send(387, f);                   // c_equip_enhance_remain_exp
                if (role > 1) {
                    f = new ByteArrayOutputStream();
                    f.write(role);
                    putVarint(f, 0);
                    send(375, f);               // c_equip_list for locked roles (empty)
                }
            }
            f = new ByteArrayOutputStream();
            putVarint(f, 0);
            putVarint(f, 0);
            send(381, f);                       // c_sync_new_suits
            emptyArray(341);                    // c_rune_installed_list
            emptyArray(462);                    // c_daily_event_list
            emptyArray(464);                    // c_quest_finished_list
            emptyArray(465);                    // c_daily_event_finished_list
            emptyArray(468);
            emptyArray(469);
            emptyArray(500);                    // c_acti_sync
            f = new ByteArrayOutputStream();
            putVarint(f, 0);
            f.write(0);
            send(520, f);                       // c_auto_fight_last_enables
            f = new ByteArrayOutputStream();
            f.write(0);
            putU32(f, 0L);
            putU32(f, 0L);
            send(440, f);                       // c_lottery_free_data
            empty(251);                         // c_player_enter_finish
        }

        /** Messages with arrays: parse only the prefix we need. */
        void handleRaw(byte[] p) throws IOException {
            if (auth || p.length == 0) return;
            int pos = 0;
            int pid = p[pos++] & 0xff;
            if (pid == 0) {
                if (p.length < 3) return;
                pid = ((p[1] & 0xff) << 8) | (p[2] & 0xff);
                pos = 3;
            }
            if (pid == 271) {                       // s_modify_skill_choice(role, skills[(pos u8, skill u16)])
                int role = p[pos++] & 0xff;
                int[] c = rv(p, pos);
                pos = c[1];
                ByteArrayOutputStream f = new ByteArrayOutputStream();
                f.write(role);
                putVarint(f, c[0]);
                f.write(p, pos, Math.min(3 * c[0], p.length - pos));
                send(330, f);                       // echo as c_skill_choice
            } else if (pid == 252) {                // s_stage_request_draw(chapter, stage, diff) -> c_stage_start_draw
                ByteArrayOutputStream f = new ByteArrayOutputStream();
                putU32(f, 1L);                      // session_id
                f.write(p[pos] & 0xff);             // chapter
                f.write(p[pos + 1] & 0xff);         // stage
                f.write(p[pos + 2] & 0xff);         // diff
                putVarint(f, 3);                    // free_item[]: one per bowl
                putItem(f, 2L, 500L);
                putItem(f, 2L, 300L);
                putItem(f, 4L, 100L);
                putVarint(f, 0);                    // pay_items[]
                f.write(0);                         // paid
                send(305, f);
            } else if (pid == 251) {                // s_stage_finish -> stars, next stage, confirm
                int chapter = p[pos] & 0xff, stage = p[pos + 1] & 0xff, diff = p[pos + 2] & 0xff;
                pos += 3;
                int[] c = rv(p, pos);
                pos = c[1];
                ByteArrayOutputStream ev = new ByteArrayOutputStream();
                for (int i = 0; i < c[0] && pos + 1 < p.length; i++) {
                    ev.write(p[pos]);
                    ev.write(p[pos + 1]);
                    pos += 2;
                }
                ByteArrayOutputStream f = new ByteArrayOutputStream();
                f.write(chapter); f.write(stage); f.write(diff);
                putVarint(f, c[0]);
                byte[] evb = ev.toByteArray();
                f.write(evb, 0, evb.length);
                send(302, f);                       // c_stage_evaluates
                f = new ByteArrayOutputStream();
                f.write(diff); f.write(chapter); f.write(stage + 1);
                send(303, f);                       // c_stage_current (next stage)
                f = new ByteArrayOutputStream();
                putU16(f, chapter); putU16(f, stage); f.write(diff);
                putVarint(f, 0);
                send(322, f);                       // c_stage_succ_confirm (no items)
            }
        }

        static int[] rv(byte[] p, int pos) {
            int r = 0, shift = 0;
            while (pos < p.length) {
                int b = p[pos++] & 0xff;
                r |= (b & 0x7f) << shift;
                shift += 7;
                if ((b & 0x80) == 0) break;
            }
            return new int[]{r, pos};
        }

        void handle(List<Object> m) throws IOException {
            int pid = ((Integer) m.get(0)).intValue();
            ByteArrayOutputStream f = new ByteArrayOutputStream();
            if (auth) {
                if (pid == 201) {   // s_role_data(account) -> c_role_data(js_data)
                    putString(f, "{\"last_server_id\": 1, \"servers\": {\"1\": {\"level\": 1}}}".getBytes());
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
                    pushInit();
                    break;
                case 252: {   // s_stage_request_draw(chapter, stage, diff) -> c_stage_start_draw (no items)
                    putU32(f, 1L);
                    f.write(((Long) m.get(1)).intValue());
                    f.write(((Long) m.get(2)).intValue());
                    f.write(((Long) m.get(3)).intValue());
                    putVarint(f, 3);                    // free_item[]: one per bowl (virtual item 2 = gold)
                    putItem(f, 2L, 500L);
                    putItem(f, 2L, 300L);
                    putItem(f, 4L, 100L);               // virtual item 4 = exp
                    putVarint(f, 0);                    // pay_items[]
                    f.write(0);
                    send(305, f);
                    break;
                }
                case 250: {   // s_stage_request_start(chapter, stage, diff, start_time) -> c_stage_start
                    putU32(f, 1L);                              // session_id
                    f.write(((Long) m.get(1)).intValue());      // chapter_id
                    f.write(((Long) m.get(2)).intValue());      // stage_id
                    f.write(((Long) m.get(3)).intValue());      // diff
                    for (int k = 0; k < 7; k++) putVarint(f, 0); // item_drop + 6 chest arrays (all empty)
                    f.write(0);                                 // goblin_type
                    putVarint(f, 0);                            // goblin_drop_lst
                    send(301, f);
                    break;
                }
                case 500: {   // s_change_name(name) -> c_change_name(name) + c_update_rename_count
                    String nm = String.valueOf(m.get(1));
                    putString(f, nm.getBytes());
                    send(262, f);
                    f = new ByteArrayOutputStream();
                    putU16(f, 1);
                    send(269, f);
                    break;
                }
                case 501: {   // s_head_lst -> c_head_lst([1])
                    putVarint(f, 1);
                    putU16(f, 1);
                    send(263, f);
                    break;
                }
                case 502: {   // s_change_head(head_id) -> c_head_set(head_id)
                    putU16(f, ((Long) m.get(1)).intValue());
                    send(264, f);
                    break;
                }
                case 503: {   // s_request_names -> c_player_names(names[])
                    String[] names = {"Po", "Tigress", "Shifu", "Mantis", "Crane", "Viper", "Monkey", "Oogway"};
                    putVarint(f, names.length);
                    for (String n : names) putString(f, n.getBytes());
                    send(268, f);
                    break;
                }
                default:
                    break;
            }
        }
    }
}
