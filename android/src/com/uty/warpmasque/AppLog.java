package com.uty.warpmasque;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Locale;

/** Small in-memory log shared by the activity and the VPN service. */
final class AppLog {
    private static final int MAX_LINES = 200;
    private static final ArrayDeque<String> LINES = new ArrayDeque<>();

    private AppLog() {
    }

    static synchronized void add(String message) {
        String time = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        LINES.addLast(time + "  " + message);
        while (LINES.size() > MAX_LINES) {
            LINES.removeFirst();
        }
    }

    static synchronized String text() {
        StringBuilder sb = new StringBuilder();
        for (String line : LINES) {
            sb.append(line).append('\n');
        }
        return sb.toString();
    }
}
