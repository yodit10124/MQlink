package com.uty.warpmasque;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import org.json.JSONObject;

import java.io.File;

import mqlinkcore.Mqlinkcore;

/**
 * Android VPN front-end for the Go MASQUE core. This service only builds
 * the TUN interface and hands its file descriptor to the core, which does
 * registration-independent tunnel work: mTLS, HTTP/2 CONNECT-IP, capsule
 * framing, packet forwarding and reconnects.
 *
 * The app itself is excluded from the VPN (addDisallowedApplication) so
 * the core's own connection to the MASQUE endpoint never loops back into
 * the tunnel.
 */
public class MQlinkVpnService extends VpnService {
    static final String PREFS = "settings";
    static final String KEY_TRANSPORT = "transport";
    static final String KEY_IP_VERSION = "ip_version";
    static final String ACTION_START = "com.uty.warpmasque.START";
    static final String ACTION_STOP = "com.uty.warpmasque.STOP";
    private static final String CHANNEL_ID = "warp_vpn";
    private static final int NOTIFICATION_ID = 1;

    static File configFile(android.content.Context context) {
        return new File(context.getFilesDir(), "config.json");
    }

    @Override
    public void onCreate() {
        super.onCreate();
        Mqlinkcore.setLogger(AppLog::add);
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL_ID, "WARP MASQUE VPN", NotificationManager.IMPORTANCE_LOW));
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopTunnel();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }
        startForeground(NOTIFICATION_ID, buildNotification("连接中…"));
        new Thread(this::startTunnel, "warp-start").start();
        return START_NOT_STICKY;
    }

    private synchronized void startTunnel() {
        if (Mqlinkcore.isRunning()) {
            updateNotification("已连接");
            return;
        }
        File config = configFile(this);
        if (!config.exists()) {
            AppLog.add("还没有注册账号，先点「直接注册」");
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return;
        }
        try {
            JSONObject summary = new JSONObject(Mqlinkcore.summary(config.getAbsolutePath()));
            String ipv4 = summary.optString("ipv4");
            String ipv6 = summary.optString("ipv6");

            Builder builder = new Builder()
                    .setSession("WARP MASQUE")
                    .setMtu(1280)
                    .addAddress(ipv4, 32)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("1.1.1.1")
                    .setBlocking(true);
            if (ipv6 != null && !ipv6.isEmpty()) {
                builder.addAddress(ipv6, 128)
                        .addRoute("::", 0)
                        .addDnsServer("2606:4700:4700::1111");
            }
            try {
                // keep our own MASQUE connection out of the tunnel
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {
            }
            ParcelFileDescriptor pfd = builder.establish();
            if (pfd == null) {
                AppLog.add("建立 VPN 接口失败（权限被收回？）");
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
                return;
            }
            int fd = pfd.detachFd();
            android.content.SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
            String transport = prefs.getString(KEY_TRANSPORT, "h2");
            int ipVersion = prefs.getInt(KEY_IP_VERSION, 4);
            AppLog.add("VPN 接口已建立，正在连接 MASQUE 端点（"
                    + ("h3".equals(transport) ? "HTTP/3" : "HTTP/2")
                    + " · IPv" + ipVersion + "）…");
            // blocks until the first connection is up; takes ownership of fd
            Mqlinkcore.startTunnel(config.getAbsolutePath(), fd, transport, ipVersion);
            AppLog.add("已连接，流量走 WARP MASQUE");
            updateNotification("已连接 · " + ipv4);
        } catch (Exception e) {
            AppLog.add("连接失败：" + e.getMessage());
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
    }

    private synchronized void stopTunnel() {
        if (Mqlinkcore.isRunning()) {
            Mqlinkcore.stopTunnel();
            AppLog.add("已断开");
        }
    }

    @Override
    public void onRevoke() {
        AppLog.add("VPN 权限被系统收回");
        stopTunnel();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        super.onDestroy();
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            flags |= PendingIntent.FLAG_IMMUTABLE;
        }
        PendingIntent pending = PendingIntent.getActivity(this, 0, open, flags);
        return new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("WARP MASQUE")
                .setContentText(text)
                .setSmallIcon(R.drawable.ic_stat_vpn)
                .setContentIntent(pending)
                .setOngoing(true)
                .build();
    }

    private void updateNotification(String text) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification(text));
        }
    }
}
