/* SPDX-License-Identifier: GPL-2.0 */
package io.stateoftheart.netgate;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.Bundle;

/**
 * netgated (root) -> notifications.
 *
 *   content call --uri content://io.stateoftheart.netgate --method show \
 *     --arg PACKAGE --extra key:s:K --extra hosts:s:a,b,c \
 *     [--extra total:i:N] [--extra ttl:i:SEC]
 *       (a colon inside a value, as in IPv6, must be written \\: )
 *   ... --method cancel --arg PACKAGE
 *   ... --method status --arg on|monitor|fault|off ...   (see StatusCard)
 *
 * A provider and not a broadcast receiver on purpose: MagicOS drops every
 * broadcast that would start an app it has not been told to auto-start
 * ("iaware pevent send broadcast"), whoever sends it, while a provider asked
 * for by a system uid is let through. It also answers at once: the Bundle's
 * `code` is 1 shown, 2 cancelled, 3 notifications are off, 4 bad request.
 *
 * One notification per app. `key` names exactly the set of addresses this
 * notification lists and counts (`total`): when the set grows the daemon sends
 * a new key, so an answer never covers an address added after it was drawn.
 * When the set does not fit, Reject and Allow are left out: Details leads to
 * the WebUI, which lists everything and asks there.
 */
public final class NetGateProvider extends ContentProvider {
    static final int SHOWN = 1, CANCELLED = 2, OFF = 3, BAD = 4;
    static final int NOTIFICATION_ID = 1;
    private static final String PERMISSION = "io.stateoftheart.netgate.permission.PROMPT";
    private static final String CHANNEL = "prompts";
    private static final int MAX_LINES = 8;      // of an expanded notification
    private static final int LINE_CHARS = 36;    // at font scale 1, wide letters
    private static final int DEFAULT_TTL_S = 600;

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        Context c = getContext();
        // the framework leaves call() to the provider; root passes any check
        c.enforceCallingPermission(PERMISSION, "netgated only");
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        Bundle in = extras == null ? Bundle.EMPTY : extras;
        Bundle out = new Bundle();
        out.putInt("code", arg == null || arg.isEmpty() ? BAD
                : "show".equals(method) ? show(c, nm, arg, in)
                : "cancel".equals(method) ? cancel(nm, arg)
                : "status".equals(method) ? StatusCard.update(c, nm, arg, in)
                : BAD);
        return out;
    }

    private static int cancel(NotificationManager nm, String pkg) {
        nm.cancel(pkg, NOTIFICATION_ID);
        return CANCELLED;
    }

    private static int show(Context c, NotificationManager nm, String pkg, Bundle in) {
        String key = in.getString("key"), list = in.getString("hosts", "");
        if (!AnswerReceiver.validKey(key) || list.isEmpty())
            return BAD;
        String[] hosts = list.split(",");
        if (!channel(c, nm, CHANNEL, R.string.channel, R.string.channel_desc,
                NotificationManager.IMPORTANCE_HIGH))
            return OFF;
        int total = Math.max(in.getInt("total", 0), hosts.length);
        nm.notify(pkg, NOTIFICATION_ID,
                build(c, pkg, key, hosts, total, in.getInt("ttl", DEFAULT_TTL_S)));
        return SHOWN;
    }

    /** false = the user switched the channel or all notifications off */
    static boolean channel(Context c, NotificationManager nm, String id,
            int name, int desc, int importance) {
        NotificationChannel ch = new NotificationChannel(id, c.getString(name), importance);
        ch.setDescription(c.getString(desc));
        nm.createNotificationChannel(ch);
        return nm.areNotificationsEnabled() && nm.getNotificationChannel(id)
                .getImportance() != NotificationManager.IMPORTANCE_NONE;
    }

    /** every address of the set is readable in the expanded notification */
    private static boolean fits(Context c, String[] hosts, int total) {
        if (total > hosts.length)
            return false;
        float scale = Math.max(1f, c.getResources().getConfiguration().fontScale);
        int chars = Math.max(10, (int) (LINE_CHARS / scale)), lines = 0;
        for (String h : hosts)
            lines += (h.length() + chars - 1) / chars;
        return lines <= MAX_LINES;
    }

    private static Notification build(Context c, String pkg, String key,
            String[] hosts, int total, int ttl) {
        String label = pkg;
        Icon icon = null;
        try {
            PackageManager pm = c.getPackageManager();
            var info = pm.getApplicationInfo(pkg, 0);
            label = info.loadLabel(pm).toString();
            icon = icon(c, info.loadIcon(pm));
        } catch (PackageManager.NameNotFoundException e) {
            // "system" and other uids without a package: the raw name will do
        }

        String line = total == 1 ? hosts[0] : c.getResources().getQuantityString(
                R.plurals.more, total - 1, hosts[0], total - 1);
        boolean fits = fits(c, hosts, total);
        StringBuilder all = new StringBuilder();
        int shown = fits ? hosts.length : Math.min(hosts.length, MAX_LINES / 2);
        for (int i = 0; i < shown; i++)
            all.append(i == 0 ? "" : "\n").append(hosts[i]);
        if (total > shown)
            all.append('\n').append(c.getResources().getQuantityString(
                    R.plurals.not_shown, total - shown, total - shown));
        if (!fits)
            all.append('\n').append(c.getString(R.string.see_details));
        if (!label.equals(pkg)) // two apps may share a name
            all.append("\n(").append(pkg).append(')');

        Notification.Builder b = new Notification.Builder(c, CHANNEL)
                .setSmallIcon(R.drawable.ic_prompt)
                .setLargeIcon(icon)
                .setColor(0xff3dd68c)
                .setContentTitle(c.getString(R.string.title, label))
                .setContentText(line)
                .setStyle(new Notification.BigTextStyle().bigText(all))
                .setOnlyAlertOnce(true)
                .setTimeoutAfter(ttl * 1000L)
                .setContentIntent(answer(c, pkg, key, AnswerReceiver.DETAILS))
                .addAction(action(c, R.string.details, pkg, key, AnswerReceiver.DETAILS));
        if (fits)
            b.addAction(action(c, R.string.reject, pkg, key, AnswerReceiver.REJECT))
                    .addAction(action(c, R.string.allow, pkg, key, AnswerReceiver.ALLOW));
        return b.build();
    }

    private static Notification.Action action(Context c, int text, String pkg,
            String key, String decision) {
        return new Notification.Action.Builder(null, c.getString(text),
                answer(c, pkg, key, decision))
                .setAuthenticationRequired(true) // not from a locked screen
                .build();
    }

    static PendingIntent answer(Context c, String pkg, String key,
            String decision) {
        Intent i = new Intent(c, AnswerReceiver.class)
                .setData(new Uri.Builder().scheme("netgate").authority("answer")
                        .appendPath(key).appendPath(decision).build())
                .putExtra("pkg", pkg)
                .addFlags(Intent.FLAG_RECEIVER_FOREGROUND);
        return PendingIntent.getBroadcast(c, 0, i, PendingIntent.FLAG_IMMUTABLE);
    }

    private static Icon icon(Context c, Drawable d) {
        int px = c.getResources().getDimensionPixelSize(
                android.R.dimen.notification_large_icon_width);
        Bitmap b = Bitmap.createBitmap(px, px, Bitmap.Config.ARGB_8888);
        d.setBounds(0, 0, px, px);
        d.draw(new Canvas(b));
        return Icon.createWithBitmap(b);
    }

    // no tables here
    @Override public boolean onCreate() { return true; }
    @Override public String getType(Uri u) { return null; }
    @Override public Cursor query(Uri u, String[] p, String q, String[] a, String o) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { return null; }
    @Override public int delete(Uri u, String q, String[] a) { return 0; }
    @Override public int update(Uri u, ContentValues v, String q, String[] a) { return 0; }
}
