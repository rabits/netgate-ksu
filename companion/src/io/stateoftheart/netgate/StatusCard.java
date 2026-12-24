/* SPDX-License-Identifier: GPL-2.0 */
package io.stateoftheart.netgate;

import android.app.Notification;
import android.app.NotificationManager;
import android.content.Context;
import android.os.Bundle;
import android.text.format.Formatter;

import java.text.NumberFormat;

/**
 * The permanent card: NetGate is up and this is what it did.
 *
 *   --method status --arg on|monitor|fault|off --extra rules:i:N
 *     --extra allowed:l:N --extra blocked:l:N --extra rx:l:BYTES
 *     --extra tx:l:BYTES --extra since:l:EPOCH_MS [--extra ttl:i:SEC]
 *
 * It must never claim protection that is gone: every update is only good for
 * `ttl` seconds, a daemon that died stops renewing it and the system takes
 * the card away. No service behind it, so nothing runs between updates.
 * A tap answers "status.details": netgated opens the WebUI.
 */
final class StatusCard {
    private static final String CHANNEL = "status";
    private static final String TAG = "status";
    private static final int DEFAULT_TTL_S = 180;

    static int update(Context c, NotificationManager nm, String state, Bundle in) {
        int title, color;
        if ("off".equals(state)) {
            nm.cancel(TAG, NetGateProvider.NOTIFICATION_ID);
            return NetGateProvider.CANCELLED;
        } else if ("on".equals(state)) {
            title = R.string.status_on;
            color = 0xff3dd68c;
        } else if ("monitor".equals(state)) {
            title = R.string.status_monitor;
            color = 0xffe0a030;
        } else if ("fault".equals(state)) {
            title = R.string.status_fault;
            color = 0xffe05252;
        } else {
            return NetGateProvider.BAD;
        }
        if (!NetGateProvider.channel(c, nm, CHANNEL, R.string.status_channel,
                R.string.status_channel_desc, NotificationManager.IMPORTANCE_LOW))
            return NetGateProvider.OFF;

        NumberFormat nf = NumberFormat.getIntegerInstance();
        int rules = in.getInt("rules", 0);
        String nRules = c.getResources().getQuantityString(R.plurals.rules, rules, rules);
        String allowed = nf.format(in.getLong("allowed", 0));
        String blocked = nf.format(in.getLong("blocked", 0));
        String rx = Formatter.formatShortFileSize(c, in.getLong("rx", 0));
        String tx = Formatter.formatShortFileSize(c, in.getLong("tx", 0));
        boolean watch = title == R.string.status_monitor;
        long since = in.getLong("since", 0), now = System.currentTimeMillis();
        // Android 16 silently drops a notification dated over two weeks ago
        boolean dated = since > 0 && now - since < 7 * 86400_000L;

        nm.notify(TAG, NetGateProvider.NOTIFICATION_ID, new Notification.Builder(c, CHANNEL)
                .setSmallIcon(R.drawable.ic_prompt)
                .setColor(color)
                .setContentTitle(c.getString(title))
                .setContentText(c.getString(
                        watch ? R.string.status_line_monitor : R.string.status_line, blocked, allowed, nRules))
                .setStyle(new Notification.BigTextStyle().bigText(
                        c.getString(
                                watch ? R.string.status_text_monitor : R.string.status_text,
                                nRules, allowed, blocked, rx, tx)))
                .setWhen(dated ? since : now)
                .setShowWhen(dated)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setTimeoutAfter(in.getInt("ttl", DEFAULT_TTL_S) * 1000L)
                .setContentIntent(NetGateProvider.answer(c, TAG, TAG, AnswerReceiver.DETAILS))
                .build());
        return NetGateProvider.SHOWN;
    }
}
