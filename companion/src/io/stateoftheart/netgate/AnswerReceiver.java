/* SPDX-License-Identifier: GPL-2.0 */
package io.stateoftheart.netgate;

import android.app.NotificationManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.List;

/**
 * Button -> netgated: an empty file files/answers/KEY.DECISION. The directory
 * is private to this app, so nobody but it and root can put an answer there;
 * netgated watches it with inotify (IN_CLOSE_WRITE) and deletes what it read.
 */
public final class AnswerReceiver extends BroadcastReceiver {
    static final String DETAILS = "details";
    static final String REJECT = "reject";
    static final String ALLOW = "allow";

    /** keys become file names */
    static boolean validKey(String key) {
        return key != null && key.matches("[A-Za-z0-9_-]{1,64}");
    }

    @Override
    public void onReceive(Context c, Intent in) {
        Uri u = in.getData();
        List<String> p = u == null ? List.of() : u.getPathSegments();
        String pkg = in.getStringExtra("pkg");
        if (p.size() != 2 || pkg == null || !validKey(p.get(0)))
            return;
        String decision = p.get(1);
        File dir = new File(c.getFilesDir(), "answers");
        dir.mkdirs();
        File f = new File(dir, p.get(0) + "." + decision);
        try (FileOutputStream o = new FileOutputStream(f)) {
            o.flush();
        } catch (IOException e) {
            Log.e("NetGate", "answer not written", e);
            return; // keep the notification: the user can press again
        }
        // Details leaves the question open; netgated cancels it once answered
        if (!DETAILS.equals(decision))
            c.getSystemService(NotificationManager.class)
                    .cancel(pkg, NetGateProvider.NOTIFICATION_ID);
    }
}
