package com.caplogue.capsecurity;

import android.util.Log;
import com.google.firebase.messaging.FirebaseMessagingService;
import com.google.firebase.messaging.RemoteMessage;

/**
 * #3646: FCM's delivery of a computer's approval request while the app is closed. The message holds one data field
 * `p`, the payload encrypted to this install (Push.decrypt); FCM never sees the text. Shown only when the owner
 * turned notifications on (an old token after turning off gets nothing shown).
 */
public final class CapMessagingService extends FirebaseMessagingService {
    private static final String TAG = "cap-android";

    @Override
    public void onMessageReceived(RemoteMessage m) {
        if (!Push.on(this)) return;
        String p = m.getData().get("p");
        if (p == null || p.length() > 4096) return;
        try {
            Push.show(this, Push.decrypt(this, PushCrypto.unb64u(p)));
        } catch (Exception e) {
            Log.w(TAG, "push: could not open a message");
        }
    }

    /** A new token reaches the server the next time the vault page is opened (approvalpush.ts saves it again). */
    @Override
    public void onNewToken(String token) {}
}
