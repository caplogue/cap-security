package com.caplogue.capsecurity;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import android.util.Log;
import android.webkit.WebView;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import org.json.JSONObject;

/**
 * Copying a secret from the vault (MASVS-STORAGE-2, #1512).
 * The page posts {copy: text} to window.CAPClip (the vault's origin, top frame only). The clip is marked sensitive,
 * so Android 13+ does not show it in the copy preview and keyboards do not suggest it, and it is cleared after
 * CLEAR_MS by a timer that belongs to the process, not to the page: the lock (a reload) and going to the background
 * no longer cancel it. The clear leaves alone anything it can see was copied after ours (in the background it cannot
 * see, and clears).
 */
final class ClipBridge implements WebViewCompat.WebMessageListener {
    private static final String TAG = "cap-android";
    /** apps/web/src/config.ts CLIPBOARD_CLEAR_MS */
    static final long CLEAR_MS = 30_000;
    private static final String LABEL = "CAP SECURITY";
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static Runnable pending;
    private static long copiedAt;

    private final Context app;
    private final String origin;

    ClipBridge(Context context, String origin) {
        this.app = context.getApplicationContext();
        this.origin = origin;
    }

    @Override
    public void onPostMessage(WebView view, WebMessageCompat message, Uri sourceOrigin, boolean isMainFrame, JavaScriptReplyProxy reply) {
        if (!isMainFrame || sourceOrigin == null || !origin.equals(Bundle.originOf(sourceOrigin.toString()))) {
            Log.i(TAG, "clip: dropped a message (not the vault's top frame)");
            return;
        }
        boolean ok;
        try {
            ok = copy(new JSONObject(String.valueOf(message.getData())).optString("copy"));
        } catch (Exception e) {
            ok = false;
        }
        try {
            reply.postMessage(ok ? "ok" : "failed");
        } catch (Exception ignored) {
            // the page went away (locked) before the answer
        }
    }

    private boolean copy(String text) {
        if (text == null || text.isEmpty()) return false;
        ClipboardManager cm = (ClipboardManager) app.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) return false;
        ClipData clip = ClipData.newPlainText(LABEL, text);
        PersistableBundle extras = new PersistableBundle();
        // ClipDescription.EXTRA_IS_SENSITIVE (Android 13); the same key is read by keyboards on older versions
        extras.putBoolean(Build.VERSION.SDK_INT >= 33 ? ClipDescription.EXTRA_IS_SENSITIVE : "android.content.extra.IS_SENSITIVE", true);
        clip.getDescription().setExtras(extras);
        cm.setPrimaryClip(clip);
        copiedAt = SystemClock.elapsedRealtime();
        final long mine = copiedAt;
        if (pending != null) MAIN.removeCallbacks(pending);
        pending = () -> clear(cm, mine);
        MAIN.postDelayed(pending, CLEAR_MS);
        Log.i(TAG, "clip: copied (sensitive, cleared in " + CLEAR_MS / 1000 + "s)");
        return true;
    }

    /**
     * Clears the clip unless it is known to be someone else's: a later copy from the vault has its own timer, and a
     * clip we can read under another label is left alone. When the app is not in focus (the screen locked, another
     * app in front) Android 10+ refuses to let it read the clipboard (getPrimaryClipDescription is null) but still
     * lets it clear it: then it clears, so a locked phone does not keep the password (#1720).
     */
    private static void clear(ClipboardManager cm, long mine) {
        pending = null;
        if (mine != copiedAt) return;
        ClipDescription d = cm.getPrimaryClipDescription();
        if (d != null && !LABEL.contentEquals(d.getLabel() == null ? "" : d.getLabel())) return;
        if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip();
        else cm.setPrimaryClip(ClipData.newPlainText("", ""));
        Log.i(TAG, "clip: cleared");
    }
}
