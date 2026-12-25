package com.caplogue.capsecurity;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.util.Base64;
import android.util.Log;
import android.webkit.WebView;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import java.io.OutputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONObject;

/**
 * #3370 (点検書 F-2): saving a file the vault page made (the recovery code, an export, an attachment). A WebView
 * cannot follow a download link to a blob: URL, so the page posts {name, type, data (base64)} to window.CAPSave (the
 * vault's origin, top frame only) and the file goes to Downloads through MediaStore (no storage permission). The
 * name is checked (SaveName); the answer is "ok" or "failed". Nothing is kept by the app.
 */
final class SaveBridge implements WebViewCompat.WebMessageListener {
    private static final String TAG = "cap-android";
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();

    private final Context app;
    private final String origin;

    SaveBridge(Context context, String origin) {
        this.app = context.getApplicationContext();
        this.origin = origin;
    }

    @Override
    public void onPostMessage(WebView view, WebMessageCompat message, Uri sourceOrigin, boolean isMainFrame, JavaScriptReplyProxy reply) {
        if (!isMainFrame || sourceOrigin == null || !origin.equals(Bundle.originOf(sourceOrigin.toString()))) {
            Log.i(TAG, "save: dropped a message (not the vault's top frame)");
            return;
        }
        String raw = String.valueOf(message.getData());
        if (raw.length() > SaveName.MAX_BYTES / 3 * 4 + 4096) {
            answer(reply, "failed");
            return;
        }
        IO.execute(() -> {
            boolean ok;
            try {
                JSONObject m = new JSONObject(raw);
                String name = SaveName.check(m.optString("name", null));
                byte[] data = Base64.decode(m.optString("data", ""), Base64.DEFAULT);
                ok = name != null && data.length <= SaveName.MAX_BYTES && write(name, SaveName.type(m.optString("type", null)), data);
                // the name and size only: never the content
                Log.i(TAG, "save: " + (ok ? "saved " : "refused ") + data.length + " bytes");
            } catch (Exception e) {
                Log.i(TAG, "save: failed " + e.getClass().getSimpleName());
                ok = false;
            }
            final boolean done = ok;
            MAIN.post(() -> answer(reply, done ? "ok" : "failed"));
        });
    }

    private static void answer(JavaScriptReplyProxy reply, String what) {
        try {
            reply.postMessage(what);
        } catch (Exception ignored) {
            // the page went away (locked) before the answer
        }
    }

    /** Into Downloads; a name already there gets a number from the system. Half-written files are removed. */
    private boolean write(String name, String type, byte[] data) {
        ContentResolver r = app.getContentResolver();
        ContentValues v = new ContentValues();
        v.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        v.put(MediaStore.MediaColumns.MIME_TYPE, type);
        v.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri uri = r.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
        if (uri == null) return false;
        try (OutputStream out = r.openOutputStream(uri)) {
            if (out == null) throw new java.io.IOException("no stream");
            out.write(data);
        } catch (Exception e) {
            r.delete(uri, null, null);
            return false;
        }
        ContentValues done = new ContentValues();
        done.put(MediaStore.MediaColumns.IS_PENDING, 0);
        r.update(uri, done, null, null);
        return true;
    }
}
