package com.caplogue.capsecurity;

import android.app.Activity;
import android.app.AlertDialog;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.Log;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.webkit.WebView;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import com.yubico.yubikit.android.YubiKitManager;
import com.yubico.yubikit.android.transport.nfc.NfcConfiguration;
import com.yubico.yubikit.android.transport.nfc.NfcYubiKeyDevice;
import com.yubico.yubikit.android.transport.usb.UsbConfiguration;
import com.yubico.yubikit.android.transport.usb.UsbYubiKeyDevice;
import com.yubico.yubikit.core.YubiKeyDevice;
import com.yubico.yubikit.core.fido.CtapException;
import com.yubico.yubikit.core.fido.FidoConnection;
import com.yubico.yubikit.core.smartcard.SmartCardConnection;
import com.yubico.yubikit.core.util.Pair;
import com.yubico.yubikit.fido.client.AuthInvalidClientError;
import com.yubico.yubikit.fido.client.Ctap2Client;
import com.yubico.yubikit.fido.client.PinRequiredClientError;
import com.yubico.yubikit.fido.client.clientdata.ClientDataProvider;
import com.yubico.yubikit.fido.client.extensions.Extension;
import com.yubico.yubikit.fido.ctap.ClientPin;
import com.yubico.yubikit.fido.ctap.Ctap2Session;
import com.yubico.yubikit.fido.ctap.PinUvAuthProtocol;
import com.yubico.yubikit.fido.webauthn.AuthenticatorAssertionResponse;
import com.yubico.yubikit.fido.webauthn.AuthenticatorAttestationResponse;
import com.yubico.yubikit.fido.webauthn.AuthenticatorData;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredential;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialCreationOptions;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialRequestOptions;
import com.yubico.yubikit.fido.webauthn.SerializationType;
import java.io.Closeable;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * #1659: a YubiKey (NFC or USB-C) opens the vault inside the app, the same key the owner registered on a computer.
 *
 * Inside the WebView the page cannot get the PRF output from a security key reliably, so the page asks the app
 * through window.CAPYubiKey (a WebMessageListener, the vault's origin and top frame only, like StoreBridge and
 * DeviceKeyBridge), and the app talks to the key itself with Yubico's library (CTAP2):
 *   {id, op: "get", options: {challenge, rpId, timeout, userVerification, allowCredentials: [{id}]}, salts: {credId: salt}}
 *   {id, op: "create", options: <the server's registration options>}
 *   answered {id, ok, credential (the page's toJSON shape), prf (base64url or absent), enabled?, error?}
 *   {op: "unlocked", on, minutes}: the vault was opened with the key (keypull.ts); no answer
 * The clientDataJSON names the vault's own origin, so the server's check (passkeys.ts expectedOrigin) passes as in
 * a browser, and the PRF salt is turned into the hmac-secret salt the way a browser does it (Ctap.prfSalt): a key
 * registered in a browser opens the vault here with the same PRF output, nothing is registered again.
 *
 * The app asks for the key's PIN on its own screen (user verification; a YubiKey has no fingerprint), then the
 * owner taps the key on the back of the phone or plugs it in. When the vault was opened over USB, pulling the key
 * out locks it (the USB device closing); over NFC there is nothing to pull, so it locks `minutes` after opening
 * (5, 15 or 60 in the vault's settings, 15 by default) and tapping the key again opens it. The screen turning off
 * and the app leaving the screen still lock it as before (MainActivity).
 *
 * After a key was used over NFC the app keeps the NFC reader until the key is lifted (#3260). Let go at once, Android
 * finds the key still lying on the phone, opens the web address stored in it, and the app behind the browser locks.
 *
 * #3262: when the page asks with userVerification "discouraged" (this device already holds its half of the vault
 * key, "security key PIN not required"), there is no PIN field: a tap or a touch is enough. No PIN goes to the key,
 * the hmac-secret extension is not used and no PRF output goes to the page. A key that insists on its PIN ends the
 * request, and the page asks again the usual way (with the PIN).
 *
 * The debug build started by the test with cap.test.fakekey uses FakeKey instead of a real key (test/android.mjs).
 */
final class YubiKeyBridge implements WebViewCompat.WebMessageListener {
    private static final String TAG = "cap-yubikey";
    static final int DEFAULT_MINUTES = 15;
    /** The NFC reader is given back at the latest this long after the key was used, lifted or not (#3260). */
    private static final long HOLD_MAX_MS = 60_000;
    /** A key moving on the phone drops out for a moment: only this long after it went it counts as lifted. */
    private static final long LIFT_MS = 1500;
    /** Test builds: how long the fake key stays on the phone. */
    private static final long FAKE_LIES_MS = 3000;

    private final Activity activity;
    private final String origin;
    private final String rpId;
    private final Consumer<String> lock;
    /** Test builds only (FakeKey); null in every real start. */
    private final FakeKey fake;
    /** Test builds only: seconds instead of minutes for the NFC time limit (0 = minutes). */
    private final int testSeconds;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private YubiKitManager kit;

    /** The request the dialog is open for (one at a time). */
    private Pending pending;
    private AlertDialog dialog;
    private TextView dialogText;
    private EditText pinField;
    /** A key plugged in while the dialog is open, waiting for the PIN. */
    private UsbYubiKeyDevice usbWaiting;

    /** How the last key that opened the vault was reached ("usb", "nfc"), and the USB device itself. */
    private String lastTransport;
    private UsbYubiKeyDevice lastUsb;
    private UsbYubiKeyDevice armedUsb;
    private boolean usbDiscovery;
    /** The key the NFC reader met last, and whether the reader is kept on only until that key is lifted. */
    private NfcYubiKeyDevice nfcSeen;
    private boolean fakeLies;
    private boolean holding;
    /** Goes up with every hold: a late answer about an earlier key ends nothing. */
    private int holdNo;
    private final Runnable holdOver = () -> endHold("the time limit");
    private final Runnable timeUp = () -> fire("security key time limit");

    YubiKeyBridge(Activity activity, String origin, Consumer<String> lock, FakeKey fake, int testSeconds) {
        this.activity = activity;
        this.origin = origin;
        this.rpId = Uri.parse(origin).getHost();
        this.lock = lock;
        this.fake = fake;
        this.testSeconds = testSeconds;
    }

    private static final class Pending {
        JavaScriptReplyProxy reply;
        String id;
        boolean create;
        /** #3262: a touch without the PIN (and without PRF). */
        boolean pinless;
        JSONObject options;
        Map<String, String> salts = new HashMap<>();
        boolean busy;
    }

    @Override
    public void onPostMessage(WebView view, WebMessageCompat message, Uri sourceOrigin, boolean isMainFrame, JavaScriptReplyProxy reply) {
        if (!isMainFrame || sourceOrigin == null || !origin.equals(Bundle.originOf(sourceOrigin.toString()))) {
            Log.i(TAG, "yubikey: dropped a message from " + sourceOrigin + (isMainFrame ? "" : " (not the top frame)"));
            return;
        }
        String id = "";
        try {
            JSONObject m = new JSONObject(String.valueOf(message.getData()));
            id = m.optString("id");
            String op = m.optString("op");
            if (op.equals("unlocked")) {
                unlocked(m.optBoolean("on"), m.optInt("minutes", DEFAULT_MINUTES));
                return;
            }
            if (!op.equals("get") && !op.equals("create")) throw new IllegalArgumentException("op");
            if (pending != null) {
                answerError(reply, id, "The security key is already being used.");
                return;
            }
            Pending p = new Pending();
            p.reply = reply;
            p.id = id;
            p.create = op.equals("create");
            p.options = m.getJSONObject("options");
            p.pinless = !p.create && "discouraged".equals(p.options.optString("userVerification"));
            // the challenge must be the server's (base64url); the rp the vault's own host
            Ctap.clientDataJson(p.create ? "webauthn.create" : "webauthn.get", p.options.getString("challenge"), origin);
            String rp = p.create ? p.options.getJSONObject("rp").optString("id", rpId) : p.options.optString("rpId", rpId);
            if (!rpId.equals(rp)) throw new IllegalArgumentException("rp");
            JSONObject s = m.optJSONObject("salts");
            if (s != null && !p.pinless) {
                for (Iterator<String> k = s.keys(); k.hasNext(); ) {
                    String key = k.next();
                    p.salts.put(key, s.getString(key));
                }
            }
            pending = p;
            showDialog();
        } catch (Exception e) {
            Log.w(TAG, "yubikey: bad request " + e);
            answerError(reply, id, "bad request");
        }
    }

    // ---------- the dialog: the PIN, then tap or plug in the key ----------

    private void showDialog() {
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(64, 32, 64, 0);
        dialogText = new TextView(activity);
        dialogText.setTextSize(16);
        boolean pinless = pending != null && pending.pinless;
        dialogText.setText(pinless ? R.string.key_tap : R.string.key_prompt);
        dialogText.setContentDescription("cap-key-text");
        pinField = new EditText(activity);
        // single line first: setSingleLine() after setInputType() swaps the password masking for the
        // single-line transformation and the PIN shows in clear (#1802 found it on the emulator)
        pinField.setSingleLine(true);
        pinField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        pinField.setHint(R.string.key_pin);
        pinField.setContentDescription("cap-key-pin");
        box.addView(dialogText);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = 32;
        if (!pinless) box.addView(pinField, lp);
        AlertDialog.Builder b = new AlertDialog.Builder(activity)
            .setTitle(R.string.key_title)
            .setView(box)
            .setNegativeButton(R.string.key_cancel, (d, w) -> cancel())
            .setOnCancelListener(d -> cancel());
        // #4514: without the PIN there is nothing to confirm: the key is read as soon as it is there, and a
        // "Continue" that only repeated the text is gone (test builds keep it: it is the fake key's touch)
        boolean button = !pinless || fake != null;
        if (button) b.setPositiveButton(R.string.key_use, null);
        dialog = b.create();
        dialog.setCanceledOnTouchOutside(false);
        dialog.show();
        // MASVS-PLATFORM-3: no taps through another app's window
        dialog.getWindow().getDecorView().setFilterTouchesWhenObscured(true);
        if (button) {
            View use = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            use.setContentDescription("cap-key-use");
            use.setOnClickListener(v -> {
                if (fake != null) runFake();
                else if (usbWaiting != null) start(usbWaiting, "usb");
                // #4514: the key was held to the phone before the PIN was typed and still lies there
                else if (nfcSeen != null && !pin().isEmpty()) start(nfcSeen, "nfc");
                else say(pin().isEmpty() ? R.string.key_pin_first : R.string.key_tap);
            });
        }
        if (fake == null) startDiscovery();
    }

    private void say(int text) {
        if (dialogText != null) dialogText.setText(text);
    }

    private void say(String text) {
        if (dialogText != null) dialogText.setText(text);
    }

    private String pin() {
        return pinField == null ? "" : pinField.getText().toString();
    }

    private void cancel() {
        Pending p = pending;
        closeDialog();
        if (p != null) answerError(p.reply, p.id, "No security key was used.");
    }

    private void closeDialog() {
        pending = null;
        usbWaiting = null;
        if (dialog != null) {
            dialog.setOnCancelListener(null);
            dialog.dismiss();
        }
        dialog = null;
        dialogText = null;
        if (pinField != null) pinField.setText("");
        pinField = null;
        releaseNfc();
        if (armedUsb == null) stopUsb();
    }

    // ---------- finding the key ----------

    private YubiKitManager kit() {
        if (kit == null) kit = new YubiKitManager(activity);
        return kit;
    }

    private void startDiscovery() {
        forgetHold();
        try {
            kit().startNfcDiscovery(new NfcConfiguration().timeout(30000), activity, nfc -> main.post(() -> {
                nfcSeen = nfc;
                if (pending != null && !pending.busy) start(nfc, "nfc");
                else if (pending == null && holding) hold(nfc);
            }));
        } catch (Exception e) {
            // no NFC (or it is off): USB still works
            Log.i(TAG, "yubikey: no NFC (" + e.getClass().getSimpleName() + ")");
        }
        startUsb();
    }

    private void startUsb() {
        if (usbDiscovery) return;
        usbDiscovery = true;
        kit().startUsbDiscovery(new UsbConfiguration().handlePermissions(true), usb -> main.post(() -> {
            lastUsb = usb;
            usb.setOnClosed(() -> main.post(() -> unplugged(usb)));
            if (pending == null || pending.busy) return;
            // plugged in: go on as soon as the PIN is there (or none is asked), otherwise wait for the button
            if (!pending.pinless && pin().isEmpty()) {
                usbWaiting = usb;
                say(R.string.key_pin_first);
            } else {
                start(usb, "usb");
            }
        }));
    }

    private void stopUsb() {
        if (!usbDiscovery || kit == null) return;
        usbDiscovery = false;
        kit.stopUsbDiscovery();
    }

    private void stopNfc() {
        if (kit == null) return;
        try {
            kit.stopNfcDiscovery(activity);
        } catch (Exception e) {
            Log.i(TAG, "yubikey: stop NFC " + e);
        }
    }

    /** The dialog is done with NFC: give the reader back, but not while the key still lies on the phone (#3260). */
    private void releaseNfc() {
        if (nfcSeen == null && !fakeLies) {
            stopNfc();
            return;
        }
        holding = true;
        main.removeCallbacks(holdOver);
        main.postDelayed(holdOver, HOLD_MAX_MS);
        Log.i(TAG, "yubikey: keeps NFC until the key is lifted");
        hold(nfcSeen);
    }

    /** Waits for this key to go. It may come back within LIFT_MS (the reader finds it again and calls this again). */
    private void hold(NfcYubiKeyDevice key) {
        int n = ++holdNo;
        Runnable gone = () -> main.postDelayed(() -> {
            if (holding && n == holdNo) endHold("the key was lifted");
        }, LIFT_MS);
        if (key == null) {
            main.postDelayed(gone, FAKE_LIES_MS);
            return;
        }
        try {
            key.remove(() -> main.post(gone));
        } catch (Exception e) {
            // the reader was already stopped
            endHold(e.getClass().getSimpleName());
        }
    }

    private void endHold(String why) {
        if (!holding) return;
        forgetHold();
        stopNfc();
        Log.i(TAG, "yubikey: gives NFC back (" + why + ")");
    }

    private void forgetHold() {
        holding = false;
        holdNo++;
        nfcSeen = null;
        fakeLies = false;
        main.removeCallbacks(holdOver);
    }

    // ---------- talking to the key (CTAP2) ----------

    private void start(YubiKeyDevice device, String transport) {
        Pending p = pending;
        if (p == null || p.busy) return;
        String pin = pin();
        if (!p.pinless && pin.isEmpty()) {
            if (device instanceof UsbYubiKeyDevice) usbWaiting = (UsbYubiKeyDevice) device;
            // #4514: over NFC the key need not be held again: type the PIN, then Continue reads the key that lies there
            say(device instanceof UsbYubiKeyDevice ? R.string.key_pin_first : R.string.key_pin_then);
            return;
        }
        p.busy = true;
        say(transport.equals("usb") ? R.string.key_touch : R.string.key_hold);
        char[] pinChars = p.pinless ? null : pin.toCharArray();
        worker.execute(() -> {
            try {
                Result r = talk(device, p, pinChars);
                r.transport = transport;
                main.post(() -> done(p, r, device));
            } catch (AuthInvalidClientError e) {
                main.post(() -> retry(p, activity.getString(R.string.key_pin_wrong, e.retries)));
            } catch (PinRequiredClientError | KeyWantsPin e) {
                main.post(() -> {
                    if (p.pinless) needsPin(p);
                    else retry(p, activity.getString(R.string.key_pin_first));
                });
            } catch (Exception e) {
                Log.w(TAG, "yubikey: " + e);
                main.post(() -> {
                    // a key that was lifted meanwhile is not tried again from the button
                    if (nfcSeen == device) nfcSeen = null;
                    retry(p, activity.getString(R.string.key_failed));
                });
            } finally {
                if (pinChars != null) Arrays.fill(pinChars, '\0');
            }
        });
    }

    private void retry(Pending p, String why) {
        if (pending != p) return;
        p.busy = false;
        say(why);
    }

    /**
     * #3262: the key will not answer without its PIN (it was set up to verify its owner on every touch): end this
     * request, the page asks again with the PIN. #4514: a key that merely has a PIN no longer ends up here.
     */
    private void needsPin(Pending p) {
        if (pending != p) return;
        closeDialog();
        answerError(p.reply, p.id, "The security key asks for its PIN.");
    }

    private static final class Result {
        String credential;
        byte[] prf;
        Boolean enabled;
        String transport;
    }

    private Result talk(YubiKeyDevice device, Pending p, char[] pin) throws Exception {
        Closeable connection;
        Ctap2Session session;
        if (device.supportsConnection(FidoConnection.class)) {
            FidoConnection c = device.openConnection(FidoConnection.class);
            connection = c;
            session = new Ctap2Session(c);
        } else {
            SmartCardConnection c = device.openConnection(SmartCardConnection.class);
            connection = c;
            session = new Ctap2Session(c);
        }
        try {
            Prf prf = new Prf(p.salts);
            Ctap2Client client = new Ctap2Client(session, Collections.singletonList(prf));
            Result r = new Result();
            if (p.create) {
                byte[] cd = Ctap.clientDataJson("webauthn.create", p.options.getString("challenge"), origin);
                PublicKeyCredential cred = client.makeCredential(ClientDataProvider.fromClientDataJson(cd), creationOptions(p.options), rpId, pin, null, null);
                AuthenticatorAttestationResponse a = (AuthenticatorAttestationResponse) cred.getResponse();
                r.credential = Ctap.attestationJson(cred.getRawId(), cd, a.getAttestationObject(), device instanceof UsbYubiKeyDevice ? "usb" : "nfc");
                r.enabled = prf.enabled;
            } else {
                byte[] cd = Ctap.clientDataJson("webauthn.get", p.options.getString("challenge"), origin);
                if (pin == null) {
                    r.credential = touchOnly(session, cd, p.options);
                    return r;
                }
                PublicKeyCredential cred;
                try {
                    cred = client.getAssertion(ClientDataProvider.fromClientDataJson(cd), requestOptions(p.options), rpId, pin, null);
                } catch (com.yubico.yubikit.fido.client.MultipleAssertionsAvailable e) {
                    // only without an allow list, which the vault always sends
                    throw new IllegalStateException("more than one credential");
                }
                AuthenticatorAssertionResponse a = (AuthenticatorAssertionResponse) cred.getResponse();
                r.credential = Ctap.assertionJson(cred.getRawId(), cd, a.getAuthenticatorData(), a.getSignature(), a.getUserHandle());
                r.prf = prf.output;
            }
            return r;
        } finally {
            connection.close();
        }
    }

    /** The key refuses a touch without its PIN. */
    private static final class KeyWantsPin extends Exception {
        KeyWantsPin(byte code) {
            super("the key wants its PIN (CTAP 0x" + Integer.toHexString(code & 0xff) + ")");
        }
    }

    /**
     * #4514: a touch without the PIN, sent the way a browser sends userVerification "discouraged": no PIN token
     * at all, so the key signs with user presence only. Yubico's Ctap2Client cannot do this for a key that has a
     * PIN (it asks for the PIN whenever one is set), which made every such touch fail first on a real YubiKey.
     * No hmac-secret here: the page asks for no PRF on a touch without the PIN.
     */
    private String touchOnly(Ctap2Session session, byte[] clientData, JSONObject options) throws Exception {
        Ctap2Session.InfoData info = session.getCachedInfo();
        Integer maxLength = info.getMaxCredentialIdLength();
        Integer maxCount = info.getMaxCredentialCountInList();
        int step = maxCount == null || maxCount < 1 ? 1 : maxCount;
        List<byte[]> ids = new ArrayList<>();
        JSONArray allow = options.optJSONArray("allowCredentials");
        for (int i = 0; allow != null && i < allow.length(); i++) {
            byte[] id = Ctap.unb64(allow.getJSONObject(i).getString("id"));
            if (maxLength == null || id.length <= maxLength) ids.add(id);
        }
        byte[] hash = Ctap.sha256(clientData);
        for (int i = 0; i < ids.size(); i += step) {
            List<byte[]> part = ids.subList(i, Math.min(ids.size(), i + step));
            List<Map<String, ?>> list = new ArrayList<>();
            for (byte[] id : part) {
                Map<String, Object> c = new HashMap<>();
                c.put("type", "public-key");
                c.put("id", id);
                list.add(c);
            }
            List<Ctap2Session.AssertionData> got;
            try {
                got = session.getAssertions(rpId, hash, list, null, null, null, null, null);
            } catch (CtapException e) {
                byte code = e.getCtapError();
                if (code == CtapException.ERR_NO_CREDENTIALS) continue;
                if (code == CtapException.ERR_PUAT_REQUIRED || code == CtapException.ERR_OPERATION_DENIED || code == CtapException.ERR_PIN_AUTH_INVALID) throw new KeyWantsPin(code);
                throw e;
            }
            if (got.isEmpty()) continue;
            Ctap2Session.AssertionData a = got.get(0);
            Map<String, ?> cred = a.getCredential();
            byte[] id = cred != null && cred.get("id") instanceof byte[] ? (byte[]) cred.get("id") : part.size() == 1 ? part.get(0) : null;
            if (id == null) throw new IllegalStateException("the key did not say which credential it used");
            Map<String, ?> user = a.getUser();
            byte[] handle = user != null && user.get("id") instanceof byte[] ? (byte[]) user.get("id") : null;
            return Ctap.assertionJson(id, clientData, a.getAuthenticatorData(), a.getSignature(), handle);
        }
        throw new IllegalStateException("this key holds none of the account's credentials");
    }

    /** Test builds: the fake key answers as a key over NFC would. */
    private void runFake() {
        Pending p = pending;
        if (p == null || p.busy) return;
        if (!p.pinless && pin().isEmpty()) {
            say(R.string.key_pin_first);
            return;
        }
        try {
            Result r = new Result();
            r.transport = "nfc";
            forgetHold();
            fakeLies = true;
            if (p.create) {
                byte[] cd = Ctap.clientDataJson("webauthn.create", p.options.getString("challenge"), origin);
                byte[] att = fake.create(rpId, Ctap.unb64(p.options.getJSONObject("user").getString("id")));
                r.credential = Ctap.attestationJson(fake.id(), cd, att, "nfc");
                r.enabled = true;
            } else {
                byte[] cd = Ctap.clientDataJson("webauthn.get", p.options.getString("challenge"), origin);
                List<byte[]> allow = new ArrayList<>();
                JSONArray ids = p.options.optJSONArray("allowCredentials");
                for (int i = 0; ids != null && i < ids.length(); i++) allow.add(Ctap.unb64(ids.getJSONObject(i).getString("id")));
                byte[] salt = fake.id() == null ? null : Ctap.saltFor(p.salts, fake.id());
                FakeKey.Assertion a = fake.get(rpId, cd, allow, salt == null ? null : Ctap.prfSalt(salt), !p.pinless);
                r.credential = Ctap.assertionJson(a.id, cd, a.authData, a.signature, a.userHandle);
                r.prf = a.prf;
            }
            Log.i(TAG, "yubikey: fake key " + (p.create ? "created" : p.pinless ? "answered without the PIN" : "answered"));
            done(p, r, null);
        } catch (Exception e) {
            Log.w(TAG, "yubikey: fake key " + e);
            retry(p, activity.getString(R.string.key_failed));
        }
    }

    private void done(Pending p, Result r, YubiKeyDevice device) {
        if (pending != p) return;
        if (!p.create) {
            lastTransport = r.transport;
            if (!(device instanceof UsbYubiKeyDevice)) lastUsb = null;
            else lastUsb = (UsbYubiKeyDevice) device;
        }
        closeDialog();
        try {
            JSONObject a = new JSONObject();
            a.put("id", p.id);
            a.put("ok", true);
            a.put("credential", new JSONObject(r.credential));
            if (r.prf != null) a.put("prf", Ctap.b64(r.prf));
            if (r.enabled != null) a.put("enabled", r.enabled);
            p.reply.postMessage(a.toString());
            Log.i(TAG, "yubikey: " + (p.create ? "registered" : "signed in") + " over " + r.transport + (r.prf != null ? " with PRF" : ""));
        } catch (Exception e) {
            Log.w(TAG, "yubikey: could not answer: " + e);
        } finally {
            if (r.prf != null) Arrays.fill(r.prf, (byte) 0);
        }
    }

    private static void answerError(JavaScriptReplyProxy reply, String id, String error) {
        try {
            JSONObject a = new JSONObject();
            a.put("id", id);
            a.put("ok", false);
            a.put("error", error);
            reply.postMessage(a.toString());
        } catch (Exception e) {
            Log.w(TAG, "yubikey: could not answer: " + e);
        }
    }

    // ---------- locking when the key goes ----------

    /** From the page: the vault was opened with the key (on), or locked / opened another way (off). */
    void unlocked(boolean on, int minutes) {
        main.removeCallbacks(timeUp);
        armedUsb = null;
        if (!on || lastTransport == null) {
            if (pending == null) stopUsb();
            return;
        }
        if (lastTransport.equals("usb")) {
            if (lastUsb == null) {
                fire("security key already out");
                return;
            }
            armedUsb = lastUsb;
            startUsb();
            Log.i(TAG, "yubikey: locks when the key is pulled out");
        } else {
            int m = minutes == 5 || minutes == 15 || minutes == 60 ? minutes : DEFAULT_MINUTES;
            long ms = testSeconds > 0 ? testSeconds * 1000L : m * 60_000L;
            main.postDelayed(timeUp, ms);
            Log.i(TAG, "yubikey: locks in " + (testSeconds > 0 ? testSeconds + " s" : m + " min") + " (NFC)");
        }
    }

    private void unplugged(UsbYubiKeyDevice usb) {
        if (lastUsb == usb) lastUsb = null;
        if (usbWaiting == usb) usbWaiting = null;
        if (armedUsb == usb) fire("security key pulled out");
    }

    private void fire(String why) {
        disarm();
        lock.accept(why);
    }

    /** Every lock (MainActivity.lockNow): nothing armed afterwards. */
    void disarm() {
        main.removeCallbacks(timeUp);
        armedUsb = null;
        lastTransport = null;
        if (pending == null) stopUsb();
    }

    /** The app left the screen (MainActivity.onStop): the reader is not kept for a key any more. */
    void background() {
        endHold("the app left the screen");
    }

    void close() {
        disarm();
        if (dialog != null) cancel();
        endHold("closed");
        stopUsb();
        worker.shutdownNow();
    }

    // ---------- options as Yubico's library reads them ----------

    private static PublicKeyCredentialRequestOptions requestOptions(JSONObject o) throws Exception {
        Map<String, Object> m = new HashMap<>();
        m.put("challenge", o.getString("challenge"));
        m.put("rpId", o.getString("rpId"));
        if (o.has("timeout")) m.put("timeout", o.getLong("timeout"));
        m.put("userVerification", o.optString("userVerification", "required"));
        List<Object> allow = new ArrayList<>();
        JSONArray a = o.optJSONArray("allowCredentials");
        for (int i = 0; a != null && i < a.length(); i++) {
            Map<String, Object> c = new HashMap<>();
            c.put("type", "public-key");
            c.put("id", a.getJSONObject(i).getString("id"));
            allow.add(c);
        }
        m.put("allowCredentials", allow);
        return PublicKeyCredentialRequestOptions.fromMap(m, SerializationType.JSON);
    }

    private static PublicKeyCredentialCreationOptions creationOptions(JSONObject o) throws Exception {
        Map<String, Object> m = new HashMap<>();
        m.put("rp", toMap(o.getJSONObject("rp")));
        m.put("user", toMap(o.getJSONObject("user")));
        m.put("challenge", o.getString("challenge"));
        m.put("pubKeyCredParams", toList(o.getJSONArray("pubKeyCredParams")));
        if (o.has("timeout")) m.put("timeout", o.getLong("timeout"));
        List<Object> exclude = new ArrayList<>();
        JSONArray x = o.optJSONArray("excludeCredentials");
        for (int i = 0; x != null && i < x.length(); i++) {
            Map<String, Object> c = new HashMap<>();
            c.put("type", "public-key");
            c.put("id", x.getJSONObject(i).getString("id"));
            exclude.add(c);
        }
        m.put("excludeCredentials", exclude);
        if (o.has("authenticatorSelection")) m.put("authenticatorSelection", toMap(o.getJSONObject("authenticatorSelection")));
        m.put("attestation", "none");
        return PublicKeyCredentialCreationOptions.fromMap(m, SerializationType.JSON);
    }

    private static Map<String, Object> toMap(JSONObject o) throws Exception {
        Map<String, Object> m = new HashMap<>();
        for (Iterator<String> k = o.keys(); k.hasNext(); ) {
            String key = k.next();
            Object v = o.get(key);
            m.put(key, v instanceof JSONObject ? toMap((JSONObject) v) : v instanceof JSONArray ? toList((JSONArray) v) : v);
        }
        return m;
    }

    private static List<Object> toList(JSONArray a) throws Exception {
        List<Object> l = new ArrayList<>();
        for (int i = 0; i < a.length(); i++) {
            Object v = a.get(i);
            l.add(v instanceof JSONObject ? toMap((JSONObject) v) : v instanceof JSONArray ? toList((JSONArray) v) : v);
        }
        return l;
    }

    // ---------- hmac-secret with the browser's PRF salts ----------

    /**
     * The CTAP2 hmac-secret extension driven like a browser's prf: the salt of the credential the key holds
     * (evalByCredential), turned by Ctap.prfSalt, encrypted to the key with the PIN protocol's shared secret.
     * The output stays in this object (never in the extension results that go to the page or the server).
     */
    static final class Prf extends Extension {
        private final Map<String, String> salts;
        byte[] output;
        Boolean enabled;

        Prf(Map<String, String> salts) {
            super("hmac-secret");
            this.salts = salts;
        }

        @Override
        public RegistrationProcessor makeCredential(Ctap2Session ctap, PublicKeyCredentialCreationOptions options, PinUvAuthProtocol protocol) {
            if (!isSupported(ctap)) return null;
            return new RegistrationProcessor(
                pinToken -> Collections.singletonMap(name, true),
                (attestation, pinToken) -> {
                    Map<String, ?> ext = attestation.getAuthenticatorData().getExtensions();
                    enabled = ext != null && Boolean.TRUE.equals(ext.get(name));
                    return null;
                });
        }

        @Override
        public AuthenticationProcessor getAssertion(Ctap2Session ctap, PublicKeyCredentialRequestOptions options, PinUvAuthProtocol protocol) {
            if (!isSupported(ctap) || salts.isEmpty()) return null;
            Pair<Map<Integer, ?>, byte[]> shared;
            try {
                shared = new ClientPin(ctap, protocol).getSharedSecret();
            } catch (Exception e) {
                Log.w(TAG, "yubikey: no shared secret for hmac-secret: " + e);
                return null;
            }
            return new AuthenticationProcessor(
                (selected, pinToken) -> {
                    byte[] salt = selected == null ? null : Ctap.saltFor(salts, selected.getId());
                    if (salt == null) return null;
                    byte[] enc = protocol.encrypt(shared.second, Ctap.prfSalt(salt));
                    Map<Integer, Object> in = new HashMap<>();
                    in.put(1, shared.first);
                    in.put(2, enc);
                    in.put(3, protocol.authenticate(shared.second, enc));
                    in.put(4, protocol.getVersion());
                    return Collections.singletonMap(name, in);
                },
                (assertion, pinToken) -> {
                    AuthenticatorData ad = AuthenticatorData.parseFrom(ByteBuffer.wrap(assertion.getAuthenticatorData()));
                    Object v = ad.getExtensions() == null ? null : ad.getExtensions().get(name);
                    if (v instanceof byte[]) {
                        byte[] plain = protocol.decrypt(shared.second, (byte[]) v);
                        if (plain != null && (plain.length == 32 || plain.length == 64)) output = Arrays.copyOf(plain, 32);
                        if (plain != null) Arrays.fill(plain, (byte) 0);
                    }
                    return null;
                });
        }
    }
}
