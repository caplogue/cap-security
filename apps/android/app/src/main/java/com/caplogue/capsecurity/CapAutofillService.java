package com.caplogue.capsecurity;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.app.assist.AssistStructure.ViewNode;
import android.content.Intent;
import android.content.IntentSender;
import android.os.Build;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.text.InputType;
import android.util.Log;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure.HtmlInfo;
import android.view.autofill.AutofillId;
import android.widget.RemoteViews;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The phone's autofill service (audit T-37): "Fill with CAP SECURITY" under a sign-in form in other apps and in browsers.
 *
 * The vault's items exist only in the vault page's memory (the WebView), never in this service. A fill
 * request is answered from the form's structure alone: which fields take a user name and a password,
 * and the page's web domain (or, outside a browser, the app's package). The one suggestion it returns
 * carries no data: choosing it starts AutofillPickActivity (the authentication intent), which opens the
 * vault behind the fingerprint, lets the owner pick one of the logins saved for exactly that site, and
 * hands back that one user name and password as the dataset. Nothing is kept here between requests.
 *
 * A page over plain http (other than this phone itself) gets no suggestion: a password is never typed
 * into a page someone on the network can read. CAP SECURITY's own screens are never filled.
 */
public final class CapAutofillService extends AutofillService {
    static final String TAG = "cap-fill";
    static final String EXTRA_USERS = "cap.fill.users";
    static final String EXTRA_PASSWORDS = "cap.fill.passwords";
    /** The web page's host (a browser), or absent. */
    static final String EXTRA_WEB = "cap.fill.web";
    /** The app's package when the form is not a web page. */
    static final String EXTRA_APP = "cap.fill.app";

    @Override
    public void onFillRequest(FillRequest request, CancellationSignal cancel, FillCallback callback) {
        try {
            List<FillContext> contexts = request.getFillContexts();
            AssistStructure structure = contexts.get(contexts.size() - 1).getStructure();
            String pkg = structure.getActivityComponent() == null ? "" : structure.getActivityComponent().getPackageName();
            if (pkg.equals(getPackageName())) {
                callback.onSuccess(null);
                return;
            }
            Form form = Form.read(structure);
            if (form.passwords.isEmpty()) {
                Log.i(TAG, "fill: no password field in " + pkg);
                callback.onSuccess(null);
                return;
            }
            String web = form.web == null ? null : form.web.toLowerCase(Locale.ROOT).replaceAll("\\.$", "");
            if (web != null && "http".equalsIgnoreCase(form.scheme) && !Match.loopback(web)) {
                Log.i(TAG, "fill: plain http page " + web + ": nothing offered");
                callback.onSuccess(null);
                return;
            }
            Intent pick = new Intent(this, AutofillPickActivity.class)
                .putExtra(EXTRA_USERS, form.users.toArray(new AutofillId[0]))
                .putExtra(EXTRA_PASSWORDS, form.passwords.toArray(new AutofillId[0]));
            if (web != null) pick.putExtra(EXTRA_WEB, web);
            else pick.putExtra(EXTRA_APP, pkg);
            // the system adds the form's structure to this intent when it starts the picker: it must be mutable
            int flags = PendingIntent.FLAG_CANCEL_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
            IntentSender sender = PendingIntent.getActivity(this, request.getId(), pick, flags).getIntentSender();

            RemoteViews label = new RemoteViews(getPackageName(), android.R.layout.simple_list_item_1);
            label.setTextViewText(android.R.id.text1, getString(R.string.fill_with));
            @SuppressWarnings("deprecation")
            Dataset.Builder offer = new Dataset.Builder(label);
            for (AutofillId id : form.users) setEmpty(offer, id);
            for (AutofillId id : form.passwords) setEmpty(offer, id);
            offer.setAuthentication(sender);
            Log.i(TAG, "fill: offered for " + (web != null ? "web " + web : "app " + pkg) + " (" + form.users.size() + " user, " + form.passwords.size() + " password fields)");
            callback.onSuccess(new FillResponse.Builder().addDataset(offer.build()).build());
        } catch (Exception e) {
            Log.w(TAG, "fill: " + e);
            callback.onSuccess(null);
        }
    }

    @SuppressWarnings("deprecation")
    private static void setEmpty(Dataset.Builder b, AutofillId id) {
        b.setValue(id, null);
    }

    @Override
    public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        // nothing is saved from other apps (no SaveInfo is ever returned)
        callback.onSuccess();
    }

    /** The sign-in fields of a form and where it comes from. */
    static final class Form {
        final ArrayList<AutofillId> users = new ArrayList<>();
        final ArrayList<AutofillId> passwords = new ArrayList<>();
        String web;
        String scheme;
        /** the last plain text field seen before the first password field (a user name without any hint) */
        private AutofillId lastText;

        static Form read(AssistStructure s) {
            Form f = new Form();
            for (int i = 0; i < s.getWindowNodeCount(); i++) f.visit(s.getWindowNodeAt(i).getRootViewNode());
            if (f.users.isEmpty() && f.lastText != null && !f.passwords.isEmpty()) f.users.add(f.lastText);
            return f;
        }

        private void visit(ViewNode n) {
            if (n == null) return;
            String domain = n.getWebDomain();
            if (web == null && domain != null && !domain.isEmpty()) {
                web = domain;
                if (Build.VERSION.SDK_INT >= 28) scheme = n.getWebScheme();
            }
            AutofillId id = n.getAutofillId();
            if (id != null && n.getAutofillType() == View.AUTOFILL_TYPE_TEXT && n.getVisibility() == View.VISIBLE) {
                switch (kindOf(n)) {
                    case PASSWORD:
                        passwords.add(id);
                        break;
                    case USER:
                        if (passwords.isEmpty()) users.add(id);
                        break;
                    case TEXT:
                        if (passwords.isEmpty()) lastText = id;
                        break;
                    default:
                }
            }
            for (int i = 0; i < n.getChildCount(); i++) visit(n.getChildAt(i));
        }
    }

    enum Kind { PASSWORD, USER, TEXT, OTHER }

    /** What a field takes, from its HTML attributes, its autofill hints and its input type. */
    static Kind kindOf(ViewNode n) {
        HtmlInfo html = n.getHtmlInfo();
        if (html != null && html.getAttributes() != null) {
            String type = "", ac = "", name = "";
            for (Pair<String, String> a : html.getAttributes()) {
                String k = a.first == null ? "" : a.first.toLowerCase(Locale.ROOT);
                String v = a.second == null ? "" : a.second.toLowerCase(Locale.ROOT);
                if (k.equals("type")) type = v;
                else if (k.equals("autocomplete")) ac = v;
                else if (k.equals("name") || k.equals("id")) name += " " + v;
            }
            if (type.equals("password") || ac.contains("current-password") || ac.contains("new-password")) return Kind.PASSWORD;
            if (!type.isEmpty() && !type.equals("text") && !type.equals("email") && !type.equals("tel")) return Kind.OTHER;
            if (type.equals("email") || ac.contains("username") || ac.contains("email")) return Kind.USER;
            if (name.contains("user") || name.contains("login") || name.contains("mail")) return Kind.USER;
        }
        String[] hints = n.getAutofillHints();
        if (hints != null) {
            for (String h : hints) {
                String v = h == null ? "" : h.toLowerCase(Locale.ROOT);
                if (v.contains("password")) return Kind.PASSWORD;
                if (v.contains("username") || v.contains("email")) return Kind.USER;
            }
        }
        int t = n.getInputType();
        int cls = t & InputType.TYPE_MASK_CLASS, var = t & InputType.TYPE_MASK_VARIATION;
        if (cls == InputType.TYPE_CLASS_TEXT) {
            if (var == InputType.TYPE_TEXT_VARIATION_PASSWORD || var == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD || var == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) return Kind.PASSWORD;
            if (var == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || var == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) return Kind.USER;
            return Kind.TEXT;
        }
        if (cls == InputType.TYPE_CLASS_NUMBER && var == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return Kind.PASSWORD;
        if (html != null && "input".equalsIgnoreCase(html.getTag())) return Kind.TEXT;
        return Kind.OTHER;
    }
}
