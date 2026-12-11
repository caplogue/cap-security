package com.caplogue.capsecurity;

import android.app.Activity;
import android.net.Uri;
import android.util.Log;
import android.webkit.WebView;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import com.android.billingclient.api.BillingClient;
import com.android.billingclient.api.BillingClientStateListener;
import com.android.billingclient.api.BillingFlowParams;
import com.android.billingclient.api.BillingResult;
import com.android.billingclient.api.PendingPurchasesParams;
import com.android.billingclient.api.ProductDetails;
import com.android.billingclient.api.Purchase;
import com.android.billingclient.api.QueryProductDetailsParams;
import com.android.billingclient.api.QueryPurchasesParams;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Google Play subscriptions for the vault page (apps/web/src/cloud/appstore.ts).
 *
 * The page posts a JSON string {id, op, ...} to window.CAPStore (a WebMessageListener, added only for
 * the vault's origin); the answer is posted back to the same frame as a JSON string {id, ok, ...}.
 * Operations: products {ids} → {products: [{id, price}]}, buy {product, token} → {purchase_token}
 * or {} (closed or pending), restore → {receipts}. The page sends the purchase token to the server,
 * which reads the subscription from Google Play, checks that it carries this account's token
 * (obfuscatedAccountId) and acknowledges it.
 * Only the vault's own origin in the top frame is answered: a message from any other frame is
 * dropped without an answer (audit T-37: no JavascriptInterface, which every frame could reach).
 */
final class StoreBridge implements WebViewCompat.WebMessageListener {
    private static final String TAG = "cap-store";
    private final Activity activity;
    private final String origin;
    private final BillingClient billing;
    private final Map<String, ProductDetails> details = new HashMap<>();
    /** The page's call waiting for the purchase sheet to close (one at a time), and where to answer it. */
    private String buying;
    private JavaScriptReplyProxy buyingReply;

    StoreBridge(Activity activity, String origin) {
        this.activity = activity;
        this.origin = origin;
        this.billing = BillingClient.newBuilder(activity)
            .setListener(this::onPurchases)
            .enablePendingPurchases(PendingPurchasesParams.newBuilder().enableOneTimeProducts().build())
            .build();
    }

    void close() {
        billing.endConnection();
    }

    /** True while Google Play's purchase sheet is open (the app does not lock behind it). */
    boolean isBuying() {
        return buying != null;
    }

    @Override
    public void onPostMessage(WebView view, WebMessageCompat message, Uri sourceOrigin, boolean isMainFrame, JavaScriptReplyProxy reply) {
        // only the vault's own page, in the top frame, may use the store; anything else is dropped unanswered
        if (!isMainFrame || sourceOrigin == null || !origin.equals(Bundle.originOf(sourceOrigin.toString()))) {
            Log.i(TAG, "store: dropped a message from " + sourceOrigin + (isMainFrame ? "" : " (not the top frame)"));
            return;
        }
        String id = "";
        try {
            JSONObject m = new JSONObject(String.valueOf(message.getData()));
            id = m.optString("id");
            final String callId = id;
            connected(reply, callId, () -> run(reply, callId, m));
        } catch (Exception e) {
            fail(reply, id, "bad request");
        }
    }

    private void connected(JavaScriptReplyProxy reply, String id, Runnable then) {
        if (billing.isReady()) {
            then.run();
            return;
        }
        billing.startConnection(new BillingClientStateListener() {
            @Override
            public void onBillingSetupFinished(BillingResult r) {
                activity.runOnUiThread(() -> {
                    if (r.getResponseCode() == BillingClient.BillingResponseCode.OK) then.run();
                    else fail(reply, id, "Google Play is not available on this phone");
                });
            }

            @Override
            public void onBillingServiceDisconnected() {
                Log.i(TAG, "billing disconnected");
            }
        });
    }

    private void run(JavaScriptReplyProxy reply, String id, JSONObject m) {
        switch (m.optString("op")) {
            case "products":
                products(reply, id, m.optJSONArray("ids"));
                break;
            case "buy":
                buy(reply, id, m.optString("product"), m.optString("token"));
                break;
            case "restore":
                restore(reply, id);
                break;
            default:
                fail(reply, id, "unknown operation");
        }
    }

    private void products(JavaScriptReplyProxy reply, String id, JSONArray ids) {
        List<QueryProductDetailsParams.Product> list = new ArrayList<>();
        for (int i = 0; ids != null && i < ids.length(); i++) {
            list.add(QueryProductDetailsParams.Product.newBuilder().setProductId(ids.optString(i)).setProductType(BillingClient.ProductType.SUBS).build());
        }
        if (list.isEmpty()) {
            answer(reply, id, ok().put("products", new JSONArray()));
            return;
        }
        billing.queryProductDetailsAsync(QueryProductDetailsParams.newBuilder().setProductList(list).build(), (r, res) -> activity.runOnUiThread(() -> {
            List<ProductDetails> found = res.getProductDetailsList();
            if (r.getResponseCode() != BillingClient.BillingResponseCode.OK) {
                fail(reply, id, "Google Play did not list the plans");
                return;
            }
            JSONArray out = new JSONArray();
            for (ProductDetails d : found) {
                ProductDetails.SubscriptionOfferDetails offer = baseOffer(d);
                if (offer == null) continue;
                List<ProductDetails.PricingPhase> phases = offer.getPricingPhases().getPricingPhaseList();
                if (phases.isEmpty()) continue;
                details.put(d.getProductId(), d);
                try {
                    out.put(new JSONObject().put("id", d.getProductId()).put("price", phases.get(phases.size() - 1).getFormattedPrice()));
                } catch (Exception ignored) {
                }
            }
            answer(reply, id, ok().put("products", out));
        }));
    }

    /** The plan's base offer (no introductory offer): the price the page shows is the one charged. */
    private static ProductDetails.SubscriptionOfferDetails baseOffer(ProductDetails d) {
        List<ProductDetails.SubscriptionOfferDetails> offers = d.getSubscriptionOfferDetails();
        if (offers == null || offers.isEmpty()) return null;
        for (ProductDetails.SubscriptionOfferDetails o : offers) if (o.getOfferId() == null) return o;
        return offers.get(0);
    }

    private void buy(JavaScriptReplyProxy reply, String id, String product, String token) {
        ProductDetails d = details.get(product);
        ProductDetails.SubscriptionOfferDetails offer = d == null ? null : baseOffer(d);
        if (offer == null || token.isEmpty()) {
            fail(reply, id, "unknown plan");
            return;
        }
        if (buying != null) {
            fail(reply, id, "a purchase is already open");
            return;
        }
        BillingFlowParams p = BillingFlowParams.newBuilder()
            .setProductDetailsParamsList(Collections.singletonList(
                BillingFlowParams.ProductDetailsParams.newBuilder().setProductDetails(d).setOfferToken(offer.getOfferToken()).build()))
            // ties the purchase to this account: the server refuses a token that is not its own
            .setObfuscatedAccountId(token)
            .build();
        buying = id;
        buyingReply = reply;
        BillingResult r = billing.launchBillingFlow(activity, p);
        if (r.getResponseCode() != BillingClient.BillingResponseCode.OK) {
            buying = null;
            buyingReply = null;
            fail(reply, id, "Google Play could not open the purchase");
        }
    }

    private void onPurchases(BillingResult r, List<Purchase> purchases) {
        activity.runOnUiThread(() -> {
            String id = buying;
            JavaScriptReplyProxy reply = buyingReply;
            buying = null;
            buyingReply = null;
            Purchase bought = null;
            if (r.getResponseCode() == BillingClient.BillingResponseCode.OK && purchases != null) {
                for (Purchase p : purchases) if (p.getPurchaseState() == Purchase.PurchaseState.PURCHASED) bought = p;
            }
            if (id == null) return; // a purchase finished outside the page's call (pending, approved later): "Restore purchases" brings it in
            if (bought != null) answer(reply, id, ok().put("purchase_token", bought.getPurchaseToken()));
            else if (r.getResponseCode() == BillingClient.BillingResponseCode.OK || r.getResponseCode() == BillingClient.BillingResponseCode.USER_CANCELED) answer(reply, id, ok());
            else fail(reply, id, "the purchase did not go through");
        });
    }

    private void restore(JavaScriptReplyProxy reply, String id) {
        billing.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(BillingClient.ProductType.SUBS).build(), (r, list) -> activity.runOnUiThread(() -> {
            if (r.getResponseCode() != BillingClient.BillingResponseCode.OK) {
                fail(reply, id, "Google Play did not answer");
                return;
            }
            JSONArray out = new JSONArray();
            for (Purchase p : list) {
                if (p.getPurchaseState() != Purchase.PurchaseState.PURCHASED) continue;
                try {
                    out.put(new JSONObject().put("purchase_token", p.getPurchaseToken()));
                } catch (Exception ignored) {
                }
            }
            answer(reply, id, ok().put("receipts", out));
        }));
    }

    // ---------- answers ----------

    private static Json ok() {
        return new Json().put("ok", true);
    }

    private void fail(JavaScriptReplyProxy reply, String id, String why) {
        Log.i(TAG, "store: " + why);
        answer(reply, id, new Json().put("ok", false).put("error", why));
    }

    /** The answer goes back only to the frame that asked (a page reloaded since then gets nothing). */
    private void answer(JavaScriptReplyProxy reply, String id, Json j) {
        String msg = j.put("id", id).o.toString();
        activity.runOnUiThread(() -> {
            try {
                reply.postMessage(msg);
            } catch (Exception e) {
                Log.i(TAG, "store: the page is gone");
            }
        });
    }

    /** JSONObject without the checked exception. */
    private static final class Json {
        final JSONObject o = new JSONObject();

        Json put(String k, Object v) {
            try {
                o.put(k, v);
            } catch (Exception ignored) {
            }
            return this;
        }
    }
}
