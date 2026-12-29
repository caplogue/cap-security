// App Store subscriptions for the vault page (apps/web/src/cloud/appstore.ts).
//
// The page calls window.webkit.messageHandlers.capStore.postMessage({op, ...}) and gets a promise:
//   products {ids}           -> {ok, products: [{id, price}]}  (price = the App Store's own text)
//   buy {product, token}     -> {ok, transaction_id} or {ok} (closed, or waiting: Ask to Buy)
//   restore                  -> {ok, receipts: [{transaction_id}]}
// Errors come back as {ok: false, error}. The page sends the transaction id to the server, which
// reads it from the App Store Server API and checks that it carries this account's token
// (appAccountToken). Only the vault's own page (main frame, the vault's origin) is answered.
import CapBundle
import StoreKit
import WebKit
import os

@MainActor
final class StoreBridge: NSObject, WKScriptMessageHandlerWithReply {
    private let origin: String
    private var listed: [String: Product] = [:]
    private var updates: Task<Void, Never>?

    init(origin: String) {
        self.origin = origin
        super.init()
        // renewals, Ask to Buy approvals and purchases from another device arrive here; the server
        // hears of them from the App Store (/api/store/apple/notify) and "Restore purchases" brings
        // them in from the page, so the app only has to finish them
        updates = Task.detached {
            for await result in Transaction.updates {
                if case .verified(let t) = result { await t.finish() }
            }
        }
    }

    deinit { updates?.cancel() }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard message.frameInfo.isMainFrame, Self.origin(of: message.frameInfo.securityOrigin) == origin else {
            return (Self.fail("not the vault"), nil)
        }
        guard let m = message.body as? [String: Any], let op = m["op"] as? String else { return (Self.fail("bad request"), nil) }
        do {
            switch op {
            case "products": return (try await products(m["ids"] as? [String] ?? []), nil)
            case "buy": return (try await buy(m["product"] as? String ?? "", token: m["token"] as? String ?? ""), nil)
            case "restore": return (try await restore(), nil)
            default: return (Self.fail("unknown operation"), nil)
            }
        } catch {
            Logger(subsystem: "cap-security", category: "store").error("store: \(String(describing: error), privacy: .public)")
            return (Self.fail(error.localizedDescription), nil)
        }
    }

    private func products(_ ids: [String]) async throws -> [String: Any] {
        if ids.isEmpty { return ["ok": true, "products": [Any]()] }
        let found = try await Product.products(for: ids)
        var out: [[String: Any]] = []
        for p in found where p.type == .autoRenewable {
            listed[p.id] = p
            out.append(["id": p.id, "price": p.displayPrice])
        }
        return ["ok": true, "products": out]
    }

    private func buy(_ id: String, token: String) async throws -> [String: Any] {
        guard let product = listed[id], let account = UUID(uuidString: token) else { return Self.fail("unknown plan") }
        // ties the purchase to this account: the server refuses a transaction that is not its own
        switch try await product.purchase(options: [.appAccountToken(account)]) {
        case .success(let result):
            guard case .verified(let t) = result else { return Self.fail("the App Store could not verify the purchase") }
            await t.finish()
            return ["ok": true, "transaction_id": String(t.id)]
        case .userCancelled, .pending:
            return ["ok": true]
        @unknown default:
            return ["ok": true]
        }
    }

    private func restore() async throws -> [String: Any] {
        // #4930: what this device already knows first. AppStore.sync() asks for the Apple Account password every
        // time (seen on an iPad 2026-12-28), so it runs only when no subscription is on this device: on the buyer's tap
        var out = await Self.entitled()
        if out.isEmpty {
            try await AppStore.sync()
            out = await Self.entitled()
        }
        return ["ok": true, "receipts": out]
    }

    /// The auto-renewing subscriptions this device holds, verified and not revoked.
    private static func entitled() async -> [[String: Any]] {
        var out: [[String: Any]] = []
        for await result in Transaction.currentEntitlements {
            guard case .verified(let t) = result, t.productType == .autoRenewable, t.revocationDate == nil else { continue }
            out.append(["transaction_id": String(t.id)])
        }
        return out
    }

    private static func fail(_ why: String) -> [String: Any] { ["ok": false, "error": why] }

    private static func origin(of o: WKSecurityOrigin) -> String? {
        let port = o.port == 0 ? "" : ":\(o.port)"
        return VaultBundle.originOf("\(o.protocol)://\(o.host)\(port)/")
    }
}
