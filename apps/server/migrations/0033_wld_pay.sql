-- v0.34 (cloud edition, 2026-12-08): paying in WLD inside World App (src/cloud/worldcoin.ts). The
-- invoices are the same crypto_invoice rows with asset = 'wld' (amount_sat / received_sat hold
-- micro-WLD, address the operator's receiving address, addr_index only numbers the invoices). txid
-- holds the MiniKit transaction id the mini app reported: one payment belongs to one invoice.
CREATE UNIQUE INDEX crypto_invoice_wld_tx ON crypto_invoice(txid) WHERE asset = 'wld' AND txid IS NOT NULL;
