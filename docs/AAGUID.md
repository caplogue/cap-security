# CAP SECURITY の AAGUID（#2547・2026-12-20）

CAP SECURITY のパスキー（拡張・デスクトップ・Windows のプラグイン・Android）は、作るときの authenticatorData に固有の AAGUID を入れる。

- 値：**34b898b0-ae15-4955-9f26-2a4132c48afb**（UUID v4・固定。変えない）
- 置き場：`packages/core/src/passkey.ts`（`AAGUID_HEX`＝正）・`apps/desktop/src/ospasskey.mjs`・`apps/desktop/native/passkey-plugin/plugin.cpp`（`kAaguid`＝authenticatorGetInfo）・`apps/android/.../Passkey.java`。4 か所がそろっていることは `packages/core/test/passkey-aaguid.test.ts` が確かめる
- 認証は今までどおり "none"（AAGUID は提供元の名前を出すためだけ。保証の主張はしない）
- 以前は全部 0 で、Google のパスキーの一覧が「iCloud キーチェーン」と当て推量していた（#2542）
- Windows のプラグインは、登録済みでもレジストリの `Aaguid` が違えば登録をやり直す（`cap-passkey-plugin.exe register`）
- 前に作ったパスキーは 0 のまま（AAGUID は作るときにしか送らない）。一覧の名前を直すには作り直す
