// What a conditional (autofill) passkey request may show under the page's
// username field (#1666). Pure functions so the background and the tests share them.
import type { StoredPasskey } from "@cap/core";

/** The stored passkeys this request may use: the same rpId only, and inside allowCredentials when the page gave one. */
export function matchPasskeys<T>(entries: Iterable<{ it: T; pk: StoredPasskey | null }>, rpId: string, allow: readonly string[]): { it: T; pk: StoredPasskey }[] {
  const out: { it: T; pk: StoredPasskey }[] = [];
  for (const x of entries) if (x.pk && x.pk.rpId === rpId && (!allow.length || allow.includes(x.pk.credentialId))) out.push({ it: x.it, pk: x.pk });
  return out;
}

export interface ConditionalOffer {
  /** the vault is locked: the suggestion says "open CAP SECURITY to use a passkey" */
  locked: boolean;
  /** passkeys for this rpId (0 while locked: unknown) */
  count: number;
}

/** null = nothing to suggest (the browser's own autofill keeps the request). */
export function conditionalOffer(unlocked: boolean, count: number): ConditionalOffer | null {
  if (!unlocked) return { locked: true, count: 0 };
  return count > 0 ? { locked: false, count } : null;
}

/** The suggestion's label, in the page's language (ja or en). */
export function offerLabel(o: ConditionalOffer, lang: string): string {
  const l = /^ja\b/i.test(lang) ? "ja" : /^ru\b/i.test(lang) ? "ru" : /^fa\b/i.test(lang) ? "fa" : "en";
  const text = {
    ja: ["CAP SECURITY を開いてパスキーを使う", "パスキーでログイン（CAP SECURITY）"],
    ru: ["Откройте CAP SECURITY, чтобы использовать ключ доступа", "Войти с ключом доступа (CAP SECURITY)"],
    fa: ["برای استفاده از کلید عبور، CAP SECURITY را باز کنید", "ورود با کلید عبور (CAP SECURITY)"],
    en: ["Open CAP SECURITY to use a passkey", "Sign in with a passkey (CAP SECURITY)"],
  }[l];
  return o.locked ? text[0] : text[1];
}

/** Whether an input's autocomplete asks for passkey autofill (the token "webauthn", any case). */
export const wantsWebauthn = (autocomplete: string | null): boolean => !!autocomplete && autocomplete.toLowerCase().split(/\s+/).includes("webauthn");
