// The open edition of the web app: no plans, no billing, no domains of the user's own.
// src/edition.ts chooses the edition; the hosted service plugs its own in at these seams.
import type { ApiError, DeviceKeyStore, LoginDevice, PlanInfo } from "@cap/core";

export interface WebEdition {
  /** the plan card of the Security screen (null = none) */
  planSection(): Promise<HTMLElement | null>;
  /** true = just back from a payment page: open the Security screen after unlock */
  pendingReturn(): boolean;
  /**
   * the user's own alias domains (null = this server has none, aliases use the server's domain):
   * the active ones, the way already in use ("ns" name servers / "txt" TXT record + forwarding),
   * and the form and domains of each way
   */
  ownDomains(p: PlanInfo | null): Promise<{ active: { domain: string }[]; way: "ns" | "txt" | null; ways(): { ns: HTMLElement | null; txt: HTMLElement | null } } | null>;
  /** a 402 on adding a file: "retry" = upload again with the user's consent, otherwise the message to show */
  attachRefused(e: ApiError, info: PlanInfo | null, consented: boolean): "retry" | string;
  /** the band at the top of a free account's screens: links to the paid features (none = no band) */
  band?(): HTMLElement | null;
  /** the page introducing the paid features, with the way to switch (none = no such page) */
  premiumPage?(): Promise<void>;
  /** a bar above every screen linking back to the operator's own site (none = no bar) */
  siteBar?(): HTMLElement | null;
  /** The operator's legal pages (terms, commercial-transactions notice, privacy) below every screen. */
  legalBar?(): HTMLElement | null;
  /** the footer of the signed-in screens: a copyright line and links to the operator's pages (none = the app name only) */
  footer?(): { copyright: string; links: { href: string; label: string }[]; siteTop?: string };
  /** where the device key is kept in the operator's own apps (Android Keystore, iOS Keychain); null / none = this browser (`before`) */
  deviceKeys?(before: DeviceKeyStore): DeviceKeyStore | null;
  /** #5584: this device's sign-in key in the operator's own app (master password + fingerprint, no second step); null / none = no such key */
  loginDevice?(): LoginDevice | null;
  /** what the operator keeps after the account is deleted, said in the last question before deleting (none = nothing is kept) */
  deleteNote?(): string | null;
  /** #4379: a screen waiting to be shown right after unlock (an AI app's connection request), or null */
  pendingPage?(): (() => Promise<void>) | null;
  /** #4442: the edition's fields of a new support request besides subject and message (the kind), or null = none */
  supportFields?(): Promise<{ el: HTMLElement; values: () => Record<string, string>; under: HTMLElement | null } | null>;
  /** #4379: the apps connected to the remote MCP by OAuth, on the "AI agent access" screen (none = no such apps) */
  mcpApps?(): { el: HTMLElement; load: () => Promise<void> };
  /** #4379: who the /mcp address is for (none = apps that take a Bearer token only) */
  mcpConnectorNote?(): string;
}

export const selfEdition: WebEdition = {
  planSection: async () => null,
  pendingReturn: () => false,
  ownDomains: async () => null,
  attachRefused: () => "This server does not take more files.",
};
