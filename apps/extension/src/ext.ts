// The slice of the WebExtension API this extension uses, typed by hand so the
// build needs no @types package. Firefox exposes promise-based `browser`;
// Chrome (MV3) exposes promise-based `chrome`. Both shapes match below.

export interface Port {
  name: string;
  sender?: import("./protocol.ts").SenderLike;
  postMessage(msg: unknown): void;
  disconnect(): void;
  onMessage: { addListener(cb: (msg: unknown, port: Port) => void): void };
  onDisconnect: { addListener(cb: (port: Port) => void): void };
}

export interface Tab {
  id?: number;
  url?: string;
  active?: boolean;
  windowId?: number;
}

export interface RegisteredScript {
  id: string;
  js: string[];
  matches: string[];
  runAt: "document_start" | "document_idle";
  allFrames: boolean;
  world: "MAIN" | "ISOLATED";
  persistAcrossSessions?: boolean;
}

export interface InjectionResult<T> {
  frameId: number;
  result?: T;
}

interface Event<F> {
  addListener(cb: F): void;
}

export interface Ext {
  runtime: {
    id: string;
    getURL(path: string): string;
    connect(info: { name: string }): Port;
    onConnect: Event<(port: Port) => void>;
    getPlatformInfo(): Promise<unknown>;
    getContexts?(filter: { contextTypes: string[] }): Promise<unknown[]>;
    openOptionsPage(): Promise<void>;
    /** #2205: "install" opens the recommended-setting card */
    onInstalled?: Event<(d: { reason: string }) => void>;
    /** #5169: the browser (its profile) started: the first pages may load before the registered scripts are in */
    onStartup?: Event<() => void>;
    /** #3367: this copy's version and (set by the store) where it updates from */
    getManifest?(): { version: string; update_url?: string };
    /** #3367: asks the browser to look for an update now (Chrome, Edge; not Firefox or Safari) */
    requestUpdateCheck?(): Promise<{ status: "throttled" | "no_update" | "update_available"; version?: string }>;
    onUpdateAvailable?: Event<(d: { version: string }) => void>;
    reload?(): void;
  };
  tabs: {
    /** 監査 T-13: a tab of the instance finished loading (its URL is visible: the instance is a granted host) */
    onUpdated?: Event<(tabId: number, info: { status?: string }, tab: Tab) => void>;
    onRemoved?: Event<(tabId: number) => void>;
    query(q: { active?: boolean; currentWindow?: boolean; lastFocusedWindow?: boolean }): Promise<Tab[]>;
    get(id: number): Promise<Tab>;
    create(p: { url: string }): Promise<Tab>;
    update(id: number, d: { active: boolean }): Promise<unknown>;
  };
  scripting: {
    executeScript<T>(details: {
      target: { tabId: number; allFrames?: boolean; frameIds?: number[] };
      files?: string[];
      func?: (...args: never[]) => T;
      args?: unknown[];
      world?: "ISOLATED";
    }): Promise<InjectionResult<T>[]>;
    registerContentScripts(scripts: RegisteredScript[]): Promise<void>;
    unregisterContentScripts(filter?: { ids: string[] }): Promise<void>;
    getRegisteredContentScripts(filter?: { ids: string[] }): Promise<{ id: string }[]>;
  };
  windows: {
    create(d: { url: string; type: "popup"; width: number; height: number; focused?: boolean }): Promise<{ id?: number }>;
    remove(id: number): Promise<void>;
    update(id: number, d: { focused: boolean }): Promise<unknown>;
    onRemoved: Event<(id: number) => void>;
  };
  storage: {
    local: {
      get(keys: string[]): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string | string[]): Promise<void>;
    };
    /** #2446: in memory only (gone when the browser closes); the popup keeps its unsaved new login here */
    session?: {
      get(keys: string[]): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string | string[]): Promise<void>;
    };
    /** #2906: the company's policy (chrome.storage.managed); read-only, absent in Safari */
    managed?: {
      get(keys: string[]): Promise<Record<string, unknown>>;
    };
    onChanged: Event<(changes: Record<string, unknown>, area: string) => void>;
  };
  permissions: {
    onAdded?: Event<(p: { origins?: string[] }) => void>;
    onRemoved?: Event<(p: { origins?: string[] }) => void>;
    request(p: { origins: string[] }): Promise<boolean>;
    contains(p: { origins: string[] }): Promise<boolean>;
    remove(p: { origins: string[] }): Promise<boolean>;
  };
  /** Missing in Safari: there the auto-lock alarm alone locks the vault. */
  idle?: {
    setDetectionInterval(seconds: number): void;
    queryState(seconds: number): Promise<"active" | "idle" | "locked">;
    onStateChanged: Event<(state: "active" | "idle" | "locked") => void>;
  };
  alarms: {
    create(name: string, info: { delayInMinutes?: number; periodInMinutes?: number }): void;
    clear(name: string): Promise<boolean>;
    onAlarm: Event<(alarm: { name: string }) => void>;
  };
  commands?: {
    onCommand: Event<(command: string, tab?: Tab) => void>;
  };
  action?: {
    openPopup?(): Promise<void>;
    setBadgeText(d: { text: string; tabId?: number }): Promise<void>;
    setBadgeBackgroundColor?(d: { color: string; tabId?: number }): Promise<void>;
    setTitle?(d: { title: string; tabId?: number }): Promise<void>;
  };
  offscreen?: {
    createDocument(p: { url: string; reasons: string[]; justification: string }): Promise<void>;
    closeDocument(): Promise<void>;
  };
}

const g = globalThis as unknown as { browser?: Ext; chrome?: Ext };
/** `browser` on Firefox, `chrome` on Chromium. */
export const ext: Ext = (g.browser ?? g.chrome)!;

/**
 * URLs of the extension's own pages allowed to talk to the background: the
 * popup and the passkey approval window. The options page writes settings to storage and never needs a
 * secret, so it gets no channel.
 */
export const uiPages = (): string[] => [ext.runtime.getURL("popup.html"), ext.runtime.getURL("passkey.html")];
