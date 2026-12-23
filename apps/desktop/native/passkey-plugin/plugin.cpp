// CAP SECURITY passkey plugin for Windows 11 (#1672).
//
// Windows (webauthn.dll) activates this exe as a COM server ("-PluginActivated") when a site or app asks for a
// passkey and the user picks CAP SECURITY. It checks the request is really from Windows (op signature against
// the key Windows gave at registration), decodes it, and hands it as one JSON line to the CAP SECURITY desktop
// app over the named pipe \\.\pipe\cap-security-passkey-<USERNAME> (apps/desktop/src/ospasskey.mjs). The app
// shows the vault window (/passkey), the user picks or saves the passkey there and the app signs; the answer
// comes back as one JSON line and is encoded here into the CTAP response Windows expects.
// Keys never live in this exe: it only relays. The pipe server is checked to be the registered app exe.
//
//   cap-passkey-plugin.exe -PluginActivated     COM server (started by Windows)
//   cap-passkey-plugin.exe register [appExe]    add CAP SECURITY as a passkey provider (needs package identity)
//   cap-passkey-plugin.exe unregister
//   cap-passkey-plugin.exe state                prints enabled|disabled|absent (exit 0 only when enabled)
//   cap-passkey-plugin.exe install <msix> <dir> register the sparse package (identity) with external content in dir
//   cap-passkey-plugin.exe uninstall-package
//   cap-passkey-plugin.exe trust-cert <cer>     dev builds only: put the dev certificate in Trusted People (UAC)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ncrypt.h>
#include <bcrypt.h>
#include <psapi.h>
#include <shellapi.h>
#include <webauthn.h>
#include <webauthnplugin.h>
#include <pluginauthenticator.h>
#include <mutex>
#include <set>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Management.Deployment.h>
#include <atomic>
#include <string>
#include <vector>
#include <map>
#include <cstdio>

#pragma comment(lib, "webauthn.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "windowsapp.lib")

// {bd2b8e6e-9fcc-4708-8e5e-1574578bfcc8}
static const CLSID CLSID_CapPasskey = {0xbd2b8e6e, 0x9fcc, 0x4708, {0x8e, 0x5e, 0x15, 0x74, 0x57, 0x8b, 0xfc, 0xc8}};
static const wchar_t* REG_PATH = L"Software\\CAPSecurity\\Passkey";
static const wchar_t* PACKAGE_FAMILY_PREFIX = L"CAPLOGUE.CAPSECURITY.Passkey";

// ---------- small helpers ----------
static std::string utf8(const wchar_t* w) {
  if (!w || !*w) return {};
  int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
  std::string s(n > 0 ? n - 1 : 0, '\0');
  if (n > 1) WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
  return s;
}
static std::wstring wide(const std::string& s) {
  if (s.empty()) return {};
  int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
  std::wstring w(n, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
  return w;
}
static const char* B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static std::string b64u(const BYTE* p, size_t n) {
  std::string o;
  for (size_t i = 0; i < n; i += 3) {
    unsigned v = p[i] << 16 | (i + 1 < n ? p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
    o += B64[v >> 18 & 63];
    o += B64[v >> 12 & 63];
    if (i + 1 < n) o += B64[v >> 6 & 63];
    if (i + 2 < n) o += B64[v & 63];
  }
  return o;
}
static bool unb64u(const std::string& s, std::vector<BYTE>& out) {
  out.clear();
  unsigned v = 0;
  int bits = 0;
  for (char c : s) {
    const char* f = c ? strchr(B64, c) : nullptr;
    if (!f) return false;
    v = v << 6 | (unsigned)(f - B64);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back((BYTE)(v >> bits & 0xff));
    }
  }
  return true;
}
static std::string jstr(const std::string& s) {
  std::string o = "\"";
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
    else if (c < 0x20) { char b[8]; sprintf_s(b, "\\u%04x", c); o += b; }
    else o += (char)c;
  }
  return o + "\"";
}
// The answer line is a flat JSON object of strings and booleans (ospasskey.mjs answerCreate/answerGet).
static bool parseFlat(const std::string& s, std::map<std::string, std::string>& m) {
  size_t i = s.find('{');
  if (i == std::string::npos) return false;
  ++i;
  auto ws = [&] { while (i < s.size() && isspace((unsigned char)s[i])) ++i; };
  auto str = [&](std::string& o) -> bool {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    o.clear();
    while (i < s.size() && s[i] != '"') {
      if (s[i] == '\\' && i + 1 < s.size()) {
        char e = s[++i];
        if (e == 'u' && i + 4 < s.size()) {
          unsigned cp = strtoul(s.substr(i + 1, 4).c_str(), nullptr, 16);
          i += 4;
          wchar_t wc[2] = {(wchar_t)cp, 0};
          o += utf8(wc);
        } else o += e == 'n' ? '\n' : e == 't' ? '\t' : e;
      } else o += s[i];
      ++i;
    }
    if (i >= s.size()) return false;
    ++i;
    return true;
  };
  for (;;) {
    ws();
    if (i < s.size() && s[i] == '}') return true;
    std::string k, v;
    if (!str(k)) return false;
    ws();
    if (i >= s.size() || s[i] != ':') return false;
    ++i;
    ws();
    if (i < s.size() && s[i] == '"') {
      if (!str(v)) return false;
    } else {
      size_t j = i;
      while (j < s.size() && s[j] != ',' && s[j] != '}') ++j;
      v = s.substr(i, j - i);
      while (!v.empty() && isspace((unsigned char)v.back())) v.pop_back();
      i = j;
    }
    m[k] = v;
    ws();
    if (i < s.size() && s[i] == ',') { ++i; continue; }
    if (i < s.size() && s[i] == '}') return true;
    return false;
  }
}
static std::wstring regStr(const wchar_t* name) {
  wchar_t buf[MAX_PATH * 2] = {};
  DWORD cb = sizeof(buf) - sizeof(wchar_t);
  if (RegGetValueW(HKEY_CURRENT_USER, REG_PATH, name, RRF_RT_REG_SZ, nullptr, buf, &cb) != ERROR_SUCCESS) return {};
  return buf;
}
static std::vector<BYTE> regBin(const wchar_t* name) {
  DWORD cb = 0;
  if (RegGetValueW(HKEY_CURRENT_USER, REG_PATH, name, RRF_RT_REG_BINARY, nullptr, nullptr, &cb) != ERROR_SUCCESS || !cb) return {};
  std::vector<BYTE> v(cb);
  if (RegGetValueW(HKEY_CURRENT_USER, REG_PATH, name, RRF_RT_REG_BINARY, nullptr, v.data(), &cb) != ERROR_SUCCESS) return {};
  v.resize(cb);
  return v;
}
static LSTATUS regSet(const wchar_t* name, DWORD type, const void* p, DWORD cb) {
  HKEY k;
  LSTATUS r = RegCreateKeyExW(HKEY_CURRENT_USER, REG_PATH, 0, nullptr, 0, KEY_WRITE, nullptr, &k, nullptr);
  if (r) return r;
  r = RegSetValueExW(k, name, 0, type, (const BYTE*)p, cb);
  RegCloseKey(k);
  return r;
}
static std::wstring procPath(DWORD pid) {
  std::wstring out;
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h) return out;
  wchar_t buf[MAX_PATH * 2];
  DWORD n = MAX_PATH * 2;
  if (QueryFullProcessImageNameW(h, 0, buf, &n)) out.assign(buf, n);
  CloseHandle(h);
  return out;
}
static void logLine(const std::string& s) {
  wchar_t dir[MAX_PATH];
  if (!GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH)) return;
  std::wstring d = std::wstring(dir) + L"\\CAP SECURITY";
  CreateDirectoryW(d.c_str(), nullptr);  // the log is the first file in it on a PC where the app never wrote here
  std::wstring p = d + L"\\passkey-plugin.log";
  HANDLE h = CreateFileW(p.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
  if (h == INVALID_HANDLE_VALUE) return;
  SYSTEMTIME t;
  GetLocalTime(&t);
  char b[64];
  sprintf_s(b, "%04d-%02d-%02d %02d:%02d:%02d ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
  std::string line = b + s + "\r\n";
  DWORD w;
  WriteFile(h, line.data(), (DWORD)line.size(), &w, nullptr);
  CloseHandle(h);
}

// ---------- request signature (the request really came from Windows) ----------
static HRESULT verifyOp(const BYTE* data, DWORD cb, const BYTE* sig, DWORD cbSig) {
  std::vector<BYTE> key = regBin(L"OpSignPubKey");
  if (key.size() < sizeof(BCRYPT_KEY_BLOB)) return NTE_BAD_KEY;
  NCRYPT_PROV_HANDLE prov = 0;
  NCRYPT_KEY_HANDLE k = 0;
  HRESULT hr = NCryptOpenStorageProvider(&prov, nullptr, 0);
  if (FAILED(hr)) return hr;
  hr = NCryptImportKey(prov, 0, BCRYPT_PUBLIC_KEY_BLOB, nullptr, &k, key.data(), (DWORD)key.size(), 0);
  if (SUCCEEDED(hr)) {
    BYTE hash[32];
    NTSTATUS st = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, (PUCHAR)data, cb, hash, sizeof(hash));
    if (st < 0) hr = HRESULT_FROM_NT(st);
    else {
      BCRYPT_PSS_PADDING_INFO pss = {BCRYPT_SHA256_ALGORITHM, 32};
      bool rsa = ((BCRYPT_KEY_BLOB*)key.data())->Magic == BCRYPT_RSAPUBLIC_MAGIC;
      hr = NCryptVerifySignature(k, rsa ? &pss : nullptr, hash, sizeof(hash), (PBYTE)sig, cbSig, rsa ? BCRYPT_PAD_PSS : 0);
    }
    NCryptFreeObject(k);
  }
  NCryptFreeObject(prov);
  return hr;
}

// ---------- the pipe to the desktop app ----------
// #2468: one pipe per Windows transaction. Windows can run a page's autofill get and the explicit get side by side
// and cancels them by transactionId; one shared pipe let the late cancel of the first close the second.
static std::mutex g_mx;
static std::map<std::string, HANDLE> g_pipes;
static std::set<std::string> g_cancelled;  // cancelled before its pipe was open
static std::string txnKey(const GUID& g) {
  char b[40];
  snprintf(b, sizeof b, "%08lx-%04x-%04x-%02x%02x", (unsigned long)g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1]);
  return std::string(b) + std::string((const char*)g.Data4 + 2, 6);
}
static std::atomic<LONG> g_busy{0};
static std::atomic<ULONGLONG> g_last{0};

static std::wstring pipeName() {
  wchar_t u[256] = L"user";
  GetEnvironmentVariableW(L"USERNAME", u, 256);
  std::wstring s = u;
  for (auto& c : s)
    if (!(iswalnum(c) && c < 128) && c != L'_' && c != L'.' && c != L'-') c = L'_';
  return L"\\\\.\\pipe\\cap-security-passkey-" + s;
}
static bool samePath(const std::wstring& a, const std::wstring& b) {
  return !a.empty() && CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}
// Opens the pipe; starts the app when it is not running (the path written by `register`).
static HANDLE openPipe(bool checkApp = true) {
  std::wstring name = pipeName(), app = checkApp ? regStr(L"App") : L"";
  bool launched = false;
  for (int i = 0; i < 100; ++i) {  // ~20 s
    HANDLE h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
      ULONG pid = 0;
      GetNamedPipeServerProcessId(h, &pid);
      std::wstring who = procPath(pid);
      if (!app.empty() && !samePath(who, app)) {
        logLine("pipe server is not the registered app: " + utf8(who.c_str()));
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
      }
      AllowSetForegroundWindow(pid);
      return h;
    }
    if (GetLastError() == ERROR_PIPE_BUSY) WaitNamedPipeW(name.c_str(), 200);
    else {
      if (!launched && checkApp && !app.empty()) {
        launched = true;
        STARTUPINFOW si = {sizeof(si)};
        PROCESS_INFORMATION pi = {};
        std::wstring cmd = L"\"" + app + L"\"";
        if (CreateProcessW(app.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
          AllowSetForegroundWindow(pi.dwProcessId);
          CloseHandle(pi.hThread);
          CloseHandle(pi.hProcess);
        }
      }
      Sleep(200);
    }
  }
  return INVALID_HANDLE_VALUE;
}
static bool ioWait(HANDLE h, OVERLAPPED& ov, BOOL ok, DWORD& n) {
  if (!ok && GetLastError() != ERROR_IO_PENDING) return false;
  return GetOverlappedResult(h, &ov, &n, TRUE) != FALSE;
}
// One JSON line out, one back. CancelOperation closes this transaction's pipe, which the app reads as "cancelled".
// txn "" = the pipe-test command (no Windows transaction; it also skips the registered-app check: it carries no
// request from Windows, only the line given on the command line).
static bool ask(const std::string& line, std::map<std::string, std::string>& answer, const std::string& txn = "") {
  HANDLE h = openPipe(!txn.empty());
  if (h == INVALID_HANDLE_VALUE) return false;
  if (!txn.empty()) {
    std::lock_guard<std::mutex> l(g_mx);
    if (g_cancelled.erase(txn)) {
      CloseHandle(h);
      return false;
    }
    g_pipes[txn] = h;
  }
  OVERLAPPED ov = {};
  ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  std::string out = line + "\n", in;
  DWORD n = 0;
  bool ok = ioWait(h, ov, WriteFile(h, out.data(), (DWORD)out.size(), nullptr, &ov), n);
  char buf[4096];
  while (ok && in.find('\n') == std::string::npos && in.size() < 256 * 1024) {
    ResetEvent(ov.hEvent);
    ok = ioWait(h, ov, ReadFile(h, buf, sizeof(buf), nullptr, &ov), n) && n > 0;
    if (ok) in.append(buf, n);
  }
  bool mine = txn.empty();
  if (!mine) {
    std::lock_guard<std::mutex> l(g_mx);
    auto it = g_pipes.find(txn);
    if (it != g_pipes.end() && it->second == h) {
      g_pipes.erase(it);
      mine = true;
    }
  }
  if (mine) CloseHandle(h);  // else the cancel closed it
  CloseHandle(ov.hEvent);
  return ok && parseFlat(in, answer);
}
static HRESULT answerError(const std::map<std::string, std::string>& a) {
  auto e = a.find("error");
  if (e != a.end() && e->second == "InvalidStateError") return NTE_EXISTS;
  return NTE_USER_CANCELLED;
}
// #2531: the request's hWnd is only the window to show the sign-in window over. Chromium (Chrome, Edge) passes the
// foreground window, so with a terminal in front the log said WindowsTerminal.exe. The app that asked is the one that
// called webauthn.dll: the hWnd's process when it has webauthn.dll loaded, else the topmost window (Z order) whose process
// has it. Our own app (CAP SECURITY.exe, a Chromium too) and this exe are skipped. Only for the log and the "Asked by" line.
static std::wstring baseName(const std::wstring& p) {
  size_t s = p.find_last_of(L"\\/");
  return s == std::wstring::npos ? p : p.substr(s + 1);
}
static bool usesWebAuthn(DWORD pid) {
  HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (!h) return false;
  HMODULE mods[1024];
  DWORD need = 0;
  bool found = false;
  if (EnumProcessModulesEx(h, mods, sizeof(mods), &need, LIST_MODULES_ALL)) {
    DWORD n = (std::min)(need, (DWORD)sizeof(mods)) / sizeof(HMODULE);
    wchar_t name[MAX_PATH];
    for (DWORD i = 0; i < n && !found; ++i)
      if (GetModuleBaseNameW(h, mods[i], name, MAX_PATH) && _wcsicmp(name, L"webauthn.dll") == 0) found = true;
  }
  CloseHandle(h);
  return found;
}
static bool notCaller(DWORD pid) {
  if (!pid || pid == GetCurrentProcessId()) return true;
  std::wstring b = baseName(procPath(pid));
  return b.empty() || _wcsicmp(b.c_str(), L"CAP SECURITY.exe") == 0 || _wcsicmp(b.c_str(), L"cap-passkey-plugin.exe") == 0;
}
struct CallerScan { std::map<DWORD, bool> seen; DWORD found = 0; };
static BOOL CALLBACK scanWindow(HWND w, LPARAM lp) {
  auto* s = reinterpret_cast<CallerScan*>(lp);
  if (!IsWindowVisible(w) || GetWindow(w, GW_OWNER)) return TRUE;
  DWORD pid = 0;
  GetWindowThreadProcessId(w, &pid);
  if (s->seen.count(pid)) return TRUE;
  bool hit = !notCaller(pid) && usesWebAuthn(pid);
  s->seen[pid] = hit;
  if (!hit) return TRUE;
  s->found = pid;
  return FALSE;
}
static std::string callerOf(HWND w) {
  DWORD pid = 0;
  if (w) GetWindowThreadProcessId(w, &pid);
  if (pid && !notCaller(pid) && usesWebAuthn(pid)) return utf8(baseName(procPath(pid)).c_str());
  CallerScan s;
  EnumWindows(scanWindow, reinterpret_cast<LPARAM>(&s));  // top to bottom
  // no process with webauthn.dll to be seen: say nothing rather than name the window in front (not the asker)
  return s.found ? utf8(baseName(procPath(s.found)).c_str()) : std::string();
}
static std::string credList(const WEBAUTHN_CREDENTIAL_LIST& l) {
  std::string o = "[";
  for (DWORD i = 0; i < l.cCredentials && l.ppCredentials; ++i) {
    auto c = l.ppCredentials[i];
    if (!c || !c->pbId) continue;
    if (o.size() > 1) o += ",";
    o += jstr(b64u(c->pbId, c->cbId));
  }
  return o + "]";
}

// ---------- telling Windows which passkeys the vault holds ----------
// #1672: Windows lists a plugin's passkeys in its sign-in window only when they were added with
// WebAuthNPluginAuthenticatorAddCredentials (ids and names only: the private keys stay in the vault).
struct CredMeta { std::vector<BYTE> id, user; std::wstring rpId, rpName, userName, displayName; };
static HRESULT addCreds(std::vector<CredMeta>& cs) {
  if (cs.empty()) return S_OK;
  std::vector<WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS> d(cs.size());
  for (size_t i = 0; i < cs.size(); ++i) {
    auto& c = cs[i];
    d[i] = {};
    d[i].cbCredentialId = (DWORD)c.id.size();
    d[i].pbCredentialId = c.id.data();
    d[i].pwszRpId = c.rpId.c_str();
    d[i].pwszRpName = c.rpName.c_str();
    d[i].cbUserId = (DWORD)c.user.size();
    d[i].pbUserId = c.user.data();
    d[i].pwszUserName = c.userName.c_str();
    d[i].pwszUserDisplayName = c.displayName.c_str();
  }
  return WebAuthNPluginAuthenticatorAddCredentials(CLSID_CapPasskey, (DWORD)d.size(), d.data());
}
// sync: one flat JSON a line on stdin {credentialId,rpId,rpName,userHandle,userName,userDisplayName}; replaces the list
static int doSync() {
  std::vector<CredMeta> cs;
  char buf[8192];
  while (fgets(buf, sizeof buf, stdin)) {
    std::string line(buf);
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
    if (line.empty()) continue;
    std::map<std::string, std::string> m;
    if (!parseFlat(line, m)) continue;
    CredMeta c;
    if (!unb64u(m["credentialId"], c.id) || c.id.empty() || m["rpId"].empty()) continue;
    unb64u(m["userHandle"], c.user);
    c.rpId = wide(m["rpId"]);
    c.rpName = wide(m["rpName"].empty() ? m["rpId"] : m["rpName"]);
    c.userName = wide(m["userName"]);
    c.displayName = wide(m["userDisplayName"].empty() ? m["userName"] : m["userDisplayName"]);
    cs.push_back(std::move(c));
  }
  HRESULT r1 = WebAuthNPluginAuthenticatorRemoveAllCredentials(CLSID_CapPasskey);
  HRESULT r2 = addCreds(cs);
  char msg[96];
  snprintf(msg, sizeof msg, "sync %zu remove=0x%08lx add=0x%08lx", cs.size(), (unsigned long)r1, (unsigned long)r2);
  logLine(msg);
  printf("%s\n", msg);
  return SUCCEEDED(r2) ? 0 : 2;
}

// ---------- the operations ----------
// #2450: the request line for the app, from Windows' decoded MakeCredential request (also used by `decode-make`)
static std::string makeLine(PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST r, const std::string& caller) {
  std::string algs = "[";
  for (DWORD i = 0; i < r->WebAuthNCredentialParameters.cCredentialParameters; ++i) {
    if (algs.size() > 1) algs += ",";
    algs += std::to_string(r->WebAuthNCredentialParameters.pCredentialParameters[i].lAlg);
  }
  algs += "]";
  auto u = r->pUserInformation;
  return "{\"v\":1,\"op\":\"create\",\"rpId\":" + jstr(std::string((char*)r->pbRpId, r->cbRpId)) +
                     ",\"rpName\":" + jstr(r->pRpInformation ? utf8(r->pRpInformation->pwszName) : "") +
                     ",\"userId\":" + jstr(u && u->pbId ? b64u(u->pbId, u->cbId) : "") +
                     ",\"userName\":" + jstr(u ? utf8(u->pwszName) : "") +
                     ",\"userDisplayName\":" + jstr(u ? utf8(u->pwszDisplayName) : "") +
                     ",\"clientDataHash\":" + jstr(b64u(r->pbClientDataHash, r->cbClientDataHash)) + ",\"algs\":" + algs +
                     ",\"exclude\":" + credList(r->CredentialList) + ",\"caller\":" + jstr(caller) + "}";
}
static HRESULT doMake(PCWEBAUTHN_PLUGIN_OPERATION_REQUEST req, PWEBAUTHN_PLUGIN_OPERATION_RESPONSE resp) {
  PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST r = nullptr;
  HRESULT hr = WebAuthNDecodeMakeCredentialRequest(req->cbEncodedRequest, req->pbEncodedRequest, &r);
  if (FAILED(hr)) return hr;
  auto u = r->pUserInformation;
  std::string line = makeLine(r, callerOf(req->hWnd));
  CredMeta meta;
  meta.rpId = wide(std::string((char*)r->pbRpId, r->cbRpId));
  meta.rpName = r->pRpInformation && r->pRpInformation->pwszName ? r->pRpInformation->pwszName : meta.rpId;
  if (u && u->pbId) meta.user.assign(u->pbId, u->pbId + u->cbId);
  meta.userName = u && u->pwszName ? u->pwszName : L"";
  meta.displayName = u && u->pwszDisplayName ? u->pwszDisplayName : meta.userName;
  WebAuthNFreeDecodedMakeCredentialRequest(r);
  std::map<std::string, std::string> a;
  if (!ask(line, a, txnKey(req->transactionId))) return NTE_USER_CANCELLED;
  if (a["ok"] != "true") return answerError(a);
  std::vector<BYTE> authData;
  if (!unb64u(a["authenticatorData"], authData) || authData.size() < 37) return NTE_BAD_DATA;
  WEBAUTHN_CREDENTIAL_ATTESTATION att = {};
  att.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_CURRENT_VERSION;
  att.pwszFormatType = WEBAUTHN_ATTESTATION_TYPE_NONE;
  att.cbAuthenticatorData = (DWORD)authData.size();
  att.pbAuthenticatorData = authData.data();
  DWORD cb = 0;
  BYTE* pb = nullptr;
  hr = WebAuthNEncodeMakeCredentialResponse(&att, &cb, &pb);
  if (FAILED(hr)) return hr;
  resp->cbEncodedResponse = cb;
  resp->pbEncodedResponse = pb;
  if (unb64u(a["credentialId"], meta.id) && !meta.id.empty()) {
    std::vector<CredMeta> one{meta};
    char msg[64];
    snprintf(msg, sizeof msg, "create added 0x%08lx", (unsigned long)addCreds(one));
    logLine(msg);
  }
  return S_OK;
}
static HRESULT doGet(PCWEBAUTHN_PLUGIN_OPERATION_REQUEST req, PWEBAUTHN_PLUGIN_OPERATION_RESPONSE resp) {
  PWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST r = nullptr;
  HRESULT hr = WebAuthNDecodeGetAssertionRequest(req->cbEncodedRequest, req->pbEncodedRequest, &r);
  if (FAILED(hr)) return hr;
  std::string line = "{\"v\":1,\"op\":\"get\",\"rpId\":" + jstr(std::string((char*)r->pbRpId, r->cbRpId)) +
                     ",\"clientDataHash\":" + jstr(b64u(r->pbClientDataHash, r->cbClientDataHash)) +
                     ",\"allow\":" + credList(r->CredentialList) + ",\"caller\":" + jstr(callerOf(req->hWnd)) + "}";
  WebAuthNFreeDecodedGetAssertionRequest(r);
  std::map<std::string, std::string> a;
  if (!ask(line, a, txnKey(req->transactionId))) return NTE_USER_CANCELLED;
  if (a["ok"] != "true") return answerError(a);
  std::vector<BYTE> authData, sig, id, uh;
  if (!unb64u(a["authenticatorData"], authData) || !unb64u(a["signature"], sig) || !unb64u(a["credentialId"], id) ||
      !unb64u(a["userHandle"], uh) || authData.size() < 37 || sig.empty() || id.empty())
    return NTE_BAD_DATA;
  std::wstring name = wide(a["userName"]), disp = wide(a["userDisplayName"]);
  WEBAUTHN_USER_ENTITY_INFORMATION user = {};
  user.dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION;
  user.cbId = (DWORD)uh.size();
  user.pbId = uh.data();
  user.pwszName = name.c_str();
  user.pwszDisplayName = disp.c_str();
  WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE g = {};
  g.WebAuthNAssertion.dwVersion = WEBAUTHN_ASSERTION_CURRENT_VERSION;
  g.WebAuthNAssertion.Credential.dwVersion = WEBAUTHN_CREDENTIAL_CURRENT_VERSION;
  g.WebAuthNAssertion.Credential.cbId = (DWORD)id.size();
  g.WebAuthNAssertion.Credential.pbId = id.data();
  g.WebAuthNAssertion.Credential.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
  g.WebAuthNAssertion.cbAuthenticatorData = (DWORD)authData.size();
  g.WebAuthNAssertion.pbAuthenticatorData = authData.data();
  g.WebAuthNAssertion.cbSignature = (DWORD)sig.size();
  g.WebAuthNAssertion.pbSignature = sig.data();
  g.WebAuthNAssertion.cbUserId = user.cbId;
  g.WebAuthNAssertion.pbUserId = user.pbId;
  g.pUserInformation = uh.empty() ? nullptr : &user;
  g.dwNumberOfCredentials = 1;
  DWORD cb = 0;
  BYTE* pb = nullptr;
  hr = WebAuthNEncodeGetAssertionResponse(&g, &cb, &pb);
  if (FAILED(hr)) return hr;
  resp->cbEncodedResponse = cb;
  resp->pbEncodedResponse = pb;
  return S_OK;
}

// ---------- COM ----------
struct Busy {
  Busy() { ++g_busy; g_last = GetTickCount64(); }
  ~Busy() { --g_busy; g_last = GetTickCount64(); }
};
static HRESULT run(PCWEBAUTHN_PLUGIN_OPERATION_REQUEST req, PWEBAUTHN_PLUGIN_OPERATION_RESPONSE resp, bool make) {
  Busy b;
  if (!req || !resp || !req->pbEncodedRequest) return E_INVALIDARG;
  HRESULT hr = verifyOp(req->pbEncodedRequest, req->cbEncodedRequest, req->pbRequestSignature, req->cbRequestSignature);
  if (FAILED(hr)) {
    logLine("request signature refused " + std::to_string(hr));
    return NTE_BAD_SIGNATURE;
  }
  logLine(std::string(make ? "create " : "get ") + "start " + txnKey(req->transactionId).substr(0, 8));
  try {
    hr = make ? doMake(req, resp) : doGet(req, resp);
  } catch (...) {
    hr = E_FAIL;
  }
  {
    std::lock_guard<std::mutex> l(g_mx);
    g_cancelled.erase(txnKey(req->transactionId));
  }
  logLine(std::string(make ? "create " : "get ") + (SUCCEEDED(hr) ? "ok" : "refused " + std::to_string(hr)));
  return hr;
}
static void cancelPipe(const GUID& txn) {
  std::string k = txnKey(txn);
  HANDLE h = INVALID_HANDLE_VALUE;
  {
    std::lock_guard<std::mutex> l(g_mx);
    auto it = g_pipes.find(k);
    if (it != g_pipes.end()) {
      h = it->second;
      g_pipes.erase(it);
    } else if (g_busy > 0) {
      g_cancelled.insert(k);  // its pipe is still opening (the app may be starting)
    }
  }
  logLine(std::string("cancel ") + k.substr(0, 8) + (h != INVALID_HANDLE_VALUE ? " pipe" : " none"));
  if (h != INVALID_HANDLE_VALUE) {
    CancelIoEx(h, nullptr);
    CloseHandle(h);
  }
}

struct Plugin : IPluginAuthenticator, EXPERIMENTAL_IPluginAuthenticator {
  std::atomic<ULONG> refs{1};
  STDMETHODIMP QueryInterface(REFIID iid, void** pp) override {
    if (!pp) return E_POINTER;
    if (iid == IID_IUnknown || iid == __uuidof(IPluginAuthenticator)) *pp = static_cast<IPluginAuthenticator*>(this);
    else if (iid == __uuidof(EXPERIMENTAL_IPluginAuthenticator)) *pp = static_cast<EXPERIMENTAL_IPluginAuthenticator*>(this);
    else { *pp = nullptr; return E_NOINTERFACE; }
    AddRef();
    return S_OK;
  }
  STDMETHODIMP_(ULONG) AddRef() override { return ++refs; }
  STDMETHODIMP_(ULONG) Release() override {
    ULONG n = --refs;
    if (!n) delete this;
    return n;
  }
  STDMETHODIMP MakeCredential(PCWEBAUTHN_PLUGIN_OPERATION_REQUEST q, PWEBAUTHN_PLUGIN_OPERATION_RESPONSE r) override { return run(q, r, true); }
  STDMETHODIMP GetAssertion(PCWEBAUTHN_PLUGIN_OPERATION_REQUEST q, PWEBAUTHN_PLUGIN_OPERATION_RESPONSE r) override { return run(q, r, false); }
  STDMETHODIMP CancelOperation(PCWEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST c) override {
    if (c) cancelPipe(c->transactionId);
    return S_OK;
  }
  STDMETHODIMP GetLockStatus(PLUGIN_LOCK_STATUS* s) override {
    if (!s) return E_POINTER;
    *s = PluginUnlocked;  // the vault window asks for the unlock itself when the user picks CAP SECURITY
    return S_OK;
  }
  // The pre-release interface: same request/response layout, response is allocated here.
  STDMETHODIMP EXPERIMENTAL_PluginMakeCredential(EXPERIMENTAL_PCWEBAUTHN_PLUGIN_OPERATION_REQUEST q, EXPERIMENTAL_PWEBAUTHN_PLUGIN_OPERATION_RESPONSE* r) override {
    return expRun(q, r, true);
  }
  STDMETHODIMP EXPERIMENTAL_PluginGetAssertion(EXPERIMENTAL_PCWEBAUTHN_PLUGIN_OPERATION_REQUEST q, EXPERIMENTAL_PWEBAUTHN_PLUGIN_OPERATION_RESPONSE* r) override {
    return expRun(q, r, false);
  }
  STDMETHODIMP EXPERIMENTAL_PluginCancelOperation(EXPERIMENTAL_PCWEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST c) override {
    if (c) cancelPipe(c->transactionId);
    return S_OK;
  }
  HRESULT expRun(EXPERIMENTAL_PCWEBAUTHN_PLUGIN_OPERATION_REQUEST q, EXPERIMENTAL_PWEBAUTHN_PLUGIN_OPERATION_RESPONSE* r, bool make) {
    if (!q || !r) return E_INVALIDARG;
    WEBAUTHN_PLUGIN_OPERATION_REQUEST req = {q->hWnd, q->transactionId, q->cbRequestSignature, q->pbRequestSignature,
                                             WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR, q->cbEncodedRequest, q->pbEncodedRequest};
    WEBAUTHN_PLUGIN_OPERATION_RESPONSE resp = {};
    HRESULT hr = run(&req, &resp, make);
    if (FAILED(hr)) return hr;
    auto out = (EXPERIMENTAL_PWEBAUTHN_PLUGIN_OPERATION_RESPONSE)CoTaskMemAlloc(sizeof(EXPERIMENTAL_WEBAUTHN_PLUGIN_OPERATION_RESPONSE));
    if (!out) return E_OUTOFMEMORY;
    out->cbEncodedResponse = resp.cbEncodedResponse;
    out->pbEncodedResponse = resp.pbEncodedResponse;
    *r = out;
    return S_OK;
  }
};
struct Factory : IClassFactory {
  STDMETHODIMP QueryInterface(REFIID iid, void** pp) override {
    if (iid == IID_IUnknown || iid == IID_IClassFactory) { *pp = this; return S_OK; }
    *pp = nullptr;
    return E_NOINTERFACE;
  }
  STDMETHODIMP_(ULONG) AddRef() override { return 2; }
  STDMETHODIMP_(ULONG) Release() override { return 1; }
  STDMETHODIMP CreateInstance(IUnknown* outer, REFIID iid, void** pp) override {
    if (outer) return CLASS_E_NOAGGREGATION;
    g_last = GetTickCount64();
    auto p = new Plugin();
    HRESULT hr = static_cast<IPluginAuthenticator*>(p)->QueryInterface(iid, pp);
    static_cast<IPluginAuthenticator*>(p)->Release();
    return hr;
  }
  STDMETHODIMP LockServer(BOOL) override { return S_OK; }
};

static int serve() {
  CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  static Factory f;
  DWORD cookie = 0;
  HRESULT hr = CoRegisterClassObject(CLSID_CapPasskey, &f, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
  if (FAILED(hr)) {
    logLine("CoRegisterClassObject " + std::to_string(hr));
    return 1;
  }
  g_last = GetTickCount64();
  // Windows starts us per need; leave after 3 idle minutes.
  while (g_busy > 0 || GetTickCount64() - g_last < 180000) Sleep(1000);
  CoRevokeClassObject(cookie);
  CoUninitialize();
  return 0;
}

// ---------- registration ----------
// authenticatorGetInfo: versions FIDO_2_0/2_1, aaguid (CAP SECURITY's own, as in the authenticator data the app
// writes - ospasskey.mjs AAGUID・core AAGUID_HEX 34b898b0-ae15-4955-9f26-2a4132c48afb, #2547), options rk/up/uv,
// transports internal, algorithms ES256.
static const BYTE kAaguid[16] = {0x34, 0xb8, 0x98, 0xb0, 0xae, 0x15, 0x49, 0x55, 0x9f, 0x26, 0x2a, 0x41, 0x32, 0xc4, 0x8a, 0xfb};
static std::vector<BYTE> getInfo() {
  std::vector<BYTE> v = {0xA5, 0x01, 0x82, 0x68, 'F', 'I', 'D', 'O', '_', '2', '_', '0', 0x68, 'F', 'I', 'D', 'O', '_', '2', '_', '1',
                         0x03, 0x50};
  v.insert(v.end(), kAaguid, kAaguid + 16);
  const BYTE rest[] = {0x04, 0xA3, 0x62, 'r', 'k', 0xF5, 0x62, 'u', 'p', 0xF5, 0x62, 'u', 'v', 0xF5, 0x09, 0x81, 0x68, 'i', 'n',
                       't', 'e', 'r', 'n', 'a', 'l', 0x0A, 0x81, 0xA2, 0x63, 'a', 'l', 'g', 0x26, 0x64, 't', 'y', 'p', 'e',
                       0x6A, 'p', 'u', 'b', 'l', 'i', 'c', '-', 'k', 'e', 'y'};
  v.insert(v.end(), rest, rest + sizeof(rest));
  return v;
}
static int doRegister(const wchar_t* app) {
  if (app && *app) regSet(L"App", REG_SZ, app, (DWORD)((wcslen(app) + 1) * sizeof(wchar_t)));
  auto info = getInfo();
  WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS o = {L"CAP SECURITY", CLSID_CapPasskey, L"vault.example.com", nullptr, nullptr,
                                                 (DWORD)info.size(), info.data(), 0, nullptr};
  PWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE r = nullptr;
  HRESULT hr = WebAuthNPluginAddAuthenticator(&o, &r);
  if (hr == NTE_EXISTS || hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
    // already added: the op key Windows gave the first time is still in the registry. If it was added with another
    // AAGUID (before #2547 all zeros), add it again so Windows hands sites the new authenticatorGetInfo
    std::vector<BYTE> had = regBin(L"Aaguid");
    bool same = had.size() == 16 && memcmp(had.data(), kAaguid, 16) == 0;
    if (same && !regBin(L"OpSignPubKey").empty()) { printf("already registered\n"); return 0; }
    WebAuthNPluginRemoveAuthenticator(CLSID_CapPasskey);
    hr = WebAuthNPluginAddAuthenticator(&o, &r);
  }
  if (FAILED(hr) || !r) {
    printf("register failed 0x%08lx\n", (unsigned long)hr);
    return 2;
  }
  regSet(L"OpSignPubKey", REG_BINARY, r->pbOpSignPubKey, r->cbOpSignPubKey);
  regSet(L"Aaguid", REG_BINARY, kAaguid, 16);
  WebAuthNPluginFreeAddAuthenticatorResponse(r);
  printf("registered\n");
  return 0;
}
static int doState() {
  AUTHENTICATOR_STATE s;
  HRESULT hr = WebAuthNPluginGetAuthenticatorState(CLSID_CapPasskey, &s);
  if (FAILED(hr)) { printf("absent 0x%08lx\n", (unsigned long)hr); return 3; }
  printf(s == AuthenticatorState_Enabled ? "enabled\n" : "disabled\n");
  return s == AuthenticatorState_Enabled ? 0 : 4;
}

// ---------- the sparse package (package identity for an unpackaged app) ----------
using namespace winrt::Windows::Management::Deployment;
using winrt::Windows::Foundation::Uri;
static int doInstall(const wchar_t* msix, const wchar_t* dir) {
  winrt::init_apartment();
  try {
    PackageManager pm;
    AddPackageOptions opt;
    opt.ExternalLocationUri(Uri(dir));
    auto res = pm.AddPackageByUriAsync(Uri(msix), opt).get();
    if (FAILED(res.ExtendedErrorCode())) {
      printf("install failed 0x%08lx %ls\n", (unsigned long)res.ExtendedErrorCode().value, res.ErrorText().c_str());
      return 2;
    }
  } catch (winrt::hresult_error const& e) {
    printf("install failed 0x%08lx %ls\n", (unsigned long)e.code().value, e.message().c_str());
    return 2;
  }
  printf("installed\n");
  return 0;
}
static int doUninstallPackage() {
  winrt::init_apartment();
  PackageManager pm;
  int n = 0;
  for (auto const& p : pm.FindPackagesForUser(L"")) {
    std::wstring fam = p.Id().FamilyName().c_str();
    if (fam.rfind(PACKAGE_FAMILY_PREFIX, 0) == 0) {
      pm.RemovePackageAsync(p.Id().FullName()).get();
      ++n;
    }
  }
  printf("removed %d\n", n);
  return 0;
}

// #2447: the exe is linked /SUBSYSTEM:WINDOWS so the COM activation (-PluginActivated) opens no window.
// The commands below still print: to the parent's pipes when it gave some (the desktop app, check.mjs,
// dev-setup.mjs), else to the console of the terminal they were typed in.
static void attachOutput() {
  HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
  if (out && out != INVALID_HANDLE_VALUE && GetFileType(out) != FILE_TYPE_UNKNOWN) return;
  if (!AttachConsole(ATTACH_PARENT_PROCESS)) return;
  FILE* f = nullptr;
  freopen_s(&f, "CONOUT$", "w", stdout);
  freopen_s(&f, "CONOUT$", "w", stderr);
}

int wmain(int argc, wchar_t** argv) {
  std::wstring a = argc > 1 ? argv[1] : L"";
  if (a == L"-PluginActivated" || a == L"/PluginActivated") return serve();
  attachOutput();
  if (a == L"register") return doRegister(argc > 2 ? argv[2] : nullptr);
  if (a == L"unregister") {
    HRESULT hr = WebAuthNPluginRemoveAuthenticator(CLSID_CapPasskey);
    RegDeleteKeyValueW(HKEY_CURRENT_USER, REG_PATH, L"OpSignPubKey");
    printf("unregister 0x%08lx\n", (unsigned long)hr);
    return SUCCEEDED(hr) ? 0 : 2;
  }
  if (a == L"state") return doState();
  if (a == L"sync") return doSync();
  if (a == L"pipe-test" && argc > 2) {  // relays one line and prints the parsed answer (tests the pipe and JSON reader)
    std::map<std::string, std::string> m;
    if (!ask(utf8(argv[2]), m)) { printf("no answer\n"); return 2; }
    for (auto& [k, v] : m) printf("%s=%s\n", k.c_str(), v.c_str());
    return 0;
  }
  // #2450: decodes a CTAP MakeCredential request (hex, as the WebAuthN event log shows it) the way doMake does and
  // prints the line the app would get, then encodes a "none" attestation the way doMake answers (test/vectors)
  if (a == L"decode-make" && argc > 2) {
    std::string hex = utf8(argv[2]);
    std::vector<BYTE> b;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) b.push_back((BYTE)strtoul(hex.substr(i, 2).c_str(), nullptr, 16));
    PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST r = nullptr;
    HRESULT hr = WebAuthNDecodeMakeCredentialRequest((DWORD)b.size(), b.data(), &r);
    if (FAILED(hr)) { printf("decode 0x%08lx\n", (unsigned long)hr); return 2; }
    printf("%s\n", makeLine(r, "").c_str());
    WebAuthNFreeDecodedMakeCredentialRequest(r);
    return 0;
  }
  // #2450: the path a request takes when the app is not running: open the pipe, starting the registered app (with this
  // exe's package identity, as under COM). Prints how long it took and who answered; nothing is sent over the pipe.
  if (a == L"open-test") {
    ULONGLONG t = GetTickCount64();
    HANDLE h = openPipe(true);
    ULONG pid = 0;
    if (h != INVALID_HANDLE_VALUE) GetNamedPipeServerProcessId(h, &pid);
    printf("%s ms=%llu server=%s\n", h != INVALID_HANDLE_VALUE ? "open" : "failed", GetTickCount64() - t, utf8(procPath(pid).c_str()).c_str());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return h != INVALID_HANDLE_VALUE ? 0 : 2;
  }
  // #2531: which app callerOf names when Windows hands it a window of <exe name> (the foreground window, as Chromium does)
  if (a == L"caller" && argc > 2) {
    struct Find { std::wstring exe; HWND w = nullptr; } f{argv[2]};
    EnumWindows([](HWND w, LPARAM lp) -> BOOL {
      auto* f = reinterpret_cast<Find*>(lp);
      DWORD pid = 0;
      GetWindowThreadProcessId(w, &pid);
      if (!IsWindowVisible(w) || _wcsicmp(baseName(procPath(pid)).c_str(), f->exe.c_str()) != 0) return TRUE;
      f->w = w;
      return FALSE;
    }, reinterpret_cast<LPARAM>(&f));
    if (!f.w) { printf("no window\n"); return 2; }
    printf("caller=%s\n", callerOf(f.w).c_str());
    return 0;
  }
  if (a == L"install" && argc > 3) return doInstall(argv[2], argv[3]);
  if (a == L"uninstall-package") return doUninstallPackage();
  if (a == L"trust-cert" && argc > 2) {
    std::wstring params = L"-addstore TrustedPeople \"" + std::wstring(argv[2]) + L"\"";
    SHELLEXECUTEINFOW ei = {sizeof(ei)};
    ei.fMask = SEE_MASK_NOCLOSEPROCESS;
    ei.lpVerb = L"runas";
    ei.lpFile = L"certutil.exe";
    ei.lpParameters = params.c_str();
    ei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&ei) || !ei.hProcess) { printf("trust-cert refused %lu\n", GetLastError()); return 2; }
    WaitForSingleObject(ei.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(ei.hProcess, &code);
    CloseHandle(ei.hProcess);
    printf("trust-cert %lu\n", code);
    return code ? 2 : 0;
  }
  printf("cap-passkey-plugin: -PluginActivated | register [appExe] | unregister | state | sync | install <msix> <dir> | uninstall-package\n");
  return 1;
}
