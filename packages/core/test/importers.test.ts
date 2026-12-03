import { deflateRawSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { duplicateKey, exportEncrypted, exportJson, importNeedsPassword, normalizeUrl, parseCsv, planImport, readImport } from "../src/index.ts";

const enc = (s: string) => new TextEncoder().encode(s);

/** A minimal zip (one entry per file, deflate or stored), like 1Password writes a .1pux. */
function zip(files: Record<string, string>, store = false): Uint8Array {
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let off = 0;
  for (const [name, text] of Object.entries(files)) {
    const raw = Buffer.from(text);
    const data = store ? raw : deflateRawSync(raw);
    const n = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(store ? 0 : 8, 8);
    lh.writeUInt32LE(data.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(store ? 0 : 8, 10);
    ch.writeUInt32LE(data.length, 20);
    ch.writeUInt32LE(raw.length, 24);
    ch.writeUInt16LE(n.length, 28);
    ch.writeUInt32LE(off, 42);
    local.push(lh, n, data);
    central.push(ch, n);
    off += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(Object.keys(files).length, 8);
  end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(off, 16);
  return new Uint8Array(Buffer.concat([...local, cd, end]));
}

describe("CSV parser", () => {
  it("handles quotes, escaped quotes, commas and newlines inside fields, CRLF and a BOM-free last line", () => {
    expect(parseCsv('a,b,c\r\n"x, y","he said ""hi""","line1\nline2"\nlast,,')).toEqual([
      ["a", "b", "c"],
      ["x, y", 'he said "hi"', "line1\nline2"],
      ["last", "", ""],
    ]);
    expect(() => parseCsv('a\n"open')).toThrow("quoted field");
  });
});

describe("readImport", () => {
  it("Bitwarden CSV: logins and notes, unsupported types reported with the row", async () => {
    const csv =
      "﻿folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
      'Work,1,login,Example,"multi\nline",pin: 1234,0,https://example.com/login,me@example.com,"p,a""ss",JBSWY3DPEHPK3PXP\n' +
      ",,note,Secret note,just text,,,,,,\n" +
      ",,card,My card,,,,,,,\n";
    const r = await readImport(enc(csv));
    expect(r.source).toBe("bitwarden-csv");
    expect(r.items.map((i) => i.body)).toEqual([
      { title: "Example", url: "https://example.com/login", username: "me@example.com", password: 'p,a"ss', totp: "JBSWY3DPEHPK3PXP", notes: "multi\nline\n\npin: 1234", folder: "Work", favorite: true },
      { title: "Secret note", notes: "just text" },
    ]);
    expect(r.skipped).toEqual([{ where: "row 4", reason: 'Bitwarden\'s CSV export has no card fields; export as ".json" to bring cards along' }]);
  });

  it("Bitwarden JSON: login (extra URIs and custom fields into notes), note, card; SSH key skipped; encrypted export refused", async () => {
    const j = {
      encrypted: false,
      folders: [],
      items: [
        { type: 1, name: "Bank", notes: null, fields: [{ name: "PIN", value: "9999", type: 1 }], login: { uris: [{ uri: "https://bank.example" }, { uri: "https://m.bank.example" }], username: "u1", password: "pw1", totp: null } },
        { type: 2, name: "Wifi", notes: "router pass", secureNote: { type: 0 } },
        { type: 3, name: "Visa", card: { number: "4111" } },
        { type: 5, name: "Server", sshKey: { privateKey: "x" } },
      ],
    };
    const r = await readImport(JSON.stringify(j));
    expect(r.source).toBe("bitwarden-json");
    expect(r.items.map((i) => i.body)).toEqual([
      { title: "Bank", url: "https://bank.example", username: "u1", password: "pw1", notes: "PIN: 9999\n\nOther URLs:\nhttps://m.bank.example" },
      { title: "Wifi", notes: "router pass" },
      { title: "Visa", kind: "card", card_number: "4111" },
    ]);
    expect(r.skipped).toEqual([{ where: "item 4 (Server)", reason: "Bitwarden SSH key items are not supported yet" }]);
    await expect(readImport(JSON.stringify({ encrypted: true, encKeyValidation_DO_NOT_EDIT: "x", data: "y" }))).rejects.toThrow("encrypted");
  });

  it("Bitwarden JSON: card and identity become card and address items; the rest of an identity goes into notes", async () => {
    const j = {
      encrypted: false,
      items: [
        { type: 3, name: "Visa", notes: "main card", card: { cardholderName: "Taro Yamada", brand: "Visa", number: "4111 1111 1111 1111", expMonth: "1", expYear: "2029", code: "123" } },
        {
          type: 4,
          name: "Home",
          notes: null,
          identity: {
            title: "Mr", firstName: "Taro", middleName: null, lastName: "Yamada",
            address1: "1-2-3 Chuo", address2: "Room 101", address3: "Bldg A", city: "Osaka", state: "Osaka", postalCode: "530-0001", country: "JP",
            company: "Example Inc", email: "taro@example.com", phone: "+81 6 0000 0000", ssn: null, username: "taro", passportNumber: "TZ0000000", licenseNumber: null,
          },
        },
        { type: 3, name: "Empty card", card: {} },
      ],
    };
    const r = await readImport(JSON.stringify(j));
    expect(r.items.map((i) => i.body)).toEqual([
      { title: "Visa", kind: "card", card_holder: "Taro Yamada", card_number: "4111 1111 1111 1111", card_expiry: "01/29", card_cvc: "123", notes: "main card\n\nBrand: Visa" },
      {
        title: "Home", kind: "address", full_name: "Mr Taro Yamada", address1: "1-2-3 Chuo", address2: "Room 101, Bldg A", city: "Osaka", region: "Osaka",
        postal_code: "530-0001", country: "JP", phone: "+81 6 0000 0000", email: "taro@example.com",
        notes: "Company: Example Inc\nUsername: taro\nPassport number: TZ0000000",
      },
      { title: "Empty card", kind: "card" },
    ]);
    expect(r.skipped).toEqual([]);
  });

  it("1Password 1PUX: credit card and identity become card and address items", async () => {
    const data = {
      accounts: [
        {
          vaults: [
            {
              items: [
                {
                  state: "active",
                  categoryUuid: "002",
                  overview: { title: "JCB" },
                  details: {
                    notesPlain: "",
                    sections: [
                      {
                        title: "",
                        fields: [
                          { title: "cardholder name", id: "cardholder", value: { string: "TARO YAMADA" } },
                          { title: "type", id: "type", value: { creditCardType: "jcb" } },
                          { title: "number", id: "ccnum", value: { creditCardNumber: "3530111333300000" } },
                          { title: "verification number", id: "cvv", value: { concealed: "456" } },
                          { title: "expiry date", id: "expiry", value: { monthYear: 202712 } },
                          { title: "valid from", id: "validFrom", value: { monthYear: 202212 } },
                        ],
                      },
                      { title: "Contact Information", fields: [{ title: "issuing bank", id: "bank", value: { string: "MUFG" } }, { title: "PIN", id: "pin", value: { concealed: "9999" } }] },
                    ],
                  },
                },
                {
                  state: "active",
                  categoryUuid: "004",
                  overview: { title: "Me" },
                  details: {
                    sections: [
                      {
                        title: "Identification",
                        name: "name",
                        fields: [
                          { title: "first name", id: "firstname", value: { string: "Hanako" } },
                          { title: "initial", id: "initial", value: { string: "" } },
                          { title: "last name", id: "lastname", value: { string: "Suzuki" } },
                          { title: "birth date", id: "birthdate", value: { date: 631152000 } },
                        ],
                      },
                      {
                        title: "Address",
                        name: "address",
                        fields: [
                          { title: "address", id: "address", value: { address: { street: "4-5-6 Kita", city: "Sapporo", state: "Hokkaido", zip: "060-0001", country: "jp" } } },
                          { title: "default phone", id: "defphone", value: { phone: "011-000-0000" } },
                        ],
                      },
                      { title: "Internet Details", name: "internet", fields: [{ title: "email", id: "email", value: { email: { email_address: "hanako@example.com" } } }] },
                    ],
                  },
                },
              ],
            },
          ],
        },
      ],
    };
    const r = await readImport(zip({ "export.data": JSON.stringify(data) }));
    expect(r.items.map((i) => i.body)).toEqual([
      { title: "JCB", kind: "card", card_holder: "TARO YAMADA", card_number: "3530111333300000", card_expiry: "12/27", card_cvc: "456", notes: "type: jcb\nvalid from: 2022/12\nissuing bank: MUFG\nPIN: 9999" },
      {
        title: "Me", kind: "address", full_name: "Hanako Suzuki", address1: "4-5-6 Kita", city: "Sapporo", region: "Hokkaido", postal_code: "060-0001", country: "JP",
        phone: "011-000-0000", email: "hanako@example.com", notes: "birth date: 1990-01-01",
      },
    ]);
    expect(r.skipped).toEqual([]);
  });

  it("1Password 1PUX (deflate and stored): login, password, note; TOTP and section fields; trash and other categories skipped", async () => {
    const data = {
      accounts: [
        {
          attrs: { name: "me" },
          vaults: [
            {
              attrs: { name: "Private" },
              items: [
                {
                  state: "active",
                  categoryUuid: "001",
                  overview: { title: "GitHub", url: "https://github.com/login", urls: [{ url: "https://github.com/login" }, { url: "https://gist.github.com" }] },
                  details: {
                    loginFields: [
                      { designation: "username", value: "octo", fieldType: "T" },
                      { designation: "password", value: "hunter2", fieldType: "P" },
                    ],
                    notesPlain: "work account",
                    sections: [{ title: "", fields: [{ title: "one-time password", value: { totp: "otpauth://totp/x?secret=ABC" } }, { title: "recovery", value: { concealed: "r-1" } }] }],
                  },
                },
                { state: "active", categoryUuid: "005", overview: { title: "Router" }, details: { password: "routerpw" } },
                { state: "archived", categoryUuid: "003", overview: { title: "Note" }, details: { notesPlain: "hello" } },
                { state: "active", categoryUuid: "106", overview: { title: "Passport" }, details: {} },
                { state: "active", trashed: true, categoryUuid: "001", overview: { title: "Old" }, details: {} },
              ],
            },
          ],
        },
      ],
    };
    for (const store of [false, true]) {
      const r = await readImport(zip({ "export.attributes": "{}", "export.data": JSON.stringify(data), "files/": "" }, store));
      expect(r.source).toBe("1password-1pux");
      expect(r.items.map((i) => i.body)).toEqual([
        { title: "GitHub", url: "https://github.com/login", username: "octo", password: "hunter2", totp: "otpauth://totp/x?secret=ABC", notes: "work account\n\nrecovery: r-1\n\nOther URLs:\nhttps://gist.github.com" },
        { title: "Router", password: "routerpw" },
        { title: "Note", notes: "hello\n\n(archived in 1Password)" },
      ]);
      expect(r.skipped).toEqual([
        { where: "item 4 (Passport)", reason: "1Password passport items are not supported yet" },
        { where: "item 5 (Old)", reason: "the item is in 1Password's trash" },
      ]);
    }
    await expect(readImport(zip({ "other.txt": "x" }))).rejects.toThrow("not a 1Password export");
  });

  it("1Password CSV", async () => {
    const r = await readImport("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nMail,https://mail.example,a@b.c,pw,,false,false,work,hi\n");
    expect(r.source).toBe("1password-csv");
    expect(r.items[0].body).toEqual({ title: "Mail", url: "https://mail.example", username: "a@b.c", password: "pw", notes: "hi\n\nTags: work" });
  });

  it("Chrome, Firefox and Safari CSV; an empty row is reported", async () => {
    const chrome = await readImport("name,url,username,password,note\nexample.com,https://example.com/,me,pw1,n\n,,,,\n");
    expect(chrome.source).toBe("chrome-csv");
    expect(chrome.items[0].body).toEqual({ title: "example.com", url: "https://example.com/", username: "me", password: "pw1", notes: "n" });
    expect(chrome.skipped).toEqual([{ where: "row 3", reason: "the row is empty" }]);

    const ff = await readImport(
      '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n' +
        '"https://www.mozilla.org","fox","pw2",,"https://www.mozilla.org","{1}","1","1","1"\n',
    );
    expect(ff.source).toBe("firefox-csv");
    expect(ff.items[0].body).toEqual({ title: "mozilla.org", url: "https://www.mozilla.org", username: "fox", password: "pw2" });

    const safari = await readImport("Title,URL,Username,Password,Notes,OTPAuth\nApple (me),https://apple.com/,me,pw3,,otpauth://totp/a?secret=JBSWY3DPEHPK3PXP\n");
    expect(safari.source).toBe("safari-csv");
    expect(safari.items[0].body).toEqual({ title: "Apple (me)", url: "https://apple.com/", username: "me", password: "pw3", totp: "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP" });
  });

  it("CAP SECURITY exports still import (plain and encrypted), and unknown files are refused", async () => {
    const items = [{ body: { title: "x", password: "y" } }];
    expect((await readImport(exportJson(items))).items).toEqual(items);
    const e = await exportEncrypted(items, "export password for tests");
    expect(importNeedsPassword(e)).toBe(true);
    expect(importNeedsPassword("a,b\n")).toBe(false);
    expect((await readImport(enc(e), "export password for tests")).source).toBe("cap");
    await expect(readImport("foo,bar\n1,2\n")).rejects.toThrow("unrecognised CSV");
    await expect(readImport('{"hello":1}')).rejects.toThrow("unrecognised JSON");
    await expect(readImport("")).rejects.toThrow("empty");
  });
});

describe("duplicates", () => {
  it("normalises URLs and usernames", () => {
    expect(normalizeUrl("HTTP://WWW.Example.com/login/?a=1#x")).toBe("https://example.com/login");
    expect(normalizeUrl("example.com")).toBe("https://example.com");
    expect(duplicateKey({ url: "https://example.com/", username: " Me " })).toBe(duplicateKey({ url: "http://www.example.com", username: "me" }));
    expect(duplicateKey({ username: "me" })).toBeNull();
    // Chrome exports the login page, Firefox the origin: the same login from both is one duplicate
    expect(duplicateKey({ url: "https://shop.example/login", username: "alice" })).toBe(duplicateKey({ url: "https://shop.example", username: "alice" }));
    expect(duplicateKey({ url: "https://shop.example/login", username: "alice" })).not.toBe(duplicateKey({ url: "https://other.example/login", username: "alice" }));
  });

  const existing = [{ vault_id: "v", id: "a", revision: 3, body: { title: "Old", url: "https://example.com", username: "me", password: "old", alias: "x@al.example", alias_nonce: "n" } }];
  const incoming = [
    { body: { title: "New", url: "https://www.example.com/", username: "ME", password: "new" } },
    { body: { title: "Other", url: "https://other.example", username: "me", password: "o1" } },
    { body: { title: "Other again", url: "https://other.example", username: "me", password: "o2" } },
    { body: { title: "Note only" } },
  ];

  it("skip keeps what is there and drops repeats inside the file", () => {
    const p = planImport(incoming, existing, "skip");
    expect(p.replace).toEqual([]);
    expect(p.add.map((b) => b.title)).toEqual(["Other", "Note only"]);
    expect(p.duplicates).toBe(2);
  });

  it("replace overwrites (keeping the alias binding) and the later row in the file wins", () => {
    const p = planImport(incoming, existing, "replace");
    expect(p.replace).toEqual([{ vault_id: "v", id: "a", revision: 3, body: { title: "New", url: "https://www.example.com/", username: "ME", password: "new", alias: "x@al.example", alias_nonce: "n" } }]);
    expect(p.add.map((b) => [b.title, b.password])).toEqual([["Other again", "o2"], ["Note only", undefined]]);
    expect(p.duplicates).toBe(1);
  });

  it("keep adds everything", () => {
    const p = planImport(incoming, existing, "keep");
    expect(p.add).toHaveLength(4);
    expect(p.replace).toHaveLength(0);
    expect(p.duplicates).toBe(0);
  });
});

// Shapes taken from the managers' own export files (field names, value kinds); nothing in an
// item may be dropped without being reported, and nothing may be garbled.
describe("nothing is lost or garbled (real export shapes)", () => {
  it("Bitwarden JSON: folder, collections, linked and boolean fields, passkey reported, unusable TOTP kept in notes", async () => {
    const j = {
      encrypted: false,
      folders: [{ id: "f1", name: "Work" }],
      collections: [{ id: "c1", organizationId: "o1", name: "Shared IT" }],
      items: [
        {
          id: "1", folderId: "f1", collectionIds: ["c1"], type: 1, name: "Mail", notes: null,
          fields: [
            { name: "PIN", value: "1234", type: 1, linkedId: null },
            { name: "Remember", value: "true", type: 2, linkedId: null },
            { name: "User field", value: null, type: 3, linkedId: 100 },
          ],
          login: {
            uris: [{ match: null, uri: "https://mail.example" }, { match: 3, uri: "https://webmail.example" }],
            username: "me", password: "pw", totp: "steam://ABCDEF",
            fido2Credentials: [{ credentialId: "x", rpId: "mail.example", userName: "me" }],
          },
        },
        { id: "2", folderId: null, type: 1, name: "Bank", login: { uris: [], username: "b", password: "p", totp: "JBSWY3DPEHPK3PXP" } },
      ],
    };
    const r = await readImport(JSON.stringify(j));
    expect(r.items).toHaveLength(2);
    const mail = r.items[0]!.body;
    expect(mail.url).toBe("https://mail.example");
    expect(mail.totp).toBeUndefined(); // steam:// codes cannot be made here: not set as a TOTP …
    expect(mail.notes).toContain("steam://ABCDEF"); // … but not lost either
    expect(mail.folder).toBe("Work");
    expect(mail.notes).not.toContain("Folder:");
    expect(mail.notes).toContain("Collections: Shared IT");
    expect(mail.notes).toContain("PIN: 1234");
    expect(mail.notes).toContain("Remember: true");
    expect(mail.notes).toContain("User field: (linked to Username)");
    expect(mail.notes).toContain("https://webmail.example");
    expect(r.items[1]!.body.totp).toBe("JBSWY3DPEHPK3PXP");
    expect(r.items[1]!.body.notes).toBeUndefined();
    // the passkey cannot be moved: the item is imported and the loss is listed
    expect(r.partial).toEqual([{ where: "item 1 (Mail)", reason: expect.stringMatching(/passkey/) }, { where: "item 1 (Mail)", reason: expect.stringMatching(/TOTP/) }]);
  });

  it("Bitwarden CSV: several URIs in one cell, folder", async () => {
    const csv = [
      "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
      'Work,1,login,Shop,,,0,"https://shop.example/login,https://m.shop.example",me,pw,',
      ',,login,Plain,,,0,example.org,u,p,',
    ].join("\n");
    const r = await readImport(csv);
    expect(r.items[0]!.body.url).toBe("https://shop.example/login");
    expect(r.items[0]!.body.notes).toContain("https://m.shop.example");
    expect(r.items[0]!.body.folder).toBe("Work");
    expect(r.items[0]!.body.favorite).toBe(true);
    expect(r.items[1]!.body.folder).toBeUndefined();
    expect(r.items[1]!.body.url).toBe("example.org");
    expect(r.items[1]!.body.notes).toBeUndefined();
  });

  it("1Password 1PUX: custom login fields, dates, month/year, address, tags, vault names; files and passkeys reported", async () => {
    const item = (title: string, extra: object) => ({ uuid: title, state: "active", categoryUuid: "001", overview: { title, url: "https://x.example", tags: ["work", "2fa"] }, ...extra });
    const data = {
      accounts: [
        {
          vaults: [
            {
              attrs: { name: "Private" },
              items: [
                item("Site", {
                  details: {
                    loginFields: [
                      { value: "me", name: "username", fieldType: "T", designation: "username" },
                      { value: "pw", name: "password", fieldType: "P", designation: "password" },
                      { value: "4321", name: "pin", fieldType: "T", designation: "" },
                      { value: "", name: "submit", fieldType: "B" },
                    ],
                    sections: [
                      {
                        title: "More",
                        fields: [
                          { title: "Expires", value: { date: 1767225600 } },
                          { title: "Valid thru", value: { monthYear: 202712 } },
                          { title: "Office", value: { address: { street: "1-1 Chuo", city: "Osaka", state: "", zip: "530-0001", country: "jp" } } },
                          { title: "Contract", value: { file: { fileName: "contract.pdf", documentId: "d1", decryptedSize: 1200 } } },
                          { title: "Card no.", value: { creditCardNumber: "4111111111111111" } },
                        ],
                      },
                    ],
                    passkey: { credentialId: "c", rpId: "x.example", userHandle: "u" },
                  },
                }),
              ],
            },
            { attrs: { name: "Family" }, items: [item("Other", { details: { loginFields: [{ value: "o", designation: "username" }] } })] },
          ],
        },
      ],
    };
    const r = await readImport(JSON.stringify(data));
    expect(r.items).toHaveLength(2);
    const n = r.items[0]!.body.notes as string;
    expect(n).toContain("pin: 4321");
    expect(n).not.toContain("submit");
    expect(n).toContain("Expires: 2026-01-01");
    expect(n).toContain("Valid thru: 2027/12");
    expect(n).toContain("Office: 1-1 Chuo, Osaka, 530-0001, JP");
    expect(n).toContain("Card no.: 4111111111111111");
    expect(n).toContain("Tags: work, 2fa");
    expect(n).toContain("1Password vault: Private");
    expect(r.items[1]!.body.notes).toContain("1Password vault: Family");
    expect(r.partial.map((p) => p.reason).join(" | ")).toMatch(/contract\.pdf.*\|.*passkey|passkey.*\|.*contract\.pdf/);
  });

  it("CSV: folder and grouping columns are kept; an unusable TOTP stays in the notes", async () => {
    const op = ["Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes", 'A,https://a.example,u,p,otpauth://hotp/A?secret=JBSWY3DPEHPK3PXP,false,false,"x,y",n'].join("\n");
    const r = await readImport(op);
    expect(r.items[0]!.body.totp).toBeUndefined();
    expect(r.items[0]!.body.notes).toContain("otpauth://hotp/A?secret=JBSWY3DPEHPK3PXP");
    expect(r.partial).toHaveLength(1);
    const chrome = ["name,url,username,password,note", "s,https://s.example,u,p,"].join("\n");
    expect((await readImport(chrome)).partial).toEqual([]);
  });
});
