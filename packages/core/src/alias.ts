// Per-site email aliases: address format and the commitment that binds an
// alias to a site without telling the server which site.
import { concat, randomBytes, toB64url, toHex, utf8 } from "./encoding.ts";

/** 256 short, unambiguous English words: 8 bits each. */
export const ALIAS_WORDS: readonly string[] = [
  "acorn", "agate", "alder", "amber", "anchor", "apple", "april", "arbor", "arrow", "aspen", "atlas", "autumn",
  "badge", "bagel", "baker", "bamboo", "banjo", "barley", "basil", "beach", "beacon", "berry", "birch", "bison",
  "blaze", "bloom", "board", "bonus", "border", "breeze", "brick", "brook", "bucket", "bugle", "button", "cabin",
  "cactus", "camel", "canal", "candle", "canoe", "canyon", "cargo", "carrot", "castle", "cedar", "cello", "chalk",
  "cherry", "chess", "cider", "cinder", "circle", "citrus", "clover", "cobalt", "cocoa", "comet", "copper", "coral",
  "cotton", "cove", "crane", "crater", "credit", "cricket", "crown", "cubic", "curry", "dahlia", "daisy", "delta",
  "denim", "desert", "diesel", "dingo", "dolphin", "domino", "dragon", "drift", "dune", "eagle", "easel", "echo",
  "eclipse", "elbow", "ember", "emerald", "engine", "falcon", "fennel", "fern", "fiddle", "fig", "flint", "flute",
  "forest", "fossil", "fox", "frost", "fudge", "galaxy", "garden", "garnet", "gecko", "ginger", "glacier", "globe",
  "goose", "granite", "grape", "gravel", "guitar", "harbor", "hazel", "heron", "hickory", "honey", "horizon", "husky",
  "igloo", "indigo", "iris", "island", "ivory", "jacket", "jade", "jasmine", "jelly", "jigsaw", "juniper", "kayak",
  "kelp", "kettle", "kiwi", "koala", "ladder", "lagoon", "lantern", "larch", "lemon", "lentil", "lilac", "linen",
  "lizard", "llama", "lobster", "locket", "lotus", "lunar", "magnet", "mango", "maple", "marble", "meadow", "melon",
  "meteor", "mint", "mirror", "mocha", "monsoon", "mosaic", "moss", "muffin", "nectar", "nickel", "noodle", "nutmeg",
  "oasis", "ocean", "olive", "onyx", "opal", "orbit", "orchid", "otter", "oyster", "paddle", "panda", "papaya",
  "parsley", "pebble", "pecan", "pepper", "piano", "pigeon", "pillow", "pine", "pixel", "planet", "plum", "pocket",
  "polar", "pony", "poppy", "prairie", "prism", "pumpkin", "quartz", "quill", "rabbit", "radish", "raven", "reef",
  "ribbon", "river", "robin", "rocket", "rose", "ruby", "saddle", "saffron", "salmon", "sapphire", "satin", "scarf",
  "shell", "sierra", "silver", "sketch", "sparrow", "spruce", "squash", "summit", "sunset", "swan", "tango", "teapot",
  "thistle", "thunder", "tiger", "timber", "tomato", "topaz", "tulip", "tundra", "turtle", "valley", "velvet", "violet",
  "walnut", "willow", "zebra", "zephyr", "anvil", "bridge", "cocoon", "dewdrop", "feather", "harvest", "marina", "nebula",
  "pretzel", "sable", "trellis", "wombat",
];

const ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789";

/** `<word>.<word>.<4 random a-z0-9>` — the local part of an alias address. */
export const ALIAS_LOCAL_RE = /^[a-z]{2,10}\.[a-z]{2,10}\.[a-z0-9]{4}$/;

function pick(n: number): number {
  // Rejection sampling: no modulo bias.
  const limit = 256 - (256 % n);
  for (;;) {
    const b = randomBytes(1)[0]!;
    if (b < limit) return b % n;
  }
}

/**
 * A new random local part, e.g. `maple.otter.k3x9` (about 37 bits:
 * 8 + 8 + 4 × log2(36)). Guessing a live alias over SMTP is impractical, and
 * every guess is a rejected message the operator can see.
 */
export function generateAliasLocal(): string {
  const w = () => ALIAS_WORDS[pick(ALIAS_WORDS.length)]!;
  let tail = "";
  for (let i = 0; i < 4; i++) tail += ALNUM[pick(ALNUM.length)];
  return `${w()}.${w()}.${tail}`;
}

/** A fresh nonce for {@link aliasCommitment}; kept in the encrypted item. */
export const newAliasNonce = (): string => toB64url(randomBytes(16));

/**
 * `commitment = SHA-256(alias ∥ site ∥ nonce)` as hex. The parts are joined
 * with a zero byte so no two (alias, site) pairs serialize the same way.
 * `site` is the item's registrable domain (see `siteOf`), `nonce` the
 * base64url string from {@link newAliasNonce}. Without the nonce nobody can
 * test guesses of the site against the commitment.
 */
export async function aliasCommitment(alias: string, site: string, nonce: string): Promise<string> {
  const zero = new Uint8Array([0]);
  const data = concat(utf8(alias.toLowerCase()), zero, utf8(site.toLowerCase()), zero, utf8(nonce));
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
}

/** A commitment is 64 lower-case hex characters. */
export const COMMITMENT_RE = /^[0-9a-f]{64}$/;
