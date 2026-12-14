import { ed25519 } from "@noble/curves/ed25519.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { KEM_DHKEM_X25519_HKDF_SHA256 } from "@panva/hpke-noble";
import type { PasskeyKeyProfile } from "@tinfoilsh/passkey-kit";
import {
  AEAD_AES_256_GCM,
  CipherSuite,
  KDF_HKDF_SHA256,
  KDF_HKDF_SHA384,
  KEM_DHKEM_P384_HKDF_SHA384,
} from "hpke";

// Wire formats shared with the CLI and Dashboard.

export const PRF_PROFILES: Record<
  "production" | "development",
  PasskeyKeyProfile
> = {
  production: {
    version: 1,
    relyingPartyId: "terminal.tinfoil.sh",
    prfSalt: utf8ToBytes("tinfoil-terminal-dek-v1"),
    hkdfInfo: utf8ToBytes("tinfoil-terminal-kek-v1"),
  },
  development: {
    version: 1,
    relyingPartyId: "local.tinfoil.sh",
    prfSalt: utf8ToBytes("tinfoil-terminal-dek-dev-v1"),
    hkdfInfo: utf8ToBytes("tinfoil-terminal-kek-dev-v1"),
  },
};

const MAX_MK_ENVELOPE = 262144;
// The largest plaintext whose "mk1." envelope fits MAX_MK_ENVELOPE.
const MAX_MK_PLAINTEXT = 196576;
const MAX_MK_RESOURCES = 256;
const MANUAL_WRAPPED_CHARS = 86;
const MAX_KEY_SYNC_PAYLOAD = 8192;
const CONFIRM_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const BUNKER_ENDORSEMENT = "tinfoil-bunker-endorsement-v1";
const BUNKER_GRANT = "tinfoil-bunker-grant-v1";
const P384_POINT_BYTES = 97;
export const CONFIRMATION_CODE_LENGTH = 6;
export const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// The account of a user outside any organization.
export const PERSONAL = "personal";
const USER = /^user_[A-Za-z0-9]{1,64}$/;
const ACCOUNT = new RegExp(`^(${PERSONAL}|org_[A-Za-z0-9]{1,64})$`);

function fail(
  message = "This record is damaged or uses an unsupported format.",
): never {
  throw new Error(message);
}

export function b64u(bytes: Uint8Array): string {
  return bytes.toBase64({ alphabet: "base64url", omitPadding: true });
}

export function unb64u(text: unknown, length?: number): Uint8Array {
  if (
    typeof text !== "string" ||
    !/^[A-Za-z0-9_-]*$/.test(text) ||
    text.length % 4 === 1
  )
    fail();
  const bytes = Uint8Array.fromBase64(text, { alphabet: "base64url" });
  if (b64u(bytes) !== text || (length !== undefined && bytes.length !== length))
    fail();
  return bytes;
}

// SSH wire header of an Ed25519 key: its type name, then the key length.
export const SSH_ED25519 = new Uint8Array([
  0, 0, 0, 11, 115, 115, 104, 45, 101, 100, 50, 53, 53, 49, 57, 0, 0, 0, 32,
]);
// authorized_keys form of a 32-byte Ed25519 public key.
export const sshPublicKey = (raw: Uint8Array) =>
  "ssh-ed25519 " + new Uint8Array([...SSH_ED25519, ...raw]).toBase64();
const SSH_P384_TYPE = "ecdsa-sha2-nistp384";
// SSH wire header of a P-384 key: its type name, its curve name, then the point length.
const SSH_P384 = new Uint8Array([
  ...[0, 0, 0, 19, ...utf8ToBytes(SSH_P384_TYPE)],
  ...[0, 0, 0, 8, ...utf8ToBytes("nistp384")],
  ...[0, 0, 0, 97],
]);
// An owner seed is a P-384 secret key, or the Ed25519 seed of an older resource.
const isP384 = (seed: Uint8Array) => seed.length === p384.lengths.secretKey;
export const newOwnerSeed = () => p384.utils.randomSecretKey();
// authorized_keys form of a seed's owner key.
export const ownerSSHKey = (seed: Uint8Array) =>
  isP384(seed)
    ? `${SSH_P384_TYPE} ` +
      concatBytes(SSH_P384, p384.getPublicKey(seed, false)).toBase64()
    : sshPublicKey(ed25519.getPublicKey(seed));
// The spelling a resource measures: an SSH line, or the form older resources use.
export const ownerPublicKey = (seed: Uint8Array) =>
  isP384(seed)
    ? ownerSSHKey(seed)
    : "ed25519:" + ed25519.getPublicKey(seed).toBase64();
// An SSH string: its length, then its bytes.
const sshString = (bytes: Uint8Array) => {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out;
};
// The first count SSH strings in bytes, then the bytes after them.
export function sshStrings(bytes: Uint8Array, count = Infinity) {
  const strings: Uint8Array[] = [];
  let at = 0;
  while (strings.length < count && at < bytes.length) {
    const end =
      at +
      4 +
      new DataView(bytes.buffer, bytes.byteOffset + at, 4).getUint32(0);
    if (end > bytes.length) fail();
    strings.push(bytes.subarray(at + 4, end));
    at = end;
  }
  return [strings, bytes.subarray(at)] as const;
}
const magnitude = (value: Uint8Array) =>
  value.subarray(
    Math.max(
      0,
      value.findIndex((byte) => byte !== 0),
    ),
  );
// An SSH mpint: a length, then the magnitude with no spare zeros and a clear sign bit.
const mpint = (value: Uint8Array) => {
  const body = concatBytes(Uint8Array.of(0), magnitude(value));
  return sshString(body.subarray(body[1] & 0x80 ? 0 : 1));
};
// A magnitude as exactly size big-endian bytes.
const fixed = (value: Uint8Array, size: number) => {
  const digits = magnitude(value);
  if (digits.length > size) fail();
  return concatBytes(new Uint8Array(size - digits.length), digits);
};
// The SSH signature, in wire form, of message by the seed's key.
export const ownerSign = (message: Uint8Array, seed: Uint8Array) => {
  if (!isP384(seed))
    return concatBytes(
      sshString(utf8ToBytes("ssh-ed25519")),
      sshString(ed25519.sign(message, seed)),
    );
  const signature = p384.sign(message, seed);
  const half = signature.length / 2;
  return concatBytes(
    sshString(utf8ToBytes(SSH_P384_TYPE)),
    sshString(
      concatBytes(
        mpint(signature.subarray(0, half)),
        mpint(signature.subarray(half)),
      ),
    ),
  );
};
const endorsementMessage = (name: string, owner: string) =>
  utf8ToBytes([BUNKER_ENDORSEMENT, name, owner].join("\0"));
export const endorse = (name: string, owner: string, seed: Uint8Array) =>
  b64u(ownerSign(endorsementMessage(name, owner), seed));
// The OpenSSH key types endorsed checks, by how many fields follow the type in their wire form.
export const SSH_KEY_FIELDS: Record<string, number> = {
  "ssh-ed25519": 1,
  "sk-ssh-ed25519@openssh.com": 2,
  "ecdsa-sha2-nistp256": 2,
  "ecdsa-sha2-nistp384": 2,
  "ecdsa-sha2-nistp521": 2,
  "sk-ecdsa-sha2-nistp256@openssh.com": 3,
  "ssh-rsa": 2,
};
const ECDSA_CURVES: Record<string, typeof p256> = {
  nistp256: p256,
  nistp384: p384,
  nistp521: p521,
};
const RSA_HASHES: Record<string, string> = {
  "rsa-sha2-256": "SHA-256",
  "rsa-sha2-512": "SHA-512",
};
const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
// Checks endorse's signature, or any OpenSSH key's, against key in authorized_keys form or ownerPublicKey's older spelling; anything malformed fails.
export async function endorsed(
  signature: unknown,
  name: string,
  owner: string,
  key: string,
) {
  try {
    const [spelled, encoded = ""] = key.trim().split(/[\s:]+/);
    const legacy = spelled === "ed25519";
    const raw = Uint8Array.fromBase64(encoded);
    const [[type, ...fields]] = sshStrings(
      legacy
        ? concatBytes(sshString(utf8ToBytes("ssh-ed25519")), sshString(raw))
        : raw,
    );
    const algorithm = text(type);
    const [[format, blob], rest] = sshStrings(unb64u(signature), 2);
    const security = algorithm.startsWith("sk-");
    if (
      (!legacy && spelled !== algorithm) ||
      rest.length !== (security ? 5 : 0)
    )
      return false;
    const message = endorsementMessage(name, owner);
    // A security key signs digests of its application and the message around its flags and counter.
    const signed = security
      ? concatBytes(sha256(fields.at(-1)!), rest, sha256(message))
      : message;
    if (
      algorithm === "ssh-ed25519" ||
      algorithm === "sk-ssh-ed25519@openssh.com"
    )
      return (
        text(format) === algorithm && ed25519.verify(blob, signed, fields[0])
      );
    if (algorithm === "ssh-rsa") {
      const [e, n] = fields.map((field) => b64u(magnitude(field)));
      const hash = {
        name: "RSASSA-PKCS1-v1_5",
        hash: RSA_HASHES[text(format)],
      };
      const verifier = await crypto.subtle.importKey(
        "jwk",
        { kty: "RSA", e, n },
        hash,
        false,
        ["verify"],
      );
      return await crypto.subtle.verify(
        hash,
        verifier,
        new Uint8Array(blob),
        signed,
      );
    }
    const named = text(fields[0]);
    const curve = ECDSA_CURVES[named];
    const half = curve.lengths.signature! / 2;
    const [[r, s]] = sshStrings(blob);
    return (
      text(format) === algorithm &&
      (algorithm === `ecdsa-sha2-${named}` ||
        algorithm === `sk-ecdsa-sha2-${named}@openssh.com`) &&
      // A signature's two equivalent S values are both the owner's, and signers other than this one emit either.
      curve.verify(
        concatBytes(fixed(r, half), fixed(s, half)),
        signed,
        fields[1],
        {
          lowS: false,
        },
      )
    );
  } catch {
    return false;
  }
}
// Both the owner's signature and the HPKE info, so the grant also binds the sealed keys.
const grantMessage = (instance_id: string, key: string) =>
  utf8ToBytes([BUNKER_GRANT, instance_id, key].join("\0"));
const grantSuite = () =>
  new CipherSuite(
    KEM_DHKEM_P384_HKDF_SHA384,
    KDF_HKDF_SHA384,
    AEAD_AES_256_GCM,
  );
type BunkerKeys = { monitor_identity_seed: string; disk_key: string };
export async function sealGrant(
  keys: BunkerKeys,
  instance_id: string,
  key: string,
  seed: Uint8Array,
) {
  const [type, encoded = ""] = key.split(" ");
  const raw = Uint8Array.fromBase64(encoded);
  if (type !== SSH_P384_TYPE)
    fail("Only a key made in the console can unlock bunkers.");
  const suite = grantSuite();
  const info = grantMessage(instance_id, `${type} ${raw.toBase64()}`);
  const { encapsulatedSecret, ciphertext } = await suite.Seal(
    await suite.DeserializePublicKey(raw.subarray(SSH_P384.length)),
    utf8ToBytes(JSON.stringify(keys)),
    { info },
  );
  return {
    unlock: ownerSign(info, seed).toBase64(),
    keys: b64u(concatBytes(encapsulatedSecret, ciphertext)),
  };
}
export async function openGrant(
  sealed: unknown,
  instance_id: string,
  seed: Uint8Array,
): Promise<BunkerKeys> {
  const suite = grantSuite();
  const bytes = unb64u(sealed);
  const plain = await suite.Open(
    await suite.DeserializePrivateKey(seed),
    bytes.subarray(0, P384_POINT_BYTES),
    bytes.subarray(P384_POINT_BYTES),
    { info: grantMessage(instance_id, ownerSSHKey(seed)) },
  );
  return JSON.parse(new TextDecoder().decode(plain));
}
export const isID16 = (value: unknown) => {
  try {
    return unb64u(value, 16).length === 16;
  } catch {
    return false;
  }
};

// Exactly these own keys, or nothing.
function exact(value: unknown, keys: string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  const own = Object.keys(value);
  if (own.length !== keys.length || own.some((key) => !keys.includes(key)))
    fail();
  return value as Record<string, unknown>;
}

function aad(...fields: string[]): Uint8Array<ArrayBuffer> {
  if (fields.some((field) => !/^[\x21-\x7e]+$/.test(field)))
    fail("Invalid authenticated context.");
  return new Uint8Array(utf8ToBytes(fields.join("\0")));
}

// --- MK -----------------------------------------------------------------------

export type MKContext = { api_origin: string; user_id: string; dek_id: string };
export type MKBinding = {
  account: string;
  container_id: string;
  instance_id: string | null;
  volume_id: string | null;
  bucket: string | null;
  owner?: string;
};
export type MKResource = {
  key_id: string;
  kind: "monitor" | "sandbox";
  attempt_id: string;
  owner_seed: string;
  owner_public_key: string;
  storage_key: string;
  monitor_identity_seed: string | null;
  min_generation: number | null;
  binding: MKBinding | null;
};
export type MKPayload = { version: 1; resources: MKResource[] };

function binding(value: unknown, sandbox: boolean): MKBinding | null {
  if (value === null) return null;
  const b = exact(value, [
    "account",
    "container_id",
    "instance_id",
    "volume_id",
    "bucket",
    ...(Object.hasOwn(Object(value), "owner") ? ["owner"] : []),
  ]);
  const uuid = (v: unknown) => typeof v === "string" && UUID.test(v);
  const ok = sandbox
    ? uuid(b.instance_id) && uuid(b.volume_id) && b.bucket === null
    : b.instance_id === null &&
      b.volume_id === null &&
      (b.bucket === null ||
        (typeof b.bucket === "string" &&
          /^[\x21-\x7e]{1,512}$/.test(b.bucket)));
  const owner =
    !("owner" in b) || (!sandbox && typeof b.owner === "string" && !!b.owner);
  if (
    !ACCOUNT.test(String(b.account)) ||
    !uuid(b.container_id) ||
    !ok ||
    !owner
  )
    fail();
  return b as MKBinding;
}

function resource(value: unknown): MKResource {
  const r = exact(value, [
    "key_id",
    "kind",
    "attempt_id",
    "owner_seed",
    "owner_public_key",
    "storage_key",
    "monitor_identity_seed",
    "min_generation",
    "binding",
  ]);
  const sandbox = r.kind === "sandbox";
  if (
    !isID16(r.key_id) ||
    !isID16(r.attempt_id) ||
    (!sandbox && r.kind !== "monitor") ||
    r.owner_public_key !== ownerPublicKey(unb64u(r.owner_seed)) ||
    unb64u(r.storage_key, 32).length !== 32 ||
    (sandbox
      ? unb64u(r.monitor_identity_seed, 32).length !== 32 ||
        r.min_generation !== null
      : r.monitor_identity_seed !== null ||
        !Number.isSafeInteger(r.min_generation) ||
        (r.min_generation as number) < 0)
  )
    fail();
  return {
    key_id: r.key_id as string,
    kind: r.kind as MKResource["kind"],
    attempt_id: r.attempt_id as string,
    owner_seed: r.owner_seed as string,
    owner_public_key: r.owner_public_key as string,
    storage_key: r.storage_key as string,
    monitor_identity_seed: r.monitor_identity_seed as string | null,
    min_generation: r.min_generation as number | null,
    binding: binding(r.binding, sandbox),
  };
}

// Canonical order: validate a payload and rebuild it with the frozen field order.
export function parseMKPayload(value: unknown): MKPayload {
  const p = exact(typeof value === "string" ? JSON.parse(value) : value, [
    "version",
    "resources",
  ]);
  if (
    p.version !== 1 ||
    !Array.isArray(p.resources) ||
    p.resources.length > MAX_MK_RESOURCES
  )
    fail();
  const resources = p.resources.map(resource);
  const owners = new Set(resources.map((r) => r.owner_public_key));
  if (
    owners.size !== resources.length ||
    resources.some((r, i) => i > 0 && resources[i - 1].key_id >= r.key_id)
  )
    fail();
  return { version: 1, resources };
}

function contextFields(c: MKContext) {
  if (!USER.test(c.user_id) || !isID16(c.dek_id))
    fail("Invalid key bundle context.");
  return [c.api_origin, c.user_id, c.dek_id];
}
const mkAAD = (c: MKContext) => aad("tinfoil-mk-v1", ...contextFields(c));

const aesKey = (key: Uint8Array, usage: KeyUsage) =>
  crypto.subtle.importKey("raw", new Uint8Array(key), "AES-GCM", false, [
    usage,
  ]);

async function seal(
  prefix: string,
  key: Uint8Array,
  plain: Uint8Array,
  additionalData: Uint8Array<ArrayBuffer>,
) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData },
    await aesKey(key, "encrypt"),
    new Uint8Array(plain),
  );
  return `${prefix}${b64u(iv)}.${b64u(new Uint8Array(sealed))}`;
}

async function open(
  prefix: string,
  sealed: string,
  maxChars: number,
  key: Uint8Array,
  additionalData: Uint8Array<ArrayBuffer>,
) {
  // Bound the encoded size before decoding allocates.
  if (sealed.length > maxChars) fail();
  const [iv, ciphertext, extra] = sealed.startsWith(prefix)
    ? sealed.slice(prefix.length).split(".")
    : [];
  const nonce = unb64u(iv, 12);
  const body = unb64u(ciphertext);
  if (extra !== undefined) fail();
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: new Uint8Array(nonce), additionalData },
        await aesKey(key, "decrypt"),
        new Uint8Array(body),
      ),
    );
  } catch {
    fail("This key does not open this record for this account.");
  }
}

export async function sealMK(
  payload: MKPayload,
  dek: Uint8Array,
  context: MKContext,
): Promise<string> {
  const plain = utf8ToBytes(JSON.stringify(parseMKPayload(payload)));
  if (plain.length > MAX_MK_PLAINTEXT) fail("The key bundle is too large.");
  return seal("mk1.", dek, plain, mkAAD(context));
}

export async function openMK(
  envelope: string,
  dek: Uint8Array,
  context: MKContext,
): Promise<MKPayload> {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(
    await open("mk1.", envelope, MAX_MK_ENVELOPE, dek, mkAAD(context)),
  );
  const payload = parseMKPayload(text);
  // Only the canonical encoding is accepted, as in Go.
  if (JSON.stringify(payload) !== text) fail();
  return payload;
}

// --- manual recovery KEK ----------------------------------------------------

const manualAAD = (c: MKContext, recoveryID: string) => {
  if (!isID16(recoveryID)) fail();
  return aad("tinfoil-manual-kek-v1", ...contextFields(c), recoveryID);
};

export const wrapManualKEK = (
  kek: Uint8Array,
  dek: Uint8Array,
  c: MKContext,
  recoveryID: string,
) => seal("kek1.", kek, dek, manualAAD(c, recoveryID));

export async function unwrapManualKEK(
  wrapped: string,
  kek: Uint8Array,
  c: MKContext,
  recoveryID: string,
) {
  const dek = await open(
    "kek1.",
    wrapped,
    MANUAL_WRAPPED_CHARS,
    kek,
    manualAAD(c, recoveryID),
  );
  if (dek.length !== 32) fail();
  return dek;
}

const FILE_BEGIN = "-----BEGIN TINFOIL RECOVERY KEY-----";
const FILE_END = "-----END TINFOIL RECOVERY KEY-----";
export type ManualRecovery = {
  kek: Uint8Array;
  dek_id: string;
  recovery_id: string;
};

export const manualRecoveryFile = (r: ManualRecovery) =>
  `${FILE_BEGIN}\n${JSON.stringify({ version: 1, kek: b64u(r.kek), dek_id: r.dek_id, recovery_id: r.recovery_id })}\n${FILE_END}\n`;

export function parseManualRecoveryFile(text: string): ManualRecovery {
  const lines = text.trim().split(/\r?\n/);
  if (lines.length !== 3 || lines[0] !== FILE_BEGIN || lines[2] !== FILE_END)
    fail("This file is not a Tinfoil recovery key.");
  const r = exact(JSON.parse(lines[1]), [
    "version",
    "kek",
    "dek_id",
    "recovery_id",
  ]);
  if (r.version !== 1 || !isID16(r.dek_id) || !isID16(r.recovery_id))
    fail("This file is not a Tinfoil recovery key.");
  const recovery = {
    kek: unb64u(r.kek, 32),
    dek_id: r.dek_id as string,
    recovery_id: r.recovery_id as string,
  };
  if (manualRecoveryFile(recovery) !== lines.join("\n") + "\n")
    fail("This file is not a Tinfoil recovery key.");
  return recovery;
}

export const manualKEKStorageKey = (c: MKContext, recoveryID: string) =>
  ["tinfoil.manual-kek.v1", c.api_origin, c.user_id, c.dek_id, recoveryID].join(
    "|",
  );

// --- CLI key sync ----------------------------------------------------------------

export type KeySyncTargets = {
  terminal: string;
  api_origin: string;
  callback: string;
  completion: string;
};
export type KeySyncRequest = {
  hpke_pubkey: Uint8Array;
  request: string;
  user: string;
  account: string;
  expires: number;
  relay?: true;
};

function fragment(hash: string, keys: string[]): Record<string, string> {
  const params = new URLSearchParams(hash.replace(/^#/, ""));
  const out: Record<string, string> = {};
  for (const [key, value] of params) {
    if (!keys.includes(key) || key in out) fail("This link is not valid.");
    out[key] = value;
  }
  if (Object.keys(out).length !== keys.length || out.v !== "1")
    fail("This link is not valid.");
  return out;
}

export function parseKeySyncLaunch(
  hash: string,
  nowSeconds: number,
): KeySyncRequest {
  const relayed = new URLSearchParams(hash.replace(/^#/, "")).has("relay");
  const f = fragment(hash, [
    "v",
    "hpke_pubkey",
    "request",
    "user",
    "account",
    "expires",
    ...(relayed ? ["relay"] : []),
  ]);
  const expires = Number(f.expires);
  if (
    String(expires) !== f.expires ||
    !Number.isSafeInteger(expires) ||
    expires <= nowSeconds ||
    expires - nowSeconds > 600 ||
    !USER.test(f.user) ||
    !ACCOUNT.test(f.account) ||
    (relayed && f.relay !== "1")
  )
    fail("This key-sync request has expired or is not valid.");
  unb64u(f.request, 32);
  return {
    hpke_pubkey: unb64u(f.hpke_pubkey, 32),
    request: f.request,
    user: f.user,
    account: f.account,
    expires,
    ...(relayed && { relay: true as const }),
  };
}

export function canonicalKeySyncRequest(
  r: KeySyncRequest,
  t: KeySyncTargets,
): Uint8Array {
  const lines = [
    "tinfoil-cli-key-sync-v1",
    `hpke_pubkey=${b64u(r.hpke_pubkey)}`,
    `request=${r.request}`,
    `user=${r.user}`,
    `account=${r.account}`,
    `expires=${r.expires}`,
    ...(r.relay ? ["relay=1"] : []),
    `api_origin=${t.api_origin}`,
    `callback=${t.callback}`,
    `completion=${t.completion}`,
  ];
  return utf8ToBytes(lines.map((line) => line + "\n").join(""));
}

export function confirmationCode(canonical: Uint8Array): string {
  const digest = sha256(
    concatBytes(utf8ToBytes("tinfoil-cli-confirm-v1"), canonical),
  );
  let value = BigInt("0x" + bytesToHex(digest.subarray(0, 8))) % 24n ** 6n;
  let code = "";
  for (let i = 0; i < 6; i++, value /= 24n)
    code = CONFIRM_ALPHABET[Number(value % 24n)] + code;
  return `${code.slice(0, 3)}-${code.slice(3)}`;
}

export function confirmationCodeMatches(
  input: string,
  expected: string,
): boolean {
  const typed = input
    .replace(/[ \t-]/g, "")
    .replace(/[a-z]/g, (c) => c.toUpperCase());
  const want = expected.replace("-", "");
  if (
    typed.length !== 6 ||
    [...typed].some((c) => !CONFIRM_ALPHABET.includes(c))
  )
    return false;
  let diff = 0;
  for (let i = 0; i < 6; i++) diff |= typed.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0;
}

const keySyncSuite = () =>
  new CipherSuite(
    KEM_DHKEM_X25519_HKDF_SHA256,
    KDF_HKDF_SHA256,
    AEAD_AES_256_GCM,
  );
export const keySyncEnvelopeInfo = (canonical: Uint8Array) =>
  concatBytes(
    utf8ToBytes("tinfoil-cli-key-sync-envelope-v1\0"),
    sha256(canonical),
  );

export type KeySyncEnvelope = {
  user_id: string;
  dek: { dek_id: string; dek: Uint8Array };
};

// Seals keys for the confirmed CLI request; OAuth codes and tokens never enter this handoff.
export async function sealKeySyncEnvelope(
  r: KeySyncRequest,
  t: KeySyncTargets,
  e: KeySyncEnvelope,
): Promise<string> {
  if (
    !USER.test(e.user_id) ||
    e.user_id !== r.user ||
    !e.dek ||
    !isID16(e.dek.dek_id) ||
    e.dek.dek.length !== 32
  )
    fail("Invalid key-sync result.");
  const body = {
    v: 1,
    request: r.request,
    user_id: e.user_id,
    expires: r.expires,
    dek_id: e.dek.dek_id,
    dek: b64u(e.dek.dek),
  };
  const suite = keySyncSuite();
  const { encapsulatedSecret, ciphertext } = await suite.Seal(
    await suite.DeserializePublicKey(r.hpke_pubkey),
    utf8ToBytes(JSON.stringify(body)),
    { info: keySyncEnvelopeInfo(canonicalKeySyncRequest(r, t)) },
  );
  const payload = b64u(concatBytes(encapsulatedSecret, ciphertext));
  if (payload.length > MAX_KEY_SYNC_PAYLOAD)
    fail("The key-sync result is too large.");
  return payload;
}

export const keySyncCallbackURL = (t: KeySyncTargets, payload: string) =>
  `${t.callback}?payload=${payload}`;

export function parseKeySyncCompletion(hash: string) {
  const f = fragment(hash, ["v", "request", "user", "account"]);
  if (!USER.test(f.user) || !ACCOUNT.test(f.account))
    fail("This link is not valid.");
  unb64u(f.request, 32);
  return { request: f.request, user: f.user, account: f.account };
}

// --- /start -------------------------------------------------------------------

export type StartRole = "monitor" | "sandbox";
export type StartRequest = {
  state: string;
  user: string;
  account: string;
  mode: "tmk" | "umk";
  roles: StartRole[];
};

export function parseStartRequest(hash: string): StartRequest {
  const f = fragment(hash, ["v", "state", "user", "account", "mode", "roles"]);
  if (
    !USER.test(f.user) ||
    !ACCOUNT.test(f.account) ||
    !["tmk", "umk"].includes(f.mode) ||
    !["monitor", "sandbox", "monitor,sandbox"].includes(f.roles)
  )
    fail("This setup link is not valid.");
  unb64u(f.state, 32);
  return {
    state: f.state,
    user: f.user,
    account: f.account,
    mode: f.mode as StartRequest["mode"],
    roles: f.roles.split(",") as StartRole[],
  };
}

export function startReturnURL(
  dashboard: string,
  request: StartRequest,
  keys: Record<StartRole, { public_key: string; key_id: string }>,
) {
  const params = new URLSearchParams({
    v: "1",
    state: request.state,
    mode: request.mode,
  });
  for (const role of request.roles) {
    params.set(role, keys[role].public_key);
    params.set(`${role}_key_id`, keys[role].key_id);
  }
  return `${dashboard}#${params}`;
}

export const startErrorURL = (
  dashboard: string,
  state: string,
  error: "cancelled" | "account_mismatch" | "setup_lost" | "unsupported",
) => `${dashboard}#${new URLSearchParams({ v: "1", state, error })}`;
