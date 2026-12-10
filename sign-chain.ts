/**
 * Velopact · sign-chain v1 · эталон журнала событий и печати сервера.
 *
 * Работает в Cloudflare Workers, в браузере и в Node 20+. В проект копируется как есть:
 * functions/_lib/sign/chain.ts (сервер) и src/sign/chain.ts (клиент, проверка).
 *
 * Журнал: каждое событие хранит хеш предыдущего. Изменить или убрать событие задним числом
 * нельзя: цепочка перестанет сходиться, а голова цепочки (chainHead) входит в печать.
 * Печать: подпись Ed25519 сервера под строкой sealMessage(). Открытый ключ лежит на
 * /.well-known/velopact-seal.json, поэтому печать проверяется без участия Velopact.
 */

const te = new TextEncoder();
const subtle = globalThis.crypto.subtle;
const bs = (u: Uint8Array): BufferSource => u as unknown as BufferSource;

export const GENESIS = "0".repeat(64);

export type SignEventType =
  | "room_created"
  | "document_uploaded"
  | "opened"
  | "signed"
  | "declined"
  | "completed"
  | "voided"
  | "expired"
  | "purged"
  // Добавлено для волн W51-W100. Хеш события считается от строки типа, поэтому старые журналы не меняются.
  | "step_started"
  | "approved"
  | "extended"
  | "suspended"
  | "reinstated";

export type SignEvent = {
  seq: number;
  type: SignEventType;
  /** "sender", "system" или signerId. */
  actor: string;
  /** Время сервера, unix ms. */
  at: number;
  /** Строка canonicalJson от данных события. Без имён и почты: сервер их не знает. */
  data: string;
  prevHash: string;
  hash: string;
};

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const sha256Hex = async (s: string) => hex(new Uint8Array(await subtle.digest("SHA-256", bs(te.encode(s)))));

/** JSON с ключами по алфавиту и без пробелов: одна и та же строка на любой платформе. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const o = value as Record<string, unknown>;
  return `{${Object.keys(o)
    .filter((k) => o[k] !== undefined)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
    .join(",")}}`;
}

export const eventHash = (prevHash: string, seq: number, type: string, actor: string, at: number, data: string) =>
  sha256Hex(`${prevHash}\n${seq}\n${type}\n${actor}\n${at}\n${data}`);

/** prev = последнее событие комнаты или null для первого. */
export async function appendEvent(
  prev: Pick<SignEvent, "seq" | "hash"> | null,
  type: SignEventType,
  actor: string,
  at: number,
  dataObj: Record<string, unknown>,
): Promise<SignEvent> {
  const seq = prev ? prev.seq + 1 : 1;
  const prevHash = prev ? prev.hash : GENESIS;
  const data = canonicalJson(dataObj);
  return { seq, type, actor, at, data, prevHash, hash: await eventHash(prevHash, seq, type, actor, at, data) };
}

/** Клиент вызывает это на странице проверки и в комнате. */
export async function verifyChain(events: SignEvent[]): Promise<{ ok: boolean; brokenAt?: number; head: string }> {
  let prevHash = GENESIS;
  let seq = 0;
  for (const e of events) {
    seq += 1;
    const expect = await eventHash(prevHash, seq, e.type, e.actor, e.at, e.data);
    if (e.seq !== seq || e.prevHash !== prevHash || e.hash !== expect) return { ok: false, brokenAt: seq, head: prevHash };
    prevHash = e.hash;
  }
  return { ok: true, head: prevHash };
}

export type SealRecord = {
  roomId: string;
  /** hex SHA-256 итогового PDF (открытого текста). Его считает клиент подписанта. */
  finalSha256: string;
  /** Время сервера, unix ms. */
  completedAt: number;
  signerCount: number;
  chainHead: string;
};

/** Ровно эта строка подписывается. Менять формат нельзя: старые печати перестанут проверяться. */
export const sealMessage = (r: SealRecord): string =>
  [
    "velopact-seal-v1",
    `room:${r.roomId}`,
    `doc:${r.finalSha256}`,
    `at:${new Date(r.completedAt).toISOString()}`,
    `signers:${r.signerCount}`,
    `chain:${r.chainHead}`,
  ].join("\n");

const b64u = (bytes: Uint8Array) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64 = (s: string) => {
  const n = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(n + "=".repeat((4 - (n.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};

/**
 * Сервер. privatePkcs8B64 берётся из секрета SEAL_PRIVATE_KEY и нигде не логируется.
 * Если Workers ответит NotSupportedError на имя "Ed25519", сверься с документацией
 * Web Crypto в Workers: в старых версиях имя было { name: "NODE-ED25519", namedCurve: "NODE-ED25519" }.
 */
export async function signSeal(privatePkcs8B64: string, record: SealRecord): Promise<string> {
  const key = await subtle.importKey("pkcs8", bs(unb64(privatePkcs8B64)), { name: "Ed25519" }, false, ["sign"]);
  return b64u(new Uint8Array(await subtle.sign({ name: "Ed25519" }, key, bs(te.encode(sealMessage(record))))));
}

/** Клиент и кто угодно снаружи. publicJwk берётся из /.well-known/velopact-seal.json по kid. */
export async function verifySeal(publicJwk: JsonWebKey, record: SealRecord, seal: string): Promise<boolean> {
  try {
    const key = await subtle.importKey("jwk", publicJwk, { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, key, bs(unb64(seal)), bs(te.encode(sealMessage(record))));
  } catch {
    return false;
  }
}

/**
 * Подпись произвольной строки тем же ключом печати. Нужна для утверждения о домене пространства (W75).
 * Строку собирает domainClaimMessage() из sign-extras.ts. Строки формата печати этой функцией не подписываются.
 */
export async function signText(privatePkcs8B64: string, message: string): Promise<string> {
  if (message.startsWith("velopact-seal-v1")) throw new Error("reserved_prefix");
  const key = await subtle.importKey("pkcs8", bs(unb64(privatePkcs8B64)), { name: "Ed25519" }, false, ["sign"]);
  return b64u(new Uint8Array(await subtle.sign({ name: "Ed25519" }, key, bs(te.encode(message)))));
}

export async function verifyText(publicJwk: JsonWebKey, message: string, signature: string): Promise<boolean> {
  try {
    if (message.startsWith("velopact-seal-v1")) return false;
    const key = await subtle.importKey("jwk", publicJwk, { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, key, bs(unb64(signature)), bs(te.encode(message)));
  } catch {
    return false;
  }
}

/** Только для tools/gen-secret.mjs и тестов. */
export async function generateSealKeyPair(): Promise<{ publicJwk: JsonWebKey; privatePkcs8B64: string }> {
  const pair = (await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const publicJwk = await subtle.exportKey("jwk", pair.publicKey);
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey));
  const b64 = btoa(String.fromCharCode(...pkcs8));
  return { publicJwk: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x }, privatePkcs8B64: b64 };
}
