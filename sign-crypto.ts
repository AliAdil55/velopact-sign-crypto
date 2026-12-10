/**
 * Velopact · sign-crypto v1 · эталонная реализация клиентского шифрования комнаты подписи.
 *
 * Без зависимостей. Работает в браузере, в Cloudflare Workers и в Node 20+ (везде WebCrypto).
 * В проект копируется как есть: src/sign/crypto.ts. Менять алгоритмы, строки info, формат AAD
 * и раскладку байтов НЕЛЬЗЯ: по ним собраны контрольные векторы (vectors.json) и старые ссылки.
 *
 * Схема:
 *   roomKey (32 случайных байта) живёт только во фрагменте ссылки, после #k=, и на сервер не уходит.
 *   HKDF-SHA-256(roomKey, salt = roomId) даёт пять независимых значений:
 *     /doc       ключ AES-256-GCM для PDF
 *     /meta      ключ AES-256-GCM для метаданных (название, имена, поля)
 *     /evidence  ключ AES-256-GCM для доказательств подписанта
 *     /read      токен чтения (сервер хранит только его SHA-256)
 *     /status    токен статуса для ИИ-агента (только счётчики, без шифротекста)
 *   Блок = IV(12 байт) || AES-GCM(ciphertext || tag). AAD = "vp-sign-v1|roomId|kind|n".
 */

export const SIGN_V = "vp-sign-v1";
export const CHUNK_BYTES = 524_288; // 512 KiB, строка D1 не длиннее 2 000 000 байт
export const MAX_DOC_BYTES = 10 * 1024 * 1024; // 10 MiB
export const MAX_SIGNERS = 5;
export const PBKDF2_ITERATIONS = 600_000;

export type BlobKind = "doc" | "meta" | "evidence";

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = globalThis.crypto.subtle;
/** TypeScript 5.7+ различает Uint8Array<ArrayBuffer> и <ArrayBufferLike>; WebCrypto принимает оба. */
const bs = (u: Uint8Array): BufferSource => u as unknown as BufferSource;

export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  // getRandomValues отдаёт не больше 65 536 байт за вызов
  for (let i = 0; i < n; i += 65_536) globalThis.crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65_536)));
  return out;
}

export function b64u(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64u(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad_base64url");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.digest("SHA-256", bs(data)));
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return hex(await sha256(typeof data === "string" ? te.encode(data) : data));
}

/** 16 байт, 22 символа base64url. Создаёт клиент, сервер проверяет уникальность. */
export const newRoomId = (): string => b64u(randomBytes(16));
/** 32 байта. Никогда не отправляется на сервер. */
export const newRoomKey = (): Uint8Array => randomBytes(32);
/** 32 байта, 43 символа. Для manageToken и signerToken. */
export const newToken = (): string => b64u(randomBytes(32));
/** 6 байт, 8 символов. */
export const newSignerId = (): string => b64u(randomBytes(6));

export type RoomSecrets = {
  roomId: string;
  docKey: CryptoKey;
  metaKey: CryptoKey;
  evidenceKey: CryptoKey;
  /** Bearer-токен для GET комнаты и блоков. */
  readToken: string;
  /** Bearer-токен только для статуса (его можно дать ИИ-агенту). */
  statusToken: string;
  /** hex SHA-256 от токенов: именно их клиент отдаёт серверу при создании комнаты. */
  readHash: string;
  statusHash: string;
};

export async function deriveRoom(roomId: string, roomKey: Uint8Array): Promise<RoomSecrets> {
  if (roomKey.length !== 32) throw new Error("bad_room_key");
  if (!/^[A-Za-z0-9_-]{22}$/.test(roomId)) throw new Error("bad_room_id");
  const base = await subtle.importKey("raw", bs(roomKey), "HKDF", false, ["deriveBits", "deriveKey"]);
  const params = (label: string): HkdfParams => ({
    name: "HKDF",
    hash: "SHA-256",
    salt: bs(te.encode(roomId)),
    info: bs(te.encode(`${SIGN_V}/${label}`)),
  });
  const aes = (label: string) =>
    subtle.deriveKey(params(label), base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const token = async (label: string) => b64u(new Uint8Array(await subtle.deriveBits(params(label), base, 256)));
  const [docKey, metaKey, evidenceKey, readToken, statusToken] = await Promise.all([
    aes("doc"),
    aes("meta"),
    aes("evidence"),
    token("read"),
    token("status"),
  ]);
  return {
    roomId,
    docKey,
    metaKey,
    evidenceKey,
    readToken,
    statusToken,
    readHash: await sha256Hex(unb64u(readToken)),
    statusHash: await sha256Hex(unb64u(statusToken)),
  };
}

/** hex SHA-256 от токена: так сервер хранит manageToken и signerToken. */
export const tokenHash = (token: string): Promise<string> => sha256Hex(unb64u(token));

const aad = (roomId: string, kind: BlobKind, n: number): Uint8Array => te.encode(`${SIGN_V}|${roomId}|${kind}|${n}`);

/**
 * n: для doc это номер версии документа (0 = оригинал, 1.. = после каждой подписи),
 *    для meta всегда 0, для evidence это position подписанта (1..5).
 * iv передавать только в тестах с контрольными векторами.
 */
export async function encryptBlob(
  key: CryptoKey,
  roomId: string,
  kind: BlobKind,
  n: number,
  plain: Uint8Array,
  iv: Uint8Array = randomBytes(12),
): Promise<Uint8Array> {
  if (iv.length !== 12) throw new Error("bad_iv");
  const ct = new Uint8Array(
    await subtle.encrypt({ name: "AES-GCM", iv: bs(iv), additionalData: bs(aad(roomId, kind, n)) }, key, bs(plain)),
  );
  const out = new Uint8Array(12 + ct.length);
  out.set(iv, 0);
  out.set(ct, 12);
  return out;
}

/** Бросает исключение, если изменён хоть один бит, перепутана комната, тип или номер версии. */
export async function decryptBlob(
  key: CryptoKey,
  roomId: string,
  kind: BlobKind,
  n: number,
  sealed: Uint8Array,
): Promise<Uint8Array> {
  if (sealed.length < 12 + 16) throw new Error("blob_too_short");
  try {
    return new Uint8Array(
      await subtle.decrypt(
        { name: "AES-GCM", iv: bs(sealed.subarray(0, 12)), additionalData: bs(aad(roomId, kind, n)) },
        key,
        bs(sealed.subarray(12)),
      ),
    );
  } catch {
    throw new Error("decrypt_failed");
  }
}

export const encryptJson = async (key: CryptoKey, roomId: string, kind: BlobKind, n: number, value: unknown) =>
  b64u(await encryptBlob(key, roomId, kind, n, te.encode(JSON.stringify(value))));

export const decryptJson = async <T>(key: CryptoKey, roomId: string, kind: BlobKind, n: number, b64: string) =>
  JSON.parse(td.decode(await decryptBlob(key, roomId, kind, n, unb64u(b64)))) as T;

export function splitChunks(bytes: Uint8Array, size: number = CHUNK_BYTES): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let i = 0; i < bytes.length; i += size) out.push(bytes.subarray(i, i + size));
  return out;
}

export function joinChunks(chunks: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

/* ---------- Ссылки ---------- */

export type LinkParts = {
  roomId: string;
  /** roomKey в base64url (43 символа). Пусто, если ключ закрыт кодом доступа (тогда есть kw). */
  k?: string;
  /** roomKey, завёрнутый кодом доступа: результат wrapKeyWithCode. */
  kw?: string;
  signerId?: string;
  signerToken?: string;
  manageToken?: string;
};

const T43 = /^[A-Za-z0-9_-]{43}$/;

/** https://velopact.com/s/<roomId>#k=<key>&s=<signerId>.<signerToken> */
export function buildLink(origin: string, p: LinkParts): string {
  const f: string[] = [];
  if (p.k) f.push(`k=${p.k}`);
  if (p.kw) f.push(`kw=${p.kw}`);
  if (p.signerId && p.signerToken) f.push(`s=${p.signerId}.${p.signerToken}`);
  if (p.manageToken) f.push(`m=${p.manageToken}`);
  return `${origin.replace(/\/$/, "")}/s/${p.roomId}#${f.join("&")}`;
}

/** null, если ссылка обрезана или испорчена. Тогда показываем экран «ссылка неполная». */
export function parseLink(url: string): LinkParts | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  const m = /^\/s\/([A-Za-z0-9_-]{22})\/?$/.exec(u.pathname);
  if (!m) return null;
  const q = new URLSearchParams(u.hash.replace(/^#/, ""));
  const out: LinkParts = { roomId: m[1] };
  const k = q.get("k");
  const kw = q.get("kw");
  if (k) {
    if (!T43.test(k)) return null;
    out.k = k;
  }
  if (kw) {
    if (!/^[A-Za-z0-9_-]{80}$/.test(kw)) return null; // 12 IV + 32 ключ + 16 tag = 60 байт
    out.kw = kw;
  }
  if (!out.k && !out.kw) return null;
  const s = q.get("s");
  if (s) {
    const sm = /^([A-Za-z0-9_-]{8})\.([A-Za-z0-9_-]{43})$/.exec(s);
    if (!sm) return null;
    out.signerId = sm[1];
    out.signerToken = sm[2];
  }
  const mt = q.get("m");
  if (mt) {
    if (!T43.test(mt)) return null;
    out.manageToken = mt;
  }
  return out;
}

/* ---------- Код доступа (волна W16): второй фактор без участия сервера ---------- */

/** Код из 10 символов без похожих букв: около 50 бит. Его отправитель передаёт другим каналом. */
export function newAccessCode(): string {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // 31 символ, без I L O 0 1
  let out = "";
  while (out.length < 10) {
    const b = randomBytes(1)[0];
    if (b < 248) out += alphabet[b % 31]; // 248 = 31 * 8, без перекоса
  }
  return `${out.slice(0, 5)}-${out.slice(5)}`;
}

async function codeKey(roomId: string, code: string): Promise<CryptoKey> {
  const norm = code.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const base = await subtle.importKey("raw", bs(te.encode(norm)), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: bs(te.encode(`${SIGN_V}/code|${roomId}`)), iterations: PBKDF2_ITERATIONS },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function wrapKeyWithCode(roomKey: Uint8Array, roomId: string, code: string): Promise<string> {
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await subtle.encrypt({ name: "AES-GCM", iv: bs(iv), additionalData: bs(te.encode(`${SIGN_V}|${roomId}|kw`)) }, await codeKey(roomId, code), bs(roomKey)),
  );
  return b64u(joinChunks([iv, ct]));
}

/** Бросает wrong_code, если код неверный. */
export async function unwrapKeyWithCode(kw: string, roomId: string, code: string): Promise<Uint8Array> {
  const raw = unb64u(kw);
  try {
    return new Uint8Array(
      await subtle.decrypt(
        { name: "AES-GCM", iv: bs(raw.subarray(0, 12)), additionalData: bs(te.encode(`${SIGN_V}|${roomId}|kw`)) },
        await codeKey(roomId, code),
        bs(raw.subarray(12)),
      ),
    );
  } catch {
    throw new Error("wrong_code");
  }
}
