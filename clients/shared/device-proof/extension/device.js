const signingAlgorithm = { name: "ECDSA", namedCurve: "P-256" };
const signatureParameters = { name: "ECDSA", hash: "SHA-256" };

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("kagishiro-sp01-01a", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("devices");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// Candidate generation happens outside the transaction. A competing first
// opener may have committed a device in the meantime, so check again on write.
function readDevice(database, candidate) {
  return new Promise((resolve, reject) => {
    const tx = database.transaction("devices", candidate ? "readwrite" : "readonly");
    const store = tx.objectStore("devices");
    const request = store.get("source");
    let device;
    request.onsuccess = () => {
      device = request.result;
      if (!device && candidate) {
        device = candidate;
        store.add(candidate, "source");
      }
    };
    tx.oncomplete = () => resolve(device);
    tx.onabort = () => reject(tx.error || new Error("設備資料寫入中斷"));
  });
}

async function loadDevice() {
  const database = await openDatabase();
  try {
    const saved = await readDevice(database);
    if (saved) return saved;
    const [signing, wrapping] = await Promise.all([
      crypto.subtle.generateKey(signingAlgorithm, false, ["sign", "verify"]),
      crypto.subtle.generateKey({ name: "AES-KW", length: 256 }, false, ["wrapKey", "unwrapKey"])
    ]);
    return await readDevice(database, { signing, wrapping });
  } finally {
    database.close();
  }
}

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function exportRejected(format, key) {
  try {
    await crypto.subtle.exportKey(format, key);
    return false;
  } catch (error) {
    if (error.name === "InvalidAccessError") return true;
    throw error;
  }
}

async function verifyUnwrap(wrappingKey) {
  const algorithm = { name: "AES-GCM", length: 256 };
  const testKey = await crypto.subtle.generateKey(algorithm, true, ["encrypt", "decrypt"]);
  const wrapped = await crypto.subtle.wrapKey("raw", testKey, wrappingKey, "AES-KW");
  const unwrapped = await crypto.subtle.unwrapKey(
    "raw", wrapped, wrappingKey, "AES-KW", algorithm, false, ["decrypt"]
  );
  const input = crypto.getRandomValues(new Uint8Array(16));
  const params = { name: "AES-GCM", iv: crypto.getRandomValues(new Uint8Array(12)) };
  const ciphertext = await crypto.subtle.encrypt(params, testKey, input);
  const decrypted = new Uint8Array(await crypto.subtle.decrypt(params, unwrapped, ciphertext));
  return input.length === decrypted.length && input.every((byte, i) => byte === decrypted[i]);
}

export function decodeChallenge(text) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) {
    throw new Error("驗證器挑戰必須是 32 位元組的無填充 base64url");
  }
  const raw = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "=");
  const bytes = Uint8Array.from(raw, char => char.charCodeAt(0));
  if (bytes.length !== 32 || base64url(bytes) !== text) {
    throw new Error("驗證器挑戰編碼不符合規範");
  }
  return bytes;
}

export async function createProof(challenge) {
  const device = await loadDevice();
  const other = await crypto.subtle.generateKey(signingAlgorithm, false, ["sign", "verify"]);
  const signature = await crypto.subtle.sign(signatureParameters, device.signing.privateKey, challenge);
  const [publicKey, otherPublicKey, verified, wrongKeyVerified, signingKeyExportRejected,
    wrappingKeyExportRejected, unwrapVerified] = await Promise.all([
    crypto.subtle.exportKey("raw", device.signing.publicKey),
    crypto.subtle.exportKey("raw", other.publicKey),
    crypto.subtle.verify(signatureParameters, device.signing.publicKey, signature, challenge),
    crypto.subtle.verify(signatureParameters, other.publicKey, signature, challenge),
    exportRejected("pkcs8", device.signing.privateKey),
    exportRejected("raw", device.wrapping),
    verifyUnwrap(device.wrapping)
  ]);
  return {
    challenge: base64url(challenge), signature: base64url(signature),
    publicKey: base64url(publicKey), otherPublicKey: base64url(otherPublicKey),
    verified, wrongKeyVerified, signingKeyExportRejected, wrappingKeyExportRejected, unwrapVerified,
    signingAlgorithm: "ECDSA-P256-SHA256", signingUsages: device.signing.privateKey.usages,
    wrappingAlgorithm: "AES-KW-256", wrappingUsages: device.wrapping.usages
  };
}
