require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const { GoogleAuth } = require("google-auth-library");

const app = express();
app.use(express.json({ limit: "1mb" }));

const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || "gen-lang-client-0774111996";
const DATABASE_ID =
  process.env.FIRESTORE_DATABASE_ID ||
  "ai-studio-android-rifasgem-80404372-dd69-4643-9d8e-2a4f76d5c133";
const VAPID_PUBLIC_KEY =
  process.env.FCM_VAPID_PUBLIC_KEY ||
  "BBjC4C_qvq7cooKkokDOvg3ShHJZWYYwStb4zibY6vYLM6QWvtEjkPsBUW1PhJRkx5hpJL4ibXZUgrzJTkwk0WI";
const PUSH_RELAY_SECRET = (process.env.PUSH_RELAY_SECRET || "").trim();
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || "escobar771@gmail.com")
  .split(",")
  .map((e) => e.trim().toLowerCase())
  .filter(Boolean);

function getServiceAccountCredentials() {
  const raw = (process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "").trim();
  if (!raw) {
    throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON no está configurado.");
  }
  return JSON.parse(raw);
}

const googleAuth = new GoogleAuth({
  credentials: process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    ? getServiceAccountCredentials()
    : undefined,
  scopes: [
    "https://www.googleapis.com/auth/firebase.messaging",
    "https://www.googleapis.com/auth/datastore"
  ]
});

async function getAccessToken() {
  const client = await googleAuth.getClient();
  const res = await client.getAccessToken();
  return typeof res === "string" ? res : res.token;
}

function tokenDocId(token) {
  return crypto.createHash("sha256").update(token.trim()).digest("hex").slice(0, 32);
}

function firestoreBaseUrl() {
  return `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/${DATABASE_ID}/documents`;
}

async function listCollectionDocs(accessToken, collectionPath) {
  const docs = [];
  let pageToken = "";
  do {
    const url = `${firestoreBaseUrl()}/${collectionPath}?pageSize=300${
      pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""
    }`;
    const resp = await fetch(url, {
      headers: { Authorization: `Bearer ${accessToken}` }
    });
    if (!resp.ok) break;
    const json = await resp.json();
    if (Array.isArray(json.documents)) {
      docs.push(...json.documents);
    }
    pageToken = json.nextPageToken || "";
  } while (pageToken);
  return docs;
}

async function collectRegisteredTokens(accessToken) {
  const tokenMap = new Map();

  const registerToken = (token, docName, uid) => {
    const clean = typeof token === "string" ? token.trim() : "";
    if (!clean || clean.length < 20) return;
    if (!tokenMap.has(clean)) tokenMap.set(clean, []);
    tokenMap.get(clean).push({ docName, uid: uid || "" });
  };

  // 1. Colección global fcm_tokens
  const fcmDocs = await listCollectionDocs(accessToken, "fcm_tokens");
  for (const doc of fcmDocs) {
    const fields = doc.fields || {};
    if (fields.active && fields.active.booleanValue === false) continue;
    const token = fields.token?.stringValue || "";
    const uid = fields.uid?.stringValue || "";
    registerToken(token, doc.name, uid);
  }

  // 2. Colección usuarios/{uid}/fcmTokens
  const usuariosDocs = await listCollectionDocs(accessToken, "usuarios");
  for (const uDoc of usuariosDocs) {
    const uid = uDoc.name.split("/").pop();
    const fields = uDoc.fields || {};
    const singleToken = fields.fcmToken?.stringValue || "";
    if (singleToken) registerToken(singleToken, null, uid);
    const arrayVals = fields.fcmTokens?.arrayValue?.values || [];
    for (const v of arrayVals) {
      if (v.stringValue) registerToken(v.stringValue, null, uid);
    }
    const subDocs = await listCollectionDocs(accessToken, `usuarios/${uid}/fcmTokens`);
    for (const sub of subDocs) {
      const subFields = sub.fields || {};
      if (subFields.active && subFields.active.booleanValue === false) continue;
      registerToken(subFields.token?.stringValue || "", sub.name, uid);
    }
  }

  // 3. Colección users/{uid} (respaldo si fcm_tokens aún no se sincronizó)
  const usersDocs = await listCollectionDocs(accessToken, "users");
  for (const userDoc of usersDocs) {
    const uid = userDoc.name.split("/").pop();
    const fields = userDoc.fields || {};
    const singleToken = fields.fcmToken?.stringValue || "";
    if (singleToken) registerToken(singleToken, null, uid);
  }

  return tokenMap;
}

async function deleteInvalidTokensFromFirestore(accessToken, invalidTokens, tokenMap) {
  if (!invalidTokens.length) return 0;
  let cleaned = 0;

  for (const badToken of invalidTokens) {
    const hashId = tokenDocId(badToken);
    const entries = tokenMap.get(badToken) || [];
    const urlsToDelete = new Set([
      `${firestoreBaseUrl()}/fcm_tokens/${hashId}`
    ]);
    for (const entry of entries) {
      if (entry.docName) {
        urlsToDelete.add(`https://firestore.googleapis.com/v1/${entry.docName}`);
      }
      if (entry.uid) {
        urlsToDelete.add(`${firestoreBaseUrl()}/usuarios/${entry.uid}/fcmTokens/${hashId}`);
      }
    }

    for (const url of urlsToDelete) {
      try {
        await fetch(url, {
          method: "DELETE",
          headers: { Authorization: `Bearer ${accessToken}` }
        });
      } catch (_) {}
    }
    cleaned++;
  }

  return cleaned;
}

function resolveClickAction(action, type, route) {
  const normAction = String(action || "").trim().toUpperCase();
  const normType = String(type || "").trim().toUpperCase();
  const normRoute = String(route || "").trim().toLowerCase();

  if (
    normAction === "OPEN_ENCUESTA" ||
    normType === "OPEN_ENCUESTA" ||
    normType === "POLL" ||
    normType === "ENCUESTA" ||
    normType === "GLOBAL_POLL" ||
    normType === "GLOBAL_ANNOUNCEMENT" ||
    normType === "ANNOUNCEMENT" ||
    normType === "AVISO_GLOBAL" ||
    normRoute.includes("encuesta")
  ) {
    return "com.example.gemawin.OPEN_ENCUESTA";
  }

  if (
    normAction === "OPEN_LIVE_DRAW" ||
    normType === "LIVE_DRAW" ||
    normType === "GLOBAL_DRAW_STARTED" ||
    normType === "DRAW_STARTED" ||
    normType === "SORTEO_INICIADO" ||
    normType === "SORTEO_EN_VIVO" ||
    normType === "SOLD_OUT_GLOBAL" ||
    normRoute.includes("live_draw")
  ) {
    return "com.example.gemawin.OPEN_LIVE_DRAW";
  }

  if (
    normAction === "OPEN_HOME" ||
    normType === "PROMO" ||
    normType === "GOLDEN_TICKET" ||
    normRoute === "home"
  ) {
    return "com.example.gemawin.OPEN_HOME";
  }

  return "com.example.gemawin.OPEN_ACTIVE_RAFFLE";
}

async function sendFcmV1Message(accessToken, target, payload) {
  const fcmUrl = `https://fcm.googleapis.com/v1/projects/${PROJECT_ID}/messages:send`;
  const title = String(payload.title || "🎉 ¡Nuevo Sorteo Activo en Gema Win!").trim();
  const body = String(
    payload.body ||
      "Ya está disponible un nuevo sorteo. Toca aquí para abrir el sorteo activo y elegir tus números."
  ).trim();
  const type = String(payload.type || "NEW_RAFFLE");
  const action = String(payload.action || "OPEN_ACTIVE_RAFFLE");
  const route = String(payload.route || "active_raffle");
  const raffleId = String(payload.raffleId || "");
  const raffleTitle = String(payload.raffleTitle || title);
  const isFlash = String(Boolean(payload.isFlash));
  const alertId = String(payload.alertId || `${type}_${raffleId || Date.now()}`);
  const topic = String(payload.topic || "all_users");
  const resolvedClickAction = resolveClickAction(action, type, route);
  const openEncuestaFlag =
    Boolean(payload.openEncuesta) || resolvedClickAction === "com.example.gemawin.OPEN_ENCUESTA";

  const message = {
    ...target,
    notification: { title, body },
    data: {
      type,
      action,
      route,
      raffleId,
      raffleTitle,
      isFlash,
      openEncuesta: String(openEncuestaFlag),
      alertId,
      topic,
      title,
      body,
      vapidPublicKey: VAPID_PUBLIC_KEY,
      click_action: resolvedClickAction
    },
    android: {
      priority: "HIGH",
      ttl: "86400s",
      notification: {
        title,
        body,
        channel_id: "rifas_gema_channel",
        sound: "default",
        default_sound: true,
        default_vibrate_timings: true,
        notification_priority: "PRIORITY_MAX",
        visibility: "PUBLIC",
        click_action: resolvedClickAction
      }
    }
  };

  const resp = await fetch(fcmUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ message })
  });

  const text = await resp.text();
  let json = {};
  try {
    json = JSON.parse(text);
  } catch (_) {}

  if (resp.ok) {
    return { ok: true, name: json.name || "" };
  }

  const fcmErrorCode =
    json?.error?.details?.find((d) => d.errorCode)?.errorCode ||
    json?.error?.status ||
    "";
  return {
    ok: false,
    status: resp.status,
    errorCode: fcmErrorCode,
    message: json?.error?.message || text
  };
}

let cachedCerts = { certs: null, expiresAt: 0 };

async function getFirebasePublicCerts() {
  if (cachedCerts.certs && Date.now() < cachedCerts.expiresAt) {
    return cachedCerts.certs;
  }
  const resp = await fetch(
    "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
  );
  if (!resp.ok) throw new Error("No se pudieron obtener certificados públicos de Firebase Auth");
  const cacheControl = resp.headers.get("cache-control") || "";
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600 * 1000;
  const certs = await resp.json();
  cachedCerts = { certs, expiresAt: Date.now() + ttlMs };
  return certs;
}

function verifyFirebaseJwtSignature(idToken, certs) {
  try {
    const parts = idToken.split(".");
    if (parts.length !== 3) return null;
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    const certPem = certs[header.kid];
    if (!certPem || header.alg !== "RS256") return null;

    const verifier = crypto.createVerify("RSA-SHA256");
    verifier.update(`${parts[0]}.${parts[1]}`);
    verifier.end();
    const isValidSig = verifier.verify(certPem, Buffer.from(parts[2], "base64url"));
    if (!isValidSig) return null;

    const nowSec = Math.floor(Date.now() / 1000);
    if (
      payload.aud !== PROJECT_ID ||
      payload.iss !== `https://securetoken.google.com/${PROJECT_ID}` ||
      !payload.sub ||
      Number(payload.exp || 0) <= nowSec
    ) {
      return null;
    }
    return payload;
  } catch (_) {
    return null;
  }
}

async function authorizeRequest(req) {
  const secretHeader = (req.headers["x-push-secret"] || "").trim();
  if (PUSH_RELAY_SECRET && secretHeader === PUSH_RELAY_SECRET) {
    return { authorized: true, status: 200 };
  }

  const authHeader = (req.headers.authorization || "").trim();
  const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!idToken) {
    return { authorized: false, status: 401, reason: "Missing Authorization Bearer token" };
  }

  const certs = await getFirebasePublicCerts();
  const payloadJson = verifyFirebaseJwtSignature(idToken, certs);
  if (!payloadJson) {
    return { authorized: false, status: 401, reason: "Invalid or expired Firebase ID token" };
  }

  const email = String(payloadJson.email || "").trim().toLowerCase();
  const isEmailVerified = payloadJson.email_verified === true;
  const isAdmin = Boolean(email) && isEmailVerified && ADMIN_EMAILS.includes(email);
  if (!isAdmin) {
    return { authorized: false, status: 403, reason: "Admin privileges required" };
  }

  return { authorized: true, status: 200, email };
}

async function requireAdminAuth(req, res, next) {
  try {
    const authCheck = await authorizeRequest(req);
    if (!authCheck.authorized) {
      return res.status(authCheck.status || 401).json({
        error: authCheck.reason || "Unauthorized"
      });
    }
    req.adminUser = authCheck;
    return next();
  } catch (err) {
    console.error("Auth error:", err);
    return res.status(401).json({ error: "Failed to verify Firebase ID token" });
  }
}

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "gemawin-external-fcm-v1-relay",
    projectId: PROJECT_ID,
    vapidConfigured: Boolean(VAPID_PUBLIC_KEY),
    adminCount: ADMIN_EMAILS.length
  });
});

async function handlePushDispatch(req, res) {
  try {

    const accessToken = await getAccessToken();
    const tokenMap = await collectRegisteredTokens(accessToken);
    const tokens = Array.from(tokenMap.keys());
    const payload = req.body || {};

    const topicName = String(payload.topic || "all_users");

    if (tokens.length === 0) {
      const topicResult = await sendFcmV1Message(
        accessToken,
        { topic: topicName },
        payload
      );
      return res.json({
        mode: "topic",
        topic: topicName,
        sentCount: topicResult.ok ? 1 : 0,
        failureCount: topicResult.ok ? 0 : 1,
        cleanedCount: 0,
        invalidTokens: []
      });
    }

    let sentCount = 0;
    let failureCount = 0;
    const invalidTokens = [];

    for (const token of tokens) {
      const result = await sendFcmV1Message(accessToken, { token }, payload);
      if (result.ok) {
        sentCount++;
      } else {
        failureCount++;
        if (
          result.errorCode === "UNREGISTERED" ||
          result.errorCode === "INVALID_ARGUMENT" ||
          result.status === 404
        ) {
          invalidTokens.push(token);
        }
      }
    }

    const cleanedCount = await deleteInvalidTokensFromFirestore(
      accessToken,
      invalidTokens,
      tokenMap
    );

    if (sentCount === 0) {
      const topicFallback = await sendFcmV1Message(
        accessToken,
        { topic: topicName },
        payload
      );
      if (topicFallback.ok) {
        sentCount = 1;
      }
    }

    return res.json({
      mode: "fcm_http_v1_tokens",
      totalTokens: tokens.length,
      sentCount,
      failureCount,
      cleanedCount,
      invalidTokens
    });
  } catch (err) {
    console.error("FCM HTTP v1 relay error:", err);
    return res.status(500).json({ error: err.message || "Internal error" });
  }
}

app.post("/api/push/new-raffle", requireAdminAuth, handlePushDispatch);
app.post("/api/push/global", requireAdminAuth, handlePushDispatch);
app.post("/", requireAdminAuth, handlePushDispatch);

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Gema Win FCM HTTP v1 Relay escuchando en puerto ${PORT}`);
});
