require("dotenv").config();
const express = require("express");
const crypto = require("crypto");
const { GoogleAuth, OAuth2Client } = require("google-auth-library");

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "256kb" }));

function sanitizeEnvValue(value) {
  return String(value || "")
    .trim()
    .replace(/^['"]+|['"]+$/g, "")
    .trim();
}

const DEFAULT_PROJECT_ID = "gen-lang-client-0774111996";
const DATABASE_ID =
  sanitizeEnvValue(process.env.FIRESTORE_DATABASE_ID) ||
  "ai-studio-android-rifasgem-80404372-dd69-4643-9d8e-2a4f76d5c133";
const GLOBAL_TOPIC = "all_users";
const PUSH_RELAY_SECRET = sanitizeEnvValue(process.env.PUSH_RELAY_SECRET);
const GOOGLE_WEB_CLIENT_ID =
  sanitizeEnvValue(process.env.GOOGLE_WEB_CLIENT_ID) ||
  "1084020464392-54f3h4cdlhl31d4npi9ss7hi81c8op2h.apps.googleusercontent.com";

const DEFAULT_ADMIN_EMAILS = ["escobar771@gmail.com", "admin@gemawin.app"];
const configuredAdminEmails = sanitizeEnvValue(process.env.ADMIN_EMAILS)
  .split(/[,;\s]+/)
  .map((e) => sanitizeEnvValue(e).toLowerCase())
  .filter(Boolean);
const ADMIN_EMAILS = Array.from(
  new Set(configuredAdminEmails.length > 0 ? configuredAdminEmails : DEFAULT_ADMIN_EMAILS)
);

const googleOAuthClient = new OAuth2Client(GOOGLE_WEB_CLIENT_ID);

let cachedServiceAccount = null;
function hasServiceAccountConfigured() {
  return Boolean(sanitizeEnvValue(process.env.FIREBASE_SERVICE_ACCOUNT_JSON));
}

function getServiceAccountCredentials() {
  if (cachedServiceAccount) return cachedServiceAccount;
  const raw = String(process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "").trim();
  if (!raw) {
    throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON no está configurado en el servidor.");
  }
  cachedServiceAccount = JSON.parse(raw);
  return cachedServiceAccount;
}

function getEffectiveProjectId() {
  const fromEnv = sanitizeEnvValue(process.env.FIREBASE_PROJECT_ID);
  if (fromEnv) return fromEnv;
  try {
    const creds = getServiceAccountCredentials();
    if (creds && creds.project_id) return String(creds.project_id).trim();
  } catch (_) {}
  return DEFAULT_PROJECT_ID;
}

function getAllowedProjectIds() {
  const ids = new Set([DEFAULT_PROJECT_ID]);
  const fromEnv = sanitizeEnvValue(process.env.FIREBASE_PROJECT_ID);
  if (fromEnv) ids.add(fromEnv);
  try {
    const creds = getServiceAccountCredentials();
    if (creds && creds.project_id) ids.add(String(creds.project_id).trim());
  } catch (_) {}
  return Array.from(ids);
}

let cachedGoogleAuth = null;
function getGoogleAuth() {
  if (!cachedGoogleAuth) {
    cachedGoogleAuth = new GoogleAuth({
      credentials: getServiceAccountCredentials(),
      scopes: [
        "https://www.googleapis.com/auth/firebase.messaging",
        "https://www.googleapis.com/auth/datastore"
      ]
    });
  }
  return cachedGoogleAuth;
}

async function getAccessToken() {
  const client = await getGoogleAuth().getClient();
  const res = await client.getAccessToken();
  return typeof res === "string" ? res : res.token;
}

function tokenDocId(token) {
  return crypto.createHash("sha256").update(token.trim()).digest("hex").slice(0, 32);
}

function firestoreBaseUrl() {
  const projectId = getEffectiveProjectId();
  return `https://firestore.googleapis.com/v1/projects/${projectId}/databases/${DATABASE_ID}/documents`;
}

// =========================================================================
// Rate Limiting y Deduplicación en Memoria (protección contra abuso/doble envío)
// =========================================================================
function createRateLimiter({ windowMs, maxRequests }) {
  const hits = new Map();
  return (req, res, next) => {
    const now = Date.now();
    const key = (req.headers["x-forwarded-for"] || req.ip || "unknown")
      .toString()
      .split(",")[0]
      .trim();
    const record = hits.get(key);
    if (!record || now > record.resetAt) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
    } else {
      record.count += 1;
      if (record.count > maxRequests) {
        return res.status(429).json({
          error: "Demasiadas solicitudes. Intenta nuevamente en unos segundos."
        });
      }
    }
    if (hits.size > 2000) {
      for (const [k, v] of hits.entries()) {
        if (now > v.resetAt) hits.delete(k);
      }
    }
    return next();
  };
}

const pushRateLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 25 });
const tokenRateLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 40 });

const recentDispatchedEvents = new Map();
const EVENT_DEDUP_TTL_MS = 5 * 60 * 1000;

function isEventRecentlyDispatched(eventId) {
  const cleanId = String(eventId || "").trim();
  if (!cleanId) return false;
  const now = Date.now();
  for (const [k, expiresAt] of recentDispatchedEvents.entries()) {
    if (now > expiresAt) recentDispatchedEvents.delete(k);
  }
  const existing = recentDispatchedEvents.get(cleanId);
  return Boolean(existing && now <= existing);
}

function markEventDispatched(eventId) {
  const cleanId = String(eventId || "").trim();
  if (!cleanId) return;
  recentDispatchedEvents.set(cleanId, Date.now() + EVENT_DEDUP_TTL_MS);
}

// =========================================================================
// Verificación de Firebase Auth ID Token (RS256) y Google OAuth ID Token
// =========================================================================
let cachedCerts = { certs: null, expiresAt: 0 };

async function getFirebasePublicCerts(forceRefresh = false) {
  if (!forceRefresh && cachedCerts.certs && Date.now() < cachedCerts.expiresAt) {
    return cachedCerts.certs;
  }
  const resp = await fetch(
    "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
  );
  if (!resp.ok) {
    throw new Error(`No se pudieron obtener certificados públicos de Firebase Auth (${resp.status})`);
  }
  const cacheControl = resp.headers.get("cache-control") || "";
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600 * 1000;
  const certs = await resp.json();
  cachedCerts = { certs, expiresAt: Date.now() + ttlMs };
  return certs;
}

function decodeJwtUnverified(token) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return { parts, header, payload };
  } catch (_) {
    return null;
  }
}

async function verifyFirebaseJwtSignature(idToken) {
  const decoded = decodeJwtUnverified(idToken);
  if (!decoded) {
    return { ok: false, detail: "JWT malformed" };
  }
  const { parts, header, payload } = decoded;
  if (header.alg !== "RS256" || !header.kid) {
    return { ok: false, detail: "Unsupported JWT algorithm or missing kid" };
  }

  let certs = await getFirebasePublicCerts(false);
  let certPem = certs[header.kid];
  if (!certPem) {
    certs = await getFirebasePublicCerts(true);
    certPem = certs[header.kid];
  }
  if (!certPem) {
    return { ok: false, detail: "Signing key kid not found" };
  }

  const verifier = crypto.createVerify("RSA-SHA256");
  verifier.update(`${parts[0]}.${parts[1]}`);
  verifier.end();
  const isValidSig = verifier.verify(certPem, Buffer.from(parts[2], "base64url"));
  if (!isValidSig) {
    return { ok: false, detail: "Invalid JWT signature" };
  }

  const allowedProjects = getAllowedProjectIds();
  const audValid = allowedProjects.includes(String(payload.aud || "").trim());
  const issValid = allowedProjects.some(
    (pid) => String(payload.iss || "").trim() === `https://securetoken.google.com/${pid}`
  );
  if (!audValid || !issValid || !payload.sub) {
    return { ok: false, detail: `Project mismatch (aud=${payload.aud || "none"})` };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (Number(payload.exp || 0) <= nowSec - 60) {
    return { ok: false, detail: "Firebase ID token expired" };
  }

  return { ok: true, payload };
}

async function verifyGoogleOAuthIdToken(idToken) {
  try {
    const ticket = await googleOAuthClient.verifyIdToken({
      idToken,
      audience: GOOGLE_WEB_CLIENT_ID
    });
    const payload = ticket.getPayload();
    if (!payload || !payload.sub) {
      return { ok: false, detail: "Google token missing payload" };
    }
    if (payload.email_verified !== true) {
      return { ok: false, detail: "Google email is not verified" };
    }
    return { ok: true, payload };
  } catch (err) {
    return { ok: false, detail: err?.message || "Invalid Google ID token" };
  }
}

async function verifyBearerUser(req) {
  const authHeader = String(req.headers.authorization || "").trim();
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const idToken = match ? match[1].trim() : "";
  if (!idToken) {
    return { ok: false, status: 401, reason: "Missing Authorization Bearer token" };
  }

  const unverified = decodeJwtUnverified(idToken);
  const iss = String(unverified?.payload?.iss || "").trim();

  let verifiedPayload = null;
  if (iss === "https://accounts.google.com" || iss === "accounts.google.com") {
    const googleCheck = await verifyGoogleOAuthIdToken(idToken);
    if (!googleCheck.ok) {
      console.warn("[AUTH 401] Google ID Token rechazado:", googleCheck.detail);
      return { ok: false, status: 401, reason: `Invalid Google ID token: ${googleCheck.detail}` };
    }
    verifiedPayload = googleCheck.payload;
  } else {
    const fbCheck = await verifyFirebaseJwtSignature(idToken);
    if (!fbCheck.ok) {
      console.warn("[AUTH 401] Firebase ID Token rechazado:", fbCheck.detail);
      return { ok: false, status: 401, reason: `Invalid or expired Firebase ID token: ${fbCheck.detail}` };
    }
    verifiedPayload = fbCheck.payload;
  }

  const resolvedEmail = String(
    verifiedPayload.email || verifiedPayload.firebase?.identities?.email?.[0] || ""
  )
    .trim()
    .toLowerCase();
  const signInProvider = String(verifiedPayload.firebase?.sign_in_provider || "").toLowerCase();
  const hasGoogleIdentity = Boolean(verifiedPayload.firebase?.identities?.["google.com"]?.length);
  const emailVerified =
    verifiedPayload.email_verified === true ||
    signInProvider === "google.com" ||
    hasGoogleIdentity;

  return {
    ok: true,
    uid: String(verifiedPayload.sub || "").trim(),
    email: resolvedEmail,
    emailVerified
  };
}

function timingSafeSecretEquals(provided, expected) {
  if (!provided || !expected) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

async function requireAdminAuth(req, res, next) {
  try {
    const secretHeader = String(req.headers["x-push-secret"] || "").trim();
    if (PUSH_RELAY_SECRET && timingSafeSecretEquals(secretHeader, PUSH_RELAY_SECRET)) {
      req.adminUser = { authorized: true, method: "secret" };
      return next();
    }

    const userCheck = await verifyBearerUser(req);
    if (!userCheck.ok) {
      return res.status(userCheck.status).json({ error: userCheck.reason });
    }
    const isAdmin =
      Boolean(userCheck.email) &&
      userCheck.emailVerified &&
      ADMIN_EMAILS.includes(userCheck.email);
    if (!isAdmin) {
      console.warn(
        `[AUTH 403] Acceso admin denegado para email='${userCheck.email || "empty"}' verified=${userCheck.emailVerified}`
      );
      return res.status(403).json({
        error: "Admin privileges required for this account"
      });
    }
    req.adminUser = {
      authorized: true,
      method: "bearer_jwt",
      email: userCheck.email,
      uid: userCheck.uid
    };
    return next();
  } catch (err) {
    console.error("Admin auth error:", err);
    return res.status(401).json({ error: "Failed to verify authorization" });
  }
}

async function requireFirebaseUserAuth(req, res, next) {
  try {
    const userCheck = await verifyBearerUser(req);
    if (!userCheck.ok) {
      return res.status(userCheck.status).json({ error: userCheck.reason });
    }
    req.firebaseUser = userCheck;
    return next();
  } catch (err) {
    console.error("User auth error:", err);
    return res.status(401).json({ error: "Failed to verify user token" });
  }
}

// =========================================================================
// Registro Autenticado de Tokens FCM en Firestore desde el Backend
// =========================================================================
async function upsertFcmTokenInFirestore(accessToken, { token, uid, email, platform, appVersion }) {
  const hashId = tokenDocId(token);
  const nowIso = new Date().toISOString();

  const fcmDocUrl = `${firestoreBaseUrl()}/fcm_tokens/${hashId}`;
  const fcmDocBody = {
    fields: {
      token: { stringValue: token },
      uid: { stringValue: uid },
      email: { stringValue: email },
      platform: { stringValue: platform },
      appVersion: { stringValue: appVersion },
      active: { booleanValue: true },
      topic: { stringValue: GLOBAL_TOPIC },
      topics: { arrayValue: { values: [{ stringValue: GLOBAL_TOPIC }] } },
      updatedAtIso: { stringValue: nowIso }
    }
  };
  await fetch(fcmDocUrl, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(fcmDocBody)
  });

  if (uid) {
    const userDocUrl =
      `${firestoreBaseUrl()}/users/${encodeURIComponent(uid)}` +
      `?updateMask.fieldPaths=fcmToken&updateMask.fieldPaths=fcmPlatform&updateMask.fieldPaths=fcmUpdatedAtIso`;
    await fetch(userDocUrl, {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        fields: {
          fcmToken: { stringValue: token },
          fcmPlatform: { stringValue: platform },
          fcmUpdatedAtIso: { stringValue: nowIso }
        }
      })
    });

    const userTokenSubUrl = `${firestoreBaseUrl()}/usuarios/${encodeURIComponent(uid)}/fcmTokens/${hashId}`;
    await fetch(userTokenSubUrl, {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        fields: {
          token: { stringValue: token },
          uid: { stringValue: uid },
          email: { stringValue: email },
          platform: { stringValue: platform },
          active: { booleanValue: true },
          updatedAtIso: { stringValue: nowIso }
        }
      })
    });
  }
}

async function deleteFcmTokenFromFirestore(accessToken, { token, uid }) {
  const hashId = tokenDocId(token);
  const urls = [`${firestoreBaseUrl()}/fcm_tokens/${hashId}`];
  if (uid) {
    urls.push(`${firestoreBaseUrl()}/usuarios/${encodeURIComponent(uid)}/fcmTokens/${hashId}`);
  }
  await Promise.all(
    urls.map((url) =>
      fetch(url, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${accessToken}` }
      }).catch(() => null)
    )
  );
}

// =========================================================================
// Enrutamiento Estandarizado & Envío Real FCM HTTP v1
// =========================================================================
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
    normRoute === "live_draw"
  ) {
    return "com.example.gemawin.OPEN_LIVE_DRAW";
  }

  if (
    normAction === "OPEN_WINNERS" ||
    normType === "WINNERS" ||
    normType === "GANADORES" ||
    normType === "PAST_WINNERS" ||
    normRoute === "winners" ||
    normRoute === "ganadores"
  ) {
    return "com.example.gemawin.OPEN_WINNERS";
  }

  if (
    normAction === "OPEN_WINNER_FLYER" ||
    normAction === "OPEN_VICTORY_MODAL" ||
    normType === "WINNER" ||
    normType === "WINNER_FLYER" ||
    normType === "VICTORY" ||
    normType === "WINNER_REVEALED" ||
    normRoute === "winner_flyer"
  ) {
    return "com.example.gemawin.OPEN_WINNER_FLYER";
  }

  if (
    normAction === "OPEN_CARTON" ||
    normType === "CARTON" ||
    normType === "BOLETOS" ||
    normType === "TICKETS" ||
    normRoute === "carton" ||
    normRoute === "boletos"
  ) {
    return "com.example.gemawin.OPEN_CARTON";
  }

  if (
    normAction === "OPEN_ADMIN_PAGOS" ||
    normType === "ADMIN_PAGOS" ||
    normType === "NEW_ORDER" ||
    normType === "NEW_PAYMENT" ||
    normType === "PENDING_PAYMENT" ||
    normType === "ORDER_CREATED" ||
    normRoute === "admin_pagos"
  ) {
    return "com.example.gemawin.OPEN_ADMIN_PAGOS";
  }

  if (
    normAction === "OPEN_ADMIN_TESTIMONIOS" ||
    normType === "ADMIN_TESTIMONIOS" ||
    normType === "NEW_TESTIMONIAL" ||
    normType === "PENDING_TESTIMONIAL" ||
    normRoute === "admin_testimonios"
  ) {
    return "com.example.gemawin.OPEN_ADMIN_TESTIMONIOS";
  }

  if (
    normAction === "OPEN_CARTON_REJECTED" ||
    normType === "PAYMENT_REJECTED" ||
    normType === "ORDER_REJECTED" ||
    normRoute === "carton_rejected"
  ) {
    return "com.example.gemawin.OPEN_CARTON_REJECTED";
  }

  if (
    normAction === "OPEN_ACTIVE_RAFFLE" ||
    normType === "NEW_RAFFLE" ||
    normType === "FLASH_RAFFLE" ||
    normType === "RAFFLE_ACTIVATED" ||
    normType === "ACTIVE_RAFFLE" ||
    normType === "AUTOMATIC_RAFFLE" ||
    normRoute.includes("active_raffle") ||
    normRoute.includes("sorteo-activo")
  ) {
    return "com.example.gemawin.OPEN_ACTIVE_RAFFLE";
  }

  if (
    normAction === "OPEN_HOME" ||
    normType === "HOME" ||
    normType === "PROMO" ||
    normType === "GOLDEN_TICKET" ||
    normType === "PAYMENT_VALIDATED" ||
    normType === "ORDER_APPROVED" ||
    normRoute === "home"
  ) {
    return "com.example.gemawin.OPEN_HOME";
  }

  return "com.example.gemawin.OPEN_HOME";
}

function buildSafeNotificationTag(eventId, type, raffleId) {
  const raw = String(eventId || `${type || "alert"}_${raffleId || Date.now()}`);
  const cleaned = raw.replace(/[^a-zA-Z0-9_.-]/g, "_").slice(0, 64);
  return cleaned || `gemawin_${Date.now()}`;
}

function validateDispatchPayload(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "Cuerpo JSON inválido." };
  }
  const title = String(body.title || "🎉 ¡Nuevo Aviso en Gema Win!").trim().slice(0, 140);
  const messageBody = String(
    body.body || "Toca aquí para abrir Gema Win y ver las novedades."
  )
    .trim()
    .slice(0, 500);
  if (!title || !messageBody) {
    return { ok: false, error: "Los campos 'title' y 'body' son obligatorios." };
  }
  const type = String(body.type || "NEW_RAFFLE").trim().slice(0, 64);
  const action = String(body.action || "").trim().slice(0, 64);
  const route = String(body.targetScreen || body.route || "home").trim().slice(0, 64);
  const raffleId = String(body.raffleId || "").trim().slice(0, 128);
  const raffleTitle = String(body.raffleTitle || title).trim().slice(0, 140);
  const isFlash = Boolean(body.isFlash);
  const eventId = String(
    body.eventId || body.alertId || `${type}_${raffleId || Date.now()}`
  )
    .trim()
    .slice(0, 128);
  const targetToken = String(body.targetToken || "").trim();

  return {
    ok: true,
    data: {
      title,
      body: messageBody,
      type,
      action,
      route,
      raffleId,
      raffleTitle,
      isFlash,
      openEncuesta: Boolean(body.openEncuesta),
      eventId,
      targetToken
    }
  };
}

async function sendFcmV1Message(accessToken, target, payload) {
  const projectId = getEffectiveProjectId();
  const fcmUrl = `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`;
  const resolvedClickAction = resolveClickAction(payload.action, payload.type, payload.route);
  const safeTag = buildSafeNotificationTag(payload.eventId, payload.type, payload.raffleId);
  const openEncuestaFlag =
    payload.openEncuesta || resolvedClickAction === "com.example.gemawin.OPEN_ENCUESTA";

  const message = {
    ...target,
    notification: {
      title: payload.title,
      body: payload.body
    },
    data: {
      type: payload.type,
      action: payload.action || resolvedClickAction.replace("com.example.gemawin.", ""),
      route: payload.route,
      targetScreen: payload.route,
      raffleId: payload.raffleId,
      raffleTitle: payload.raffleTitle,
      isFlash: String(payload.isFlash),
      openEncuesta: String(openEncuestaFlag),
      eventId: payload.eventId,
      alertId: payload.eventId,
      topic: target.topic || GLOBAL_TOPIC,
      title: payload.title,
      body: payload.body,
      click_action: resolvedClickAction
    },
    android: {
      priority: "high",
      collapse_key: safeTag,
      ttl: "86400s",
      notification: {
        title: payload.title,
        body: payload.body,
        channel_id: "rifas_gema_channel",
        icon: "ic_stat_gemawin",
        color: "#10B981",
        default_sound: true,
        default_vibrate_timings: true,
        notification_priority: "PRIORITY_MAX",
        visibility: "PUBLIC",
        tag: safeTag,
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

// =========================================================================
// Rutas HTTP
// =========================================================================
app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "gemawin-external-fcm-v1-relay",
    projectId: getEffectiveProjectId(),
    globalTopic: GLOBAL_TOPIC,
    serviceAccountConfigured: hasServiceAccountConfigured(),
    adminCount: ADMIN_EMAILS.length
  });
});

app.post("/api/tokens/register", tokenRateLimiter, requireFirebaseUserAuth, async (req, res) => {
  try {
    if (!hasServiceAccountConfigured()) {
      return res.status(503).json({ error: "FIREBASE_SERVICE_ACCOUNT_JSON no configurado." });
    }
    const token = String(req.body?.token || "").trim();
    if (token.length < 20 || token.length > 4096 || /\s/.test(token)) {
      return res.status(400).json({ error: "Token FCM inválido." });
    }
    const platform = String(req.body?.platform || "android").trim().slice(0, 32);
    const appVersion = String(req.body?.appVersion || "1.0").trim().slice(0, 32);

    const accessToken = await getAccessToken();
    await upsertFcmTokenInFirestore(accessToken, {
      token,
      uid: req.firebaseUser.uid,
      email: req.firebaseUser.email,
      platform,
      appVersion
    });

    return res.json({
      ok: true,
      topic: GLOBAL_TOPIC,
      tokenId: tokenDocId(token)
    });
  } catch (err) {
    console.error("Error registrando token FCM:", err);
    return res.status(500).json({ error: "No se pudo registrar el token FCM." });
  }
});

app.post("/api/tokens/unregister", tokenRateLimiter, requireFirebaseUserAuth, async (req, res) => {
  try {
    if (!hasServiceAccountConfigured()) {
      return res.status(503).json({ error: "FIREBASE_SERVICE_ACCOUNT_JSON no configurado." });
    }
    const token = String(req.body?.token || "").trim();
    if (token.length < 20 || token.length > 4096) {
      return res.status(400).json({ error: "Token FCM inválido." });
    }
    const accessToken = await getAccessToken();
    await deleteFcmTokenFromFirestore(accessToken, {
      token,
      uid: req.firebaseUser.uid
    });
    return res.json({ ok: true });
  } catch (err) {
    console.error("Error eliminando token FCM:", err);
    return res.status(500).json({ error: "No se pudo eliminar el token FCM." });
  }
});

async function handlePushDispatch(req, res) {
  try {
    if (!hasServiceAccountConfigured()) {
      return res.status(503).json({ error: "FIREBASE_SERVICE_ACCOUNT_JSON no configurado." });
    }

    const validation = validateDispatchPayload(req.body);
    if (!validation.ok) {
      return res.status(400).json({ error: validation.error });
    }

    const payload = validation.data;
    const accessToken = await getAccessToken();

    // Envío directo a un dispositivo específico (ej. ganador o pago)
    if (payload.targetToken) {
      const directResult = await sendFcmV1Message(
        accessToken,
        { token: payload.targetToken },
        payload
      );
      if (!directResult.ok) {
        console.error("[FCM DIRECT ERROR]", directResult);
        return res.status(directResult.status || 502).json({
          mode: "single_token",
          sentCount: 0,
          failureCount: 1,
          errorCode: directResult.errorCode,
          error: directResult.message
        });
      }
      return res.json({
        mode: "single_token",
        sentCount: 1,
        failureCount: 0,
        messageId: directResult.name
      });
    }

    // Deduplicación en servidor para difusión global
    if (isEventRecentlyDispatched(payload.eventId)) {
      return res.json({
        mode: "fcm_http_v1_single_topic",
        topic: GLOBAL_TOPIC,
        eventId: payload.eventId,
        deduplicated: true,
        sentCount: 0,
        failureCount: 0
      });
    }

    // Difusión global estricta por TÓPICO ÚNICO ('all_users') sin multicast duplicado
    const topicResult = await sendFcmV1Message(
      accessToken,
      { topic: GLOBAL_TOPIC },
      payload
    );

    if (!topicResult.ok) {
      console.error("[FCM TOPIC ERROR]", topicResult);
      return res.status(topicResult.status || 502).json({
        mode: "fcm_http_v1_single_topic",
        topic: GLOBAL_TOPIC,
        eventId: payload.eventId,
        sentCount: 0,
        failureCount: 1,
        errorCode: topicResult.errorCode,
        error: topicResult.message
      });
    }

    markEventDispatched(payload.eventId);
    console.info(
      `[FCM TOPIC OK] topic=${GLOBAL_TOPIC} eventId=${payload.eventId} messageId=${topicResult.name}`
    );

    return res.json({
      mode: "fcm_http_v1_single_topic",
      topic: GLOBAL_TOPIC,
      eventId: payload.eventId,
      messageId: topicResult.name,
      sentCount: 1,
      failureCount: 0,
      invalidTokens: []
    });
  } catch (err) {
    console.error("FCM HTTP v1 relay error:", err);
    return res.status(500).json({ error: err.message || "Internal error" });
  }
}

app.post("/api/push/new-raffle", pushRateLimiter, requireAdminAuth, handlePushDispatch);
app.post("/api/push/global", pushRateLimiter, requireAdminAuth, handlePushDispatch);
app.post("/api/push/direct", pushRateLimiter, requireAdminAuth, handlePushDispatch);
app.post("/", pushRateLimiter, requireAdminAuth, handlePushDispatch);

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(
    `Gema Win FCM HTTP v1 Relay escuchando en puerto ${PORT} (projectId: ${getEffectiveProjectId()}, tópico único: ${GLOBAL_TOPIC})`
  );
});