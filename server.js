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
const ADMIN_ALERTS_TOPIC = "admin_alerts";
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
    let isAdmin =
      Boolean(userCheck.email) &&
      userCheck.emailVerified &&
      ADMIN_EMAILS.includes(userCheck.email);
    if (!isAdmin && userCheck.email && userCheck.emailVerified && hasServiceAccountConfigured()) {
      try {
        const accessToken = await getAccessToken();
        const configuredAdmins = await getConfiguredAdminEmails(accessToken);
        isAdmin = configuredAdmins.includes(userCheck.email);
      } catch (_) {}
    }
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

async function verifyFirestoreDocExists(accessToken, collectionName, docId) {
  const cleanId = String(docId || "").trim();
  if (!cleanId) return false;
  try {
    const resp = await fetch(
      `${firestoreBaseUrl()}/${encodeURIComponent(collectionName)}/${encodeURIComponent(cleanId)}`,
      { headers: { Authorization: `Bearer ${accessToken}` } }
    );
    return resp.ok;
  } catch (_) {
    return false;
  }
}

async function requireNotifyAdminAuth(req, res, next) {
  try {
    const authHeader = String(req.headers.authorization || "").trim();
    if (/^Bearer\s+.+$/i.test(authHeader)) {
      const userCheck = await verifyBearerUser(req);
      if (userCheck.ok) {
        req.firebaseUser = userCheck;
        return next();
      }
    }

    const secretHeader = String(req.headers["x-push-secret"] || "").trim();
    if (PUSH_RELAY_SECRET && timingSafeSecretEquals(secretHeader, PUSH_RELAY_SECRET)) {
      req.firebaseUser = { ok: true, uid: "relay_secret", email: "", emailVerified: true };
      return next();
    }

    if (hasServiceAccountConfigured()) {
      const body = req.body || {};
      const orderId = body.orderId != null ? String(body.orderId).trim() : "";
      const alertId = String(body.alertId || body.eventId || "").trim();
      const testimonialDocId = alertId.startsWith("admin_testimonial_")
        ? alertId.slice("admin_testimonial_".length)
        : "";
      const helpRequestDocId = alertId.startsWith("admin_request_")
        ? alertId.slice("admin_request_".length)
        : "";

      const accessToken = await getAccessToken();
      const isValidOrder = orderId
        ? await verifyFirestoreDocExists(accessToken, "admin_orders", orderId)
        : false;
      const isValidTestimonial = testimonialDocId
        ? await verifyFirestoreDocExists(accessToken, "admin_testimonials", testimonialDocId)
        : false;
      const isValidHelp = helpRequestDocId
        ? await verifyFirestoreDocExists(accessToken, "admin_requests", helpRequestDocId)
        : false;

      if (isValidOrder || isValidTestimonial || isValidHelp) {
        req.firebaseUser = {
          ok: true,
          uid: String(body.senderUid || "firestore_verified").trim(),
          email: String(body.senderEmail || "").trim().toLowerCase(),
          emailVerified: true
        };
        return next();
      }
    }

    return res.status(401).json({ error: "Missing or invalid Authorization for notify-admin" });
  } catch (err) {
    console.error("Notify admin auth error:", err);
    return res.status(401).json({ error: "Failed to verify notify-admin authorization" });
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
// Registro Autenticado de Tokens FCM en Firestore + Tópicos desde Backend
// =========================================================================
function emailToDocId(email) {
  return String(email || "").trim().toLowerCase().replace(/\./g, "_");
}

async function getConfiguredAdminEmails(accessToken) {
  const admins = new Set(ADMIN_EMAILS);
  try {
    const cfgUrl = `${firestoreBaseUrl()}/config/main_config`;
    const resp = await fetch(cfgUrl, {
      headers: { Authorization: `Bearer ${accessToken}` }
    });
    if (resp.ok) {
      const json = await resp.json();
      const rawList = String(json?.fields?.adminUsersList?.stringValue || "");
      rawList
        .split(/[,;\s]+/)
        .map((e) => e.trim().toLowerCase())
        .filter(Boolean)
        .forEach((e) => admins.add(e));
    }
  } catch (_) {}
  return Array.from(admins);
}

async function updateTokenTopicSubscription(accessToken, token, topic, subscribe = true) {
  if (!token || !topic) return false;
  const endpoint = subscribe
    ? "https://iid.googleapis.com/iid/v1:batchAdd"
    : "https://iid.googleapis.com/iid/v1:batchRemove";
  const tokenTail = String(token).slice(-8);
  try {
    const resp = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        access_token_auth: "true",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        to: `/topics/${topic}`,
        registration_tokens: [token]
      })
    });
    const rawText = await resp.text().catch(() => "");
    let json = {};
    try {
      json = JSON.parse(rawText);
    } catch (_) {}

    if (!resp.ok) {
      console.warn(
        `[FCM TOPIC SUB WARN] topic=${topic} subscribe=${subscribe} token=...${tokenTail} status=${resp.status} body=${rawText.slice(0, 200)}`
      );
      return false;
    }

    const results = Array.isArray(json?.results) ? json.results : [];
    const firstError = results.find((r) => r && r.error)?.error || "";
    if (firstError) {
      console.warn(
        `[FCM TOPIC SUB WARN] topic=${topic} subscribe=${subscribe} token=...${tokenTail} iidError=${firstError}`
      );
      return false;
    }

    console.info(
      `[FCM TOPIC SUB OK] topic=${topic} subscribe=${subscribe} token=...${tokenTail} status=${resp.status}`
    );
    return true;
  } catch (err) {
    console.warn(`[FCM TOPIC SUB ERROR] topic=${topic} token=...${tokenTail}: ${err?.message || err}`);
    return false;
  }
}

async function upsertFcmTokenInFirestore(accessToken, { token, uid, email, platform, appVersion, isAdmin }) {
  const hashId = tokenDocId(token);
  const nowIso = new Date().toISOString();
  const cleanEmail = String(email || "").trim().toLowerCase();
  const topics = isAdmin ? [GLOBAL_TOPIC, ADMIN_ALERTS_TOPIC] : [GLOBAL_TOPIC];

  const fcmDocUrl = `${firestoreBaseUrl()}/fcm_tokens/${hashId}`;
  const fcmDocBody = {
    fields: {
      token: { stringValue: token },
      uid: { stringValue: uid },
      email: { stringValue: cleanEmail },
      platform: { stringValue: platform },
      appVersion: { stringValue: appVersion },
      active: { booleanValue: true },
      isAdmin: { booleanValue: Boolean(isAdmin) },
      topic: { stringValue: GLOBAL_TOPIC },
      topics: { arrayValue: { values: topics.map((t) => ({ stringValue: t })) } },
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

  const userDocIds = Array.from(
    new Set([uid, emailToDocId(cleanEmail)].filter((v) => Boolean(v && v.trim())))
  );

  await Promise.all(
    userDocIds.map(async (docId) => {
      const userDocUrl =
        `${firestoreBaseUrl()}/users/${encodeURIComponent(docId)}` +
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
      }).catch(() => null);

      const userTokenSubUrl = `${firestoreBaseUrl()}/usuarios/${encodeURIComponent(docId)}/fcmTokens/${hashId}`;
      await fetch(userTokenSubUrl, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          fields: {
            token: { stringValue: token },
            uid: { stringValue: docId },
            email: { stringValue: cleanEmail },
            platform: { stringValue: platform },
            active: { booleanValue: true },
            updatedAtIso: { stringValue: nowIso }
          }
        })
      }).catch(() => null);
    })
  );
}

async function deleteFcmTokenFromFirestore(accessToken, { token, uid, email }) {
  const hashId = tokenDocId(token);
  const urls = [`${firestoreBaseUrl()}/fcm_tokens/${hashId}`];
  const userDocIds = Array.from(
    new Set([uid, emailToDocId(email)].filter((v) => Boolean(v && v.trim())))
  );
  userDocIds.forEach((docId) => {
    urls.push(`${firestoreBaseUrl()}/usuarios/${encodeURIComponent(docId)}/fcmTokens/${hashId}`);
  });
  await Promise.all(
    urls.map((url) =>
      fetch(url, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${accessToken}` }
      }).catch(() => null)
    )
  );
}

async function runFirestoreStructuredQuery(accessToken, structuredQuery) {
  const resp = await fetch(`${firestoreBaseUrl()}:runQuery`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ structuredQuery })
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => "");
    const fromCol = structuredQuery?.from?.[0]?.collectionId || "unknown";
    console.warn(
      `[FIRESTORE QUERY WARN] collection=${fromCol} status=${resp.status} body=${errText.slice(0, 200)}`
    );
    return [];
  }
  const rows = await resp.json().catch(() => []);
  return Array.isArray(rows) ? rows.filter((r) => r && r.document) : [];
}

function extractTokensFromUserDocFields(fields, tokenSet) {
  if (!fields) return;
  const single = String(fields.fcmToken?.stringValue || "").trim();
  if (single.length >= 20) tokenSet.add(single);
  const arr = fields.fcmTokens?.arrayValue?.values;
  if (Array.isArray(arr)) {
    arr.forEach((v) => {
      const t = String(v?.stringValue || "").trim();
      if (t.length >= 20) tokenSet.add(t);
    });
  }
}

async function resolveAdminTokensFromFirestore(accessToken) {
  const tokenSet = new Set();
  const adminEmails = await getConfiguredAdminEmails(accessToken);

  const queries = [
    runFirestoreStructuredQuery(accessToken, {
      from: [{ collectionId: "fcm_tokens" }],
      where: {
        fieldFilter: {
          field: { fieldPath: "isAdmin" },
          op: "EQUAL",
          value: { booleanValue: true }
        }
      }
    }),
    runFirestoreStructuredQuery(accessToken, {
      from: [{ collectionId: "users" }],
      where: {
        fieldFilter: {
          field: { fieldPath: "role" },
          op: "EQUAL",
          value: { stringValue: "admin" }
        }
      }
    })
  ];

  if (adminEmails.length > 0) {
    queries.push(
      runFirestoreStructuredQuery(accessToken, {
        from: [{ collectionId: "fcm_tokens" }],
        where: {
          fieldFilter: {
            field: { fieldPath: "email" },
            op: "IN",
            value: { arrayValue: { values: adminEmails.slice(0, 30).map((e) => ({ stringValue: e })) } }
          }
        }
      }),
      runFirestoreStructuredQuery(accessToken, {
        from: [{ collectionId: "users" }],
        where: {
          fieldFilter: {
            field: { fieldPath: "email" },
            op: "IN",
            value: { arrayValue: { values: adminEmails.slice(0, 30).map((e) => ({ stringValue: e })) } }
          }
        }
      })
    );
  }

  const results = await Promise.all(queries);
  results.flat().forEach((row) => {
    const fields = row.document?.fields;
    if (!fields) return;
    if (fields.active?.booleanValue === false) return;
    const tok = String(fields.token?.stringValue || "").trim();
    if (tok.length >= 20) tokenSet.add(tok);
    extractTokensFromUserDocFields(fields, tokenSet);
  });

  await Promise.all(
    adminEmails.map(async (email) => {
      const docId = emailToDocId(email);
      if (!docId) return;
      try {
        const resp = await fetch(`${firestoreBaseUrl()}/users/${encodeURIComponent(docId)}`, {
          headers: { Authorization: `Bearer ${accessToken}` }
        });
        if (resp.ok) {
          const doc = await resp.json();
          extractTokensFromUserDocFields(doc?.fields, tokenSet);
        }
      } catch (_) {}
    })
  );

  // Fallback directo sobre fcm_tokens por si alguna query estructurada no devuelve resultados
  try {
    const listResp = await fetch(`${firestoreBaseUrl()}/fcm_tokens?pageSize=300`, {
      headers: { Authorization: `Bearer ${accessToken}` }
    });
    if (listResp.ok) {
      const listJson = await listResp.json().catch(() => ({}));
      (listJson?.documents || []).forEach((doc) => {
        const fields = doc?.fields;
        if (!fields || fields.active?.booleanValue === false) return;
        const email = String(fields.email?.stringValue || "").trim().toLowerCase();
        const isAdminFlag = fields.isAdmin?.booleanValue === true;
        if (isAdminFlag || (email && adminEmails.includes(email))) {
          const tok = String(fields.token?.stringValue || "").trim();
          if (tok.length >= 20) tokenSet.add(tok);
        }
      });
    }
  } catch (_) {}

  const resolved = Array.from(tokenSet);
  console.info(
    `[FCM RESOLVE ADMIN] adminEmails=${adminEmails.join(",")} tokensFound=${resolved.length}`
  );
  return resolved;
}

async function resolveAllActiveTokensFromFirestore(accessToken) {
  const tokenSet = new Set();
  try {
    const resp = await fetch(`${firestoreBaseUrl()}/fcm_tokens?pageSize=300`, {
      headers: { Authorization: `Bearer ${accessToken}` }
    });
    if (resp.ok) {
      const json = await resp.json().catch(() => ({}));
      (json?.documents || []).forEach((doc) => {
        const fields = doc?.fields;
        if (!fields || fields.active?.booleanValue === false) return;
        const tok = String(fields.token?.stringValue || "").trim();
        if (tok.length >= 20) tokenSet.add(tok);
      });
    }
  } catch (err) {
    console.warn("[FCM RESOLVE ALL WARN] fcm_tokens scan:", err?.message || err);
  }

  try {
    const usersResp = await fetch(`${firestoreBaseUrl()}/users?pageSize=300`, {
      headers: { Authorization: `Bearer ${accessToken}` }
    });
    if (usersResp.ok) {
      const usersJson = await usersResp.json().catch(() => ({}));
      (usersJson?.documents || []).forEach((doc) => {
        extractTokensFromUserDocFields(doc?.fields, tokenSet);
      });
    }
  } catch (err) {
    console.warn("[FCM RESOLVE ALL WARN] users scan:", err?.message || err);
  }

  const resolved = Array.from(tokenSet);
  console.info(`[FCM RESOLVE ALL] activeTokensFound=${resolved.length}`);
  return resolved;
}

async function resolveUserTokensFromFirestore(accessToken, { targetEmail, targetUserId }) {
  const tokenSet = new Set();
  const cleanEmail = String(targetEmail || "").trim().toLowerCase();
  const cleanUid = String(targetUserId || "").trim();
  const queries = [];

  if (cleanEmail) {
    queries.push(
      runFirestoreStructuredQuery(accessToken, {
        from: [{ collectionId: "fcm_tokens" }],
        where: {
          fieldFilter: {
            field: { fieldPath: "email" },
            op: "EQUAL",
            value: { stringValue: cleanEmail }
          }
        }
      }),
      runFirestoreStructuredQuery(accessToken, {
        from: [{ collectionId: "users" }],
        where: {
          fieldFilter: {
            field: { fieldPath: "email" },
            op: "EQUAL",
            value: { stringValue: cleanEmail }
          }
        }
      })
    );
  }
  if (cleanUid && cleanUid !== "anonymous_user") {
    queries.push(
      runFirestoreStructuredQuery(accessToken, {
        from: [{ collectionId: "fcm_tokens" }],
        where: {
          fieldFilter: {
            field: { fieldPath: "uid" },
            op: "EQUAL",
            value: { stringValue: cleanUid }
          }
        }
      })
    );
  }

  const results = await Promise.all(queries);
  results.flat().forEach((row) => {
    const fields = row.document?.fields;
    if (!fields) return;
    if (fields.active?.booleanValue === false) return;
    const tok = String(fields.token?.stringValue || "").trim();
    if (tok.length >= 20) tokenSet.add(tok);
    extractTokensFromUserDocFields(fields, tokenSet);
  });

  const docIds = Array.from(
    new Set([cleanUid, emailToDocId(cleanEmail)].filter((v) => Boolean(v && v !== "anonymous_user")))
  );
  await Promise.all(
    docIds.map(async (docId) => {
      try {
        const userResp = await fetch(`${firestoreBaseUrl()}/users/${encodeURIComponent(docId)}`, {
          headers: { Authorization: `Bearer ${accessToken}` }
        });
        if (userResp.ok) {
          const doc = await userResp.json();
          extractTokensFromUserDocFields(doc?.fields, tokenSet);
        }
      } catch (_) {}
      try {
        const subResp = await fetch(
          `${firestoreBaseUrl()}/usuarios/${encodeURIComponent(docId)}/fcmTokens?pageSize=20`,
          { headers: { Authorization: `Bearer ${accessToken}` } }
        );
        if (subResp.ok) {
          const listJson = await subResp.json();
          (listJson?.documents || []).forEach((d) => {
            if (d?.fields?.active?.booleanValue === false) return;
            const t = String(d?.fields?.token?.stringValue || "").trim();
            if (t.length >= 20) tokenSet.add(t);
          });
        }
      } catch (_) {}
    })
  );

  return Array.from(tokenSet);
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
    normAction === "OPEN_REFERIDOS" ||
    normType === "GEM_RAFFLE" ||
    normType === "GEMAS" ||
    normType === "REFERIDOS" ||
    normRoute === "referidos" ||
    normRoute === "gemas" ||
    normRoute === "gem_raffle"
  ) {
    return "com.example.gemawin.OPEN_REFERIDOS";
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
    normType === "SOLD_OUT_ADMIN" ||
    normType === "NEW_HELP_REQUEST" ||
    normType === "ADMIN_REQUEST" ||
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
  const targetEmail = String(body.targetEmail || "").trim().toLowerCase();
  const targetUserId = String(body.targetUserId || "").trim();
  const rawTopic = String(body.topic || GLOBAL_TOPIC).trim();
  const topic =
    rawTopic === ADMIN_ALERTS_TOPIC || rawTopic === GLOBAL_TOPIC
      ? rawTopic
      : GLOBAL_TOPIC;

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
      topic,
      targetToken,
      targetEmail,
      targetUserId,
      orderId: body.orderId != null ? String(body.orderId).trim() : "",
      rejectionMessage: String(body.rejectionMessage || "").trim().slice(0, 400),
      winningNumber: String(body.winningNumber || "").trim().slice(0, 32),
      winnerName: String(body.winnerName || "").trim().slice(0, 120),
      prize: String(body.prize || "").trim().slice(0, 140),
      place: body.place != null ? String(body.place).trim() : "",
      drawDate: String(body.drawDate || "").trim().slice(0, 64),
      customerName: String(body.customerName || "").trim().slice(0, 120),
      numbers: String(body.numbers || "").trim().slice(0, 200)
    }
  };
}

async function sendFcmV1Message(accessToken, target, payload) {
  const projectId = getEffectiveProjectId();
  const fcmUrl = `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`;
  const resolvedClickAction = resolveClickAction(payload.action, payload.type, payload.route);
  const openEncuestaFlag =
    payload.openEncuesta || resolvedClickAction === "com.example.gemawin.OPEN_ENCUESTA";
  const normType = String(payload.type || "").trim().toUpperCase();
  const targetRole =
    target.topic === ADMIN_ALERTS_TOPIC ||
    payload.topic === ADMIN_ALERTS_TOPIC ||
    ALLOWED_ADMIN_NOTIFY_TYPES.has(normType)
      ? "admin"
      : "user";
  const timestampStr = String(Date.now());

  const dataPayload = {
    title: String(payload.title || ""),
    body: String(payload.body || ""),
    type: String(payload.type || ""),
    targetRole: String(targetRole),
    route: String(payload.route || "home"),
    timestamp: timestampStr,
    action: String(payload.action || resolvedClickAction.replace("com.example.gemawin.", "")),
    targetScreen: String(payload.route || "home"),
    raffleId: String(payload.raffleId || ""),
    raffleTitle: String(payload.raffleTitle || ""),
    isFlash: String(Boolean(payload.isFlash)),
    openEncuesta: String(Boolean(openEncuestaFlag)),
    eventId: String(payload.eventId || ""),
    alertId: String(payload.eventId || ""),
    topic: String(target.topic || payload.topic || GLOBAL_TOPIC),
    click_action: String(resolvedClickAction)
  };
  if (payload.orderId != null && String(payload.orderId).trim() !== "") {
    dataPayload.orderId = String(payload.orderId);
  }
  if (payload.rejectionMessage) dataPayload.rejectionMessage = String(payload.rejectionMessage);
  if (payload.winningNumber) dataPayload.winningNumber = String(payload.winningNumber);
  if (payload.winnerName) dataPayload.winnerName = String(payload.winnerName);
  if (payload.prize) dataPayload.prize = String(payload.prize);
  if (payload.place != null && String(payload.place).trim() !== "") {
    dataPayload.place = String(payload.place);
  }
  if (payload.drawDate) dataPayload.drawDate = String(payload.drawDate);
  if (payload.customerName) dataPayload.customerName = String(payload.customerName);
  if (payload.numbers) dataPayload.numbers = String(payload.numbers);

  // Payload 100% data-only (sin bloque 'notification' ni 'android.notification')
  // para garantizar que Android siempre invoque onMessageReceived() incluso con la app cerrada.
  const message = {
    ...target,
    data: dataPayload,
    android: {
      priority: "HIGH",
      ttl: "86400s",
      direct_boot_ok: true
    }
  };

  const targetDesc = target.topic
    ? `topic:${target.topic}`
    : `token:...${String(target.token || "").slice(-8)}`;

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
    console.info(
      `[FCM v1 DATA-ONLY SENT] target=${targetDesc} targetRole=${targetRole} type=${payload.type} eventId=${payload.eventId} priority=HIGH direct_boot_ok=true messageId=${json.name || "-"}`
    );
    return { ok: true, name: json.name || "" };
  }

  const fcmErrorCode =
    json?.error?.details?.find((d) => d.errorCode)?.errorCode ||
    json?.error?.status ||
    "";
  const errMsg = json?.error?.message || text;
  console.error(
    `[FCM v1 ERROR] target=${targetDesc} type=${payload.type} eventId=${payload.eventId} httpStatus=${resp.status} errorCode=${fcmErrorCode || "-"} message=${String(errMsg).slice(0, 220)}`
  );
  return {
    ok: false,
    status: resp.status,
    errorCode: fcmErrorCode,
    message: errMsg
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
    const configuredAdmins = await getConfiguredAdminEmails(accessToken);
    const cleanEmail = String(req.firebaseUser.email || "").trim().toLowerCase();
    const isAdminUser = Boolean(
      cleanEmail && req.firebaseUser.emailVerified && configuredAdmins.includes(cleanEmail)
    );

    await upsertFcmTokenInFirestore(accessToken, {
      token,
      uid: req.firebaseUser.uid,
      email: cleanEmail,
      platform,
      appVersion,
      isAdmin: isAdminUser
    });

    const [globalSubOk, adminSubOk] = await Promise.all([
      updateTokenTopicSubscription(accessToken, token, GLOBAL_TOPIC, true),
      updateTokenTopicSubscription(accessToken, token, ADMIN_ALERTS_TOPIC, isAdminUser)
    ]);

    console.info(
      `[FCM REGISTER] uid=${req.firebaseUser.uid} email=${cleanEmail || "-"} isAdmin=${isAdminUser} token=...${token.slice(-8)} globalSubOk=${globalSubOk} adminSubOk=${adminSubOk}`
    );

    return res.json({
      ok: true,
      topic: GLOBAL_TOPIC,
      globalTopicSubscribed: globalSubOk,
      adminTopicSubscribed: isAdminUser && adminSubOk,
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
    await Promise.all([
      deleteFcmTokenFromFirestore(accessToken, {
        token,
        uid: req.firebaseUser.uid,
        email: req.firebaseUser.email
      }),
      updateTokenTopicSubscription(accessToken, token, ADMIN_ALERTS_TOPIC, false)
    ]);
    return res.json({ ok: true });
  } catch (err) {
    console.error("Error eliminando token FCM:", err);
    return res.status(500).json({ error: "No se pudo eliminar el token FCM." });
  }
});

async function sendToTokenList(accessToken, tokens, payload) {
  const uniqueTokens = Array.from(
    new Set(tokens.map((t) => String(t || "").trim()).filter((t) => t.length >= 20))
  );
  const invalidTokens = [];
  let sentCount = 0;
  let failureCount = 0;
  let lastError = "";
  let firstMessageId = "";

  await Promise.all(
    uniqueTokens.map(async (tok) => {
      const result = await sendFcmV1Message(accessToken, { token: tok }, payload);
      if (result.ok) {
        sentCount += 1;
        if (!firstMessageId && result.name) firstMessageId = result.name;
      } else {
        failureCount += 1;
        lastError = result.message || result.errorCode || "FCM token send error";
        if (result.errorCode === "UNREGISTERED" || result.errorCode === "INVALID_ARGUMENT") {
          invalidTokens.push(tok);
          await deleteFcmTokenFromFirestore(accessToken, { token: tok, uid: "" }).catch(() => null);
        }
      }
    })
  );

  return {
    totalTargets: uniqueTokens.length,
    sentCount,
    failureCount,
    invalidTokens,
    messageId: firstMessageId,
    lastError
  };
}

const ALLOWED_ADMIN_NOTIFY_TYPES = new Set([
  "NEW_ORDER",
  "NEW_PAYMENT",
  "PENDING_PAYMENT",
  "ORDER_CREATED",
  "ADMIN_PAGOS",
  "NEW_TESTIMONIAL",
  "PENDING_TESTIMONIAL",
  "ADMIN_TESTIMONIOS",
  "NEW_HELP_REQUEST",
  "ADMIN_REQUEST",
  "SOLD_OUT_ADMIN"
]);

async function handleNotifyAdmin(req, res) {
  try {
    if (!hasServiceAccountConfigured()) {
      return res.status(503).json({ error: "FIREBASE_SERVICE_ACCOUNT_JSON no configurado." });
    }
    const validation = validateDispatchPayload(req.body);
    if (!validation.ok) {
      return res.status(400).json({ error: validation.error });
    }
    const payload = validation.data;
    const normType = String(payload.type || "").trim().toUpperCase();
    if (!ALLOWED_ADMIN_NOTIFY_TYPES.has(normType)) {
      return res.status(403).json({ error: "Tipo de notificación administrativa no permitido." });
    }
    if (isEventRecentlyDispatched(payload.eventId)) {
      return res.json({
        mode: "admin_targeted",
        eventId: payload.eventId,
        deduplicated: true,
        sentCount: 0,
        failureCount: 0
      });
    }

    const accessToken = await getAccessToken();
    const adminPayload = { ...payload, topic: ADMIN_ALERTS_TOPIC };
    const [adminTokens, topicResult] = await Promise.all([
      resolveAdminTokensFromFirestore(accessToken),
      sendFcmV1Message(accessToken, { topic: ADMIN_ALERTS_TOPIC }, adminPayload)
    ]);

    const batchRes =
      adminTokens.length > 0
        ? await sendToTokenList(accessToken, adminTokens, adminPayload)
        : { totalTargets: 0, sentCount: 0, failureCount: 0, invalidTokens: [], messageId: "", lastError: "" };

    if (topicResult.ok || batchRes.sentCount > 0) {
      markEventDispatched(payload.eventId);
      console.info(
        `[FCM ADMIN DISPATCH] type=${normType} eventId=${payload.eventId} topicOk=${topicResult.ok} topicMessageId=${topicResult.name || "-"} tokensSent=${batchRes.sentCount}/${batchRes.totalTargets} tokenMessageId=${batchRes.messageId || "-"}`
      );
      return res.json({
        mode: "admin_topic_and_tokens",
        topic: ADMIN_ALERTS_TOPIC,
        topicOk: topicResult.ok,
        eventId: payload.eventId,
        messageId: topicResult.name || batchRes.messageId || "",
        ...batchRes
      });
    }

    console.error("[FCM ADMIN ERROR]", { topicResult, batchRes });
    return res.status(topicResult.status || 502).json({
      mode: "admin_topic_and_tokens",
      topic: ADMIN_ALERTS_TOPIC,
      eventId: payload.eventId,
      sentCount: 0,
      failureCount: Math.max(1, batchRes.failureCount),
      errorCode: topicResult.errorCode || "",
      error: topicResult.message || batchRes.lastError || "Error enviando push admin"
    });
  } catch (err) {
    console.error("Admin push relay error:", err);
    return res.status(500).json({ error: err.message || "Internal error" });
  }
}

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

    // 1. Envío directo por token explícito
    if (payload.targetToken) {
      const directResult = await sendFcmV1Message(
        accessToken,
        { token: payload.targetToken },
        payload
      );
      if (!directResult.ok) {
        if (directResult.errorCode === "UNREGISTERED" || directResult.errorCode === "INVALID_ARGUMENT") {
          await deleteFcmTokenFromFirestore(accessToken, { token: payload.targetToken, uid: "" }).catch(() => null);
        }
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

    // 2. Envío directo a un usuario específico (email / userId) resolviendo sus tokens en Firestore
    if (payload.targetEmail || payload.targetUserId) {
      if (isEventRecentlyDispatched(payload.eventId)) {
        return res.json({
          mode: "direct_user_tokens",
          eventId: payload.eventId,
          deduplicated: true,
          sentCount: 0,
          failureCount: 0
        });
      }
      const userTokens = await resolveUserTokensFromFirestore(accessToken, {
        targetEmail: payload.targetEmail,
        targetUserId: payload.targetUserId
      });
      if (userTokens.length === 0) {
        return res.json({
          mode: "direct_user_tokens",
          eventId: payload.eventId,
          sentCount: 0,
          failureCount: 0,
          invalidTokens: [],
          note: "Usuario sin tokens FCM registrados"
        });
      }
      const batchRes = await sendToTokenList(accessToken, userTokens, payload);
      if (batchRes.sentCount > 0) {
        markEventDispatched(payload.eventId);
      }
      console.info(
        `[FCM DIRECT USER] email=${payload.targetEmail || "-"} uid=${payload.targetUserId || "-"} sent=${batchRes.sentCount}/${batchRes.totalTargets}`
      );
      return res.json({
        mode: "direct_user_tokens",
        eventId: payload.eventId,
        ...batchRes
      });
    }

    const targetTopic = payload.topic || GLOBAL_TOPIC;

    // 3. Deduplicación en servidor para difusión global
    if (isEventRecentlyDispatched(payload.eventId)) {
      return res.json({
        mode: "fcm_http_v1_single_topic",
        topic: targetTopic,
        eventId: payload.eventId,
        deduplicated: true,
        sentCount: 0,
        failureCount: 0
      });
    }

    // 4. Difusión global por tópico solicitado ('all_users' o 'admin_alerts') + respaldo por tokens activos
    const [topicResult, fallbackTokens] = await Promise.all([
      sendFcmV1Message(accessToken, { topic: targetTopic }, payload),
      targetTopic === GLOBAL_TOPIC
        ? resolveAllActiveTokensFromFirestore(accessToken)
        : targetTopic === ADMIN_ALERTS_TOPIC
          ? resolveAdminTokensFromFirestore(accessToken)
          : Promise.resolve([])
    ]);

    const batchRes =
      fallbackTokens.length > 0
        ? await sendToTokenList(accessToken, fallbackTokens, payload)
        : { totalTargets: 0, sentCount: 0, failureCount: 0, invalidTokens: [], messageId: "", lastError: "" };

    if (!topicResult.ok && batchRes.sentCount === 0) {
      console.error("[FCM TOPIC ERROR]", { topicResult, batchRes });
      return res.status(topicResult.status || 502).json({
        mode: "fcm_http_v1_topic_and_tokens",
        topic: targetTopic,
        eventId: payload.eventId,
        sentCount: 0,
        failureCount: Math.max(1, batchRes.failureCount),
        errorCode: topicResult.errorCode,
        error: topicResult.message || batchRes.lastError || "Error enviando push global"
      });
    }

    markEventDispatched(payload.eventId);
    console.info(
      `[FCM GLOBAL DISPATCH] topic=${targetTopic} eventId=${payload.eventId} topicOk=${topicResult.ok} topicMessageId=${topicResult.name || "-"} tokensSent=${batchRes.sentCount}/${batchRes.totalTargets} tokenMessageId=${batchRes.messageId || "-"}`
    );

    return res.json({
      mode: "fcm_http_v1_topic_and_tokens",
      topic: targetTopic,
      topicOk: topicResult.ok,
      eventId: payload.eventId,
      messageId: topicResult.name || batchRes.messageId || "",
      sentCount: Math.max(topicResult.ok ? 1 : 0, batchRes.sentCount),
      tokenTargets: batchRes.totalTargets,
      tokenSentCount: batchRes.sentCount,
      failureCount: batchRes.failureCount,
      invalidTokens: batchRes.invalidTokens
    });
  } catch (err) {
    console.error("FCM HTTP v1 relay error:", err);
    return res.status(500).json({ error: err.message || "Internal error" });
  }
}

app.post("/api/push/notify-admin", pushRateLimiter, requireNotifyAdminAuth, handleNotifyAdmin);
app.post("/api/push/new-raffle", pushRateLimiter, requireAdminAuth, handlePushDispatch);
app.post("/api/push/global", pushRateLimiter, requireAdminAuth, handlePushDispatch);
app.post("/api/push/direct", pushRateLimiter, requireAdminAuth, handlePushDispatch);
app.post("/", pushRateLimiter, requireAdminAuth, handlePushDispatch);

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(
    `Gema Win FCM HTTP v1 Relay escuchando en puerto ${PORT} (projectId: ${getEffectiveProjectId()}, tópicos: ${GLOBAL_TOPIC}, ${ADMIN_ALERTS_TOPIC})`
  );
});