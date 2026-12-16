
const express = require("express");
const rateLimit = require("express-rate-limit");
const admin = require("firebase-admin");
const crypto = require("crypto");

const app = express();
const allowedOrigin = "https://concept-gate-nepal.onrender.com";

app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin === allowedOrigin) {
    res.setHeader("Access-Control-Allow-Origin", allowedOrigin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  }

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});

app.set("trust proxy", 1);
app.use(express.json({ limit: "10kb" }));

// Required environment variables
const {
  FIREBASE_SERVICE_ACCOUNT,
  OTP_SECRET,
  MAILER_URL,
  MAILER_SECRET
} = process.env;

if (!FIREBASE_SERVICE_ACCOUNT || !OTP_SECRET ||
    !MAILER_URL || !MAILER_SECRET) {
  throw new Error("Missing required environment variables.");
}

if (OTP_SECRET.length < 32) {
  throw new Error("OTP_SECRET must contain at least 32 characters.");
}

// Firebase Admin initialization
const serviceAccount = JSON.parse(FIREBASE_SERVICE_ACCOUNT);

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});

const db = admin.firestore();

// Rate limits by IP address
const requestOtpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { message: "Too many code requests. Try again later." }
});

const verifyOtpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { message: "Too many verification attempts. Try again later." }
});

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function hashOtp(email, otp) {
  return crypto
    .createHmac("sha256", OTP_SECRET)
    .update(`${email}:${otp}`)
    .digest("hex");
}

function safeEqual(a, b) {
  const x = Buffer.from(a, "hex");
  const y = Buffer.from(b, "hex");

  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

app.get("/", (req, res) => {
  res.json({
    service: "Concept Gate Nepal OTP API",
    status: "running"
  });
});

// REQUEST OTP
app.post(
  "/auth/request-otp",
  requestOtpLimiter,
  async (req, res) => {
    try {
      const email = String(req.body.email || "")
        .trim()
        .toLowerCase();

      if (!validEmail(email)) {
        return res.status(400).json({
          message: "Enter a valid email address."
        });
      }

      // Check existing admin activation record
      const paidRef = db.collection("paid_students").doc(email);
      const paidSnap = await paidRef.get();

      if (!paidSnap.exists || paidSnap.data().active === false) {
        return res.status(403).json({
          message: "This email is not activated. Contact the admin."
        });
      }

      const challengeRef = db.collection("otp_challenges").doc(email);
      const otp = String(crypto.randomInt(100000, 1000000));
      const now = Date.now();

      // Reserve a new code and enforce a resend cooldown.
      const canSend = await db.runTransaction(async (tx) => {
        const oldSnap = await tx.get(challengeRef);

        if (oldSnap.exists) {
          const old = oldSnap.data();

          if (
            old.lastSentAt &&
            now - old.lastSentAt.toMillis() < 60000
          ) {
            return false;
          }
        }

        tx.set(challengeRef, {
          otpHash: hashOtp(email, otp),
          expiresAt: admin.firestore.Timestamp.fromMillis(
            now + 5 * 60 * 1000
          ),
          lastSentAt: admin.firestore.Timestamp.fromMillis(now),
          attempts: 0
        });

        return true;
      });

      if (!canSend) {
        return res.status(429).json({
          message: "Wait one minute before requesting another code."
        });
      }

      // Send email through your private Apps Script endpoint
      const mailResponse = await fetch(MAILER_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          secret: MAILER_SECRET,
          email,
          otp
        })
      });

      const mailText = await mailResponse.text();

console.log("Mailer HTTP status:", mailResponse.status);
console.log("Mailer response:", mailText.slice(0, 500));

if (!mailResponse.ok) {
  throw new Error("Email service returned HTTP " + mailResponse.status);
}

let mailResult;

try {
  mailResult = JSON.parse(mailText);
} catch {
  throw new Error("Email service did not return valid JSON.");
}

      if (!mailResult.success) {
        throw new Error("Email service could not send the code.");
      }

      return res.json({
        success: true,
        message: "Verification code sent to your email."
      });

    } catch (error) {
      console.error("Request OTP error:", error.message);

      return res.status(500).json({
        message: "Could not send the code. Please try again."
      });
    }
  }
);

// VERIFY OTP
app.post(
  "/auth/verify-otp",
  verifyOtpLimiter,
  async (req, res) => {
    try {
      const email = String(req.body.email || "")
        .trim()
        .toLowerCase();

      const otp = String(req.body.otp || "").trim();

      if (!validEmail(email) || !/^\d{6}$/.test(otp)) {
        return res.status(400).json({
          message: "Enter a valid email and six-digit code."
        });
      }

      const challengeRef = db.collection("otp_challenges").doc(email);
      const paidRef = db.collection("paid_students").doc(email);

      // Check the code, count attempts, and consume it atomically.
      const paidData = await db.runTransaction(async (tx) => {
        const challengeSnap = await tx.get(challengeRef);

        if (!challengeSnap.exists) {
          return { error: "No active code. Request a new one." };
        }

        const challenge = challengeSnap.data();

        if (Date.now() > challenge.expiresAt.toMillis()) {
          tx.delete(challengeRef);
          return { error: "Code expired. Request a new one." };
        }

        if (challenge.attempts >= 5) {
          tx.delete(challengeRef);
          return { error: "Too many attempts. Request a new code." };
        }

        const submittedHash = hashOtp(email, otp);

        if (!safeEqual(submittedHash, challenge.otpHash)) {
          tx.update(challengeRef, {
            attempts: admin.firestore.FieldValue.increment(1)
          });

          return { error: "Incorrect verification code." };
        }

        const paidSnap = await tx.get(paidRef);

        if (!paidSnap.exists || paidSnap.data().active === false) {
          tx.delete(challengeRef);
          return { error: "Your student access is not active." };
        }

        tx.delete(challengeRef);
        return paidSnap.data();
      });

      if (paidData.error) {
        return res.status(400).json({
          message: paidData.error
        });
      }

      // Use the existing activated student details.
      const classLevel = paidData.classLevel || "bbs1";
      const name = paidData.name || "Student";

      const uid = "student_" + crypto
        .createHash("sha256")
        .update(email)
        .digest("hex");

      const customToken = await admin.auth().createCustomToken(uid, {
        email,
        name,
        classLevel,
        student: true
      });

      return res.json({
        success: true,
        token: customToken,
        email,
        name,
        classLevel
      });

    } catch (error) {
      console.error("Verify OTP error:", error.message);

      return res.status(500).json({
        message: "Verification failed. Please try again."
      });
    }
  }
);

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Concept Gate Nepal OTP API listening on ${PORT}`);
});
