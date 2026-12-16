
const express = require("express");
const admin = require("firebase-admin");
const crypto = require("crypto");

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const db = (() => {
  if (!admin.apps.length) {
    if (!process.env.FIREBASE_SERVICE_ACCOUNT) {
      throw new Error("Missing FIREBASE_SERVICE_ACCOUNT");
    }

    const serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT
    );

    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }

  return admin.firestore();
})();

const OTP_SECRET = process.env.OTP_SECRET;
const MAILER_URL = process.env.MAILER_URL;
const MAILER_SECRET = process.env.MAILER_SECRET;

if (!OTP_SECRET || !MAILER_URL || !MAILER_SECRET) {
  throw new Error("Missing required environment variables");
}

function hashOtp(email, otp) {
  return crypto
    .createHmac("sha256", OTP_SECRET)
    .update(`${email}:${otp}`)
    .digest("hex");
}

function safeEqual(a, b) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

app.get("/", (req, res) => {
  res.json({ service: "Concept Gate Nepal OTP API", status: "running" });
});

// STEP 1: Request an OTP
app.post("/auth/request-otp", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();

    if (!validEmail(email)) {
      return res.status(400).json({ message: "Enter a valid email." });
    }

    // Only activated students can request a code.
    const paidSnap = await db.collection("paid_students").doc(email).get();

    if (!paidSnap.exists || paidSnap.data().active === false) {
      return res.status(403).json({
        message: "This email is not activated. Please contact the admin."
      });
    }

    const challengeRef = db.collection("otp_challenges").doc(email);
    const oldSnap = await challengeRef.get();
    const old = oldSnap.exists ? oldSnap.data() : null;

    // Basic resend limit: one code per 60 seconds.
    if (
      old &&
      old.lastSentAt &&
      Date.now() - old.lastSentAt.toMillis() < 60000
    ) {
      return res.status(429).json({
        message: "Please wait one minute before requesting another code."
      });
    }

    const otp = String(crypto.randomInt(100000, 1000000));

    await challengeRef.set({
      otpHash: hashOtp(email, otp),
      expiresAt: admin.firestore.Timestamp.fromMillis(Date.now() + 5 * 60 * 1000),
      lastSentAt: admin.firestore.Timestamp.now(),
      attempts: 0
    });

    const mailResponse = await fetch(MAILER_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        secret: MAILER_SECRET,
        email,
        otp
      })
    });

    const mailResult = await mailResponse.json();

    if (!mailResult.success) {
      await challengeRef.delete();
      throw new Error("Email delivery failed");
    }

    return res.json({
      success: true,
      message: "Verification code sent to your email."
    });

  } catch (error) {
    console.error("OTP request error:", error.message);
    return res.status(500).json({
      message: "Could not send the code. Please try again later."
    });
  }
});

// STEP 2: Verify OTP and issue Firebase custom token
app.post("/auth/verify-otp", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const otp = String(req.body.otp || "").trim();

    if (!validEmail(email) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ message: "Invalid email or code." });
    }

    const challengeRef = db.collection("otp_challenges").doc(email);
    const challengeSnap = await challengeRef.get();

    if (!challengeSnap.exists) {
      return res.status(400).json({ message: "Code expired or not found." });
    }

    const challenge = challengeSnap.data();

    if (Date.now() > challenge.expiresAt.toMillis()) {
      await challengeRef.delete();
      return res.status(400).json({ message: "Code expired. Request a new one." });
    }

    if (challenge.attempts >= 5) {
      await challengeRef.delete();
      return res.status(429).json({ message: "Too many attempts. Request a new code." });
    }

    const submittedHash = hashOtp(email, otp);

    if (!safeEqual(submittedHash, challenge.otpHash)) {
      await challengeRef.update({
        attempts: admin.firestore.FieldValue.increment(1)
      });

      return res.status(400).json({ message: "Incorrect verification code." });
    }

    // Re-check activation at verification time.
    const paidSnap = await db.collection("paid_students").doc(email).get();

    if (!paidSnap.exists || paidSnap.data().active === false) {
      await challengeRef.delete();
      return res.status(403).json({ message: "Your access is not active." });
    }

    const paid = paidSnap.data();
    const classLevel = paid.classLevel || "bbs1";
    const name = paid.name || "Student";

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

    await challengeRef.delete();

    return res.json({
      success: true,
      token: customToken,
      email,
      name,
      classLevel
    });

  } catch (error) {
    console.error("OTP verification error:", error.message);
    return res.status(500).json({
      message: "Verification failed. Please try again."
    });
  }
});

app.listen(PORT, () => {
  console.log(`OTP backend listening on port ${PORT}`);
});
