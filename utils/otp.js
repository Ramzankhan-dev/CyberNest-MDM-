const crypto = require("crypto");

// 6-digit one-time code from a cryptographically secure source
// (Math.random() is predictable and must not be used for codes).
function generateOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

// Codes are never written to the logs in production. For local testing only,
// set DEBUG_OTP=true (and NODE_ENV is not "production") to print them.
function debugLogOtp(label, email, otp) {
  if (process.env.DEBUG_OTP === "true" && process.env.NODE_ENV !== "production") {
    console.log(`[DEBUG_OTP] ${label} for ${email}: ${otp}`);
  }
}

module.exports = { generateOtp, debugLogOtp };
