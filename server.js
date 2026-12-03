const express = require("express");
const cors = require("cors");
require("dotenv").config();

const authRoutes = require("./routes/auth");
const deviceRoutes = require("./routes/devices");
const commandRoutes = require("./routes/commands");
const policyRoutes = require("./routes/policies");
const notificationRoutes = require("./routes/notifications");
const organizationRoutes = require("./routes/organizations");
const departmentRoutes = require("./routes/departments");
const employeeRoutes = require("./routes/employees");
const dashboardRoutes = require("./routes/dashboard");
const complianceRoutes = require("./routes/compliance");
const applicationRoutes = require("./routes/applications");
const enrollmentRoutes = require("./routes/enrollment");
const auditLogRoutes = require("./routes/auditLogs");
const settingsRoutes = require("./routes/settings");
const agentRoutes = require("./routes/agent");
const reportRoutes = require("./routes/reports");
const managerReportRoutes = require("./routes/managerReports");
const emailVerificationRoutes = require("./routes/emailVerification");
const policyTemplateRoutes = require("./routes/policyTemplates");
const preApprovedDeviceRoutes = require("./routes/preApprovedDevices");

const app = express();

// Render sits behind a reverse proxy — this tells Express to trust its
// X-Forwarded-For header, which express-rate-limit needs to correctly
// identify each client by IP (without this it throws ERR_ERL_UNEXPECTED_X_FORWARDED_FOR).
app.set("trust proxy", 1);

// CORS: only the dashboard's own origin(s) may call the API from a browser.
// Set CORS_ORIGINS on Render to a comma-separated list, e.g.
//   CORS_ORIGINS=https://cybernest-dashboard.onrender.com
// Local Vite dev servers are always allowed. Requests without an Origin header
// (the Android agent, curl, Postman, server-to-server) are not affected by CORS.
const DEV_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173"];
const allowedOrigins = new Set([
  ...DEV_ORIGINS,
  ...(process.env.CORS_ORIGINS || "").split(",").map((o) => o.trim().replace(/\/$/, "")).filter(Boolean),
]);
if (!process.env.CORS_ORIGINS) {
  console.warn("[CORS] CORS_ORIGINS is not set — only local dev origins can use the API from a browser.");
}
app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.has(origin)) return callback(null, true);
    return callback(null, false); // no CORS headers -> the browser blocks the response
  },
  exposedHeaders: ["X-Device-Token-Issued"],
}));
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
});
app.disable("x-powered-by");
// Secrets/hashes stored in the database are never sent back in any API
// response, even if a route returns a full row (SELECT *).
const HIDDEN_FIELDS = new Set(["device_token_hash", "password_hash", "otp_hash", "refresh_token"]);
app.set("json replacer", (key, value) => (HIDDEN_FIELDS.has(key) ? undefined : value));
app.use(express.json({ limit: "2mb" }));

// Health check — visit this URL to confirm the server is alive
app.get("/", (req, res) => {
  res.json({ status: "CyberNest backend is running" });
});

app.use("/api/auth", authRoutes);
app.use("/api/devices", deviceRoutes);
app.use("/api/commands", commandRoutes);
app.use("/api/policies", policyRoutes);
app.use("/api/notifications", notificationRoutes);
app.use("/api/organizations", organizationRoutes);
app.use("/api/departments", departmentRoutes);
app.use("/api/employees", employeeRoutes);
app.use("/api/dashboard", dashboardRoutes);
app.use("/api/compliance", complianceRoutes);
app.use("/api/applications", applicationRoutes);
app.use("/api/enrollment", enrollmentRoutes);
app.use("/api/audit-logs", auditLogRoutes);
app.use("/api/settings", settingsRoutes);
app.use("/api/agent", agentRoutes);
app.use("/api/reports", reportRoutes);
app.use("/api/manager-reports", managerReportRoutes);
app.use("/api/email-verification", emailVerificationRoutes);
app.use("/api/policy-templates", policyTemplateRoutes);
app.use("/api/pre-approved-devices", preApprovedDeviceRoutes);

const PORT = process.env.PORT || 5000;
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
    // Deliver any scheduled notification that became due while the server was asleep.
    notificationRoutes.processDueNotifications();
  });
}

module.exports = app;
