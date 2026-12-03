// One password rule for every account type (Organization Admin, Department
// Manager, Employee, password reset, change password):
//   at least 8 characters, with an uppercase letter, a lowercase letter,
//   a number and a symbol.
// Returns a user-friendly message, or null when the password is acceptable.
// (Keep in sync with dashboard src/utils/passwordRules.js.)

const PASSWORD_HINT = "Minimum 8 characters, with uppercase, lowercase, number and symbol";

function passwordRuleError(password) {
  if (typeof password !== "string" || password.length < 8) return "Password must be at least 8 characters";
  if (password.length > 128) return "Password must be at most 128 characters";
  if (!/[a-z]/.test(password)) return "Password must include at least one lowercase letter (a-z)";
  if (!/[A-Z]/.test(password)) return "Password must include at least one uppercase letter (A-Z)";
  if (!/\d/.test(password)) return "Password must include at least one number (0-9)";
  if (!/[^A-Za-z0-9]/.test(password)) return "Password must include at least one symbol (e.g. @ # $ !)";
  return null;
}

module.exports = { passwordRuleError, PASSWORD_HINT };
