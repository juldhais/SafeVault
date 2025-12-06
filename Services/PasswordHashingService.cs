using BCrypt.Net;

namespace SafeVault.Services
{
    /// <summary>
    /// Service for secure password hashing using BCrypt
    /// </summary>
    public class PasswordHashingService
    {
        private const int WorkFactor = 12; // BCrypt work factor (higher = more secure but slower)

        /// <summary>
        /// Hashes a password using BCrypt with a secure work factor
        /// </summary>
        /// <param name="password">Plain text password to hash</param>
        /// <returns>BCrypt hash of the password</returns>
        public string HashPassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                throw new ArgumentException("Password cannot be null or empty", nameof(password));
            }

            // BCrypt automatically generates a salt and includes it in the hash
            return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
        }

        /// <summary>
        /// Verifies a password against a stored hash
        /// </summary>
        /// <param name="password">Plain text password to verify</param>
        /// <param name="hash">Stored password hash</param>
        /// <returns>True if password matches hash, false otherwise</returns>
        public bool VerifyPassword(string password, string hash)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                return false;
            }

            if (string.IsNullOrWhiteSpace(hash))
            {
                return false;
            }

            try
            {
                return BCrypt.Net.BCrypt.Verify(password, hash);
            }
            catch
            {
                // If verification fails due to invalid hash format, return false
                return false;
            }
        }

        /// <summary>
        /// Validates password strength according to security requirements
        /// </summary>
        public PasswordStrengthResult ValidatePasswordStrength(string password)
        {
            var result = new PasswordStrengthResult { IsValid = true };

            if (string.IsNullOrWhiteSpace(password))
            {
                result.IsValid = false;
                result.Errors.Add("Password cannot be empty");
                return result;
            }

            if (password.Length < 8)
            {
                result.IsValid = false;
                result.Errors.Add("Password must be at least 8 characters long");
            }

            if (!password.Any(char.IsUpper))
            {
                result.IsValid = false;
                result.Errors.Add("Password must contain at least one uppercase letter");
            }

            if (!password.Any(char.IsLower))
            {
                result.IsValid = false;
                result.Errors.Add("Password must contain at least one lowercase letter");
            }

            if (!password.Any(char.IsDigit))
            {
                result.IsValid = false;
                result.Errors.Add("Password must contain at least one number");
            }

            if (!password.Any(c => "@$!%*?&".Contains(c)))
            {
                result.IsValid = false;
                result.Errors.Add("Password must contain at least one special character (@$!%*?&)");
            }

            // Check for common weak passwords
            var commonPasswords = new[] 
            { 
                "Password1!", "Welcome1!", "Qwerty123!", "Admin123!", 
                "P@ssw0rd", "Password123!", "User1234!"
            };

            if (commonPasswords.Any(cp => cp.Equals(password, StringComparison.OrdinalIgnoreCase)))
            {
                result.IsValid = false;
                result.Errors.Add("Password is too common. Please choose a more unique password");
            }

            return result;
        }

        /// <summary>
        /// Checks if a password hash needs to be upgraded (e.g., work factor changed)
        /// </summary>
        public bool NeedsUpgrade(string hash)
        {
            try
            {
                // BCrypt hash format: $2a$[workfactor]$[salt+hash]
                // Extract work factor from hash
                var parts = hash.Split('$');
                if (parts.Length >= 3 && int.TryParse(parts[2], out int hashWorkFactor))
                {
                    return hashWorkFactor < WorkFactor;
                }
            }
            catch
            {
                return true; // If we can't parse it, assume it needs upgrade
            }

            return false;
        }
    }

    public class PasswordStrengthResult
    {
        public bool IsValid { get; set; }
        public List<string> Errors { get; set; } = new();
    }
}
