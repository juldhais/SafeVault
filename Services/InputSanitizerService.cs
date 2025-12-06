using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace SafeVault.Services
{
    /// <summary>
    /// Service for sanitizing and validating user inputs to prevent XSS and injection attacks
    /// </summary>
    public class InputSanitizerService
    {
        private static readonly string[] DangerousPatterns = new[]
        {
            @"<script[^>]*>.*?</script>",
            @"javascript:",
            @"on\w+\s*=",
            @"<iframe",
            @"<object",
            @"<embed",
            @"eval\s*\(",
            @"expression\s*\("
        };

        /// <summary>
        /// Sanitizes input by removing potentially dangerous HTML/JavaScript content
        /// </summary>
        public string SanitizeInput(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return string.Empty;

            string sanitized = input.Trim();

            // Remove dangerous patterns
            foreach (var pattern in DangerousPatterns)
            {
                sanitized = Regex.Replace(sanitized, pattern, string.Empty, 
                    RegexOptions.IgnoreCase | RegexOptions.Compiled);
            }

            // HTML encode to prevent XSS
            sanitized = System.Net.WebUtility.HtmlEncode(sanitized);

            return sanitized;
        }

        /// <summary>
        /// Validates that input doesn't contain SQL injection patterns
        /// </summary>
        public bool ContainsSqlInjectionPattern(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            var sqlInjectionPatterns = new[]
            {
                @"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE|UNION|DECLARE)\b)",
                @"(--|;|\/\*|\*\/)",
                @"('\s*(OR|AND)\s*'?\d)",
                @"('\s*=\s*')",
                @"(xp_|sp_)"
            };

            foreach (var pattern in sqlInjectionPatterns)
            {
                if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Validates username format and security
        /// </summary>
        public ValidationResult ValidateUsername(string? username)
        {
            var result = new ValidationResult();

            if (string.IsNullOrWhiteSpace(username))
            {
                result.IsValid = false;
                result.ErrorMessage = "Username is required";
                return result;
            }

            if (username.Length < 3 || username.Length > 100)
            {
                result.IsValid = false;
                result.ErrorMessage = "Username must be between 3 and 100 characters";
                return result;
            }

            if (!Regex.IsMatch(username, @"^[a-zA-Z0-9_-]+$"))
            {
                result.IsValid = false;
                result.ErrorMessage = "Username can only contain letters, numbers, hyphens, and underscores";
                return result;
            }

            if (ContainsSqlInjectionPattern(username))
            {
                result.IsValid = false;
                result.ErrorMessage = "Invalid characters detected in username";
                return result;
            }

            result.IsValid = true;
            result.SanitizedValue = SanitizeInput(username);
            return result;
        }

        /// <summary>
        /// Validates email format and security
        /// </summary>
        public ValidationResult ValidateEmail(string? email)
        {
            var result = new ValidationResult();

            if (string.IsNullOrWhiteSpace(email))
            {
                result.IsValid = false;
                result.ErrorMessage = "Email is required";
                return result;
            }

            if (email.Length > 100)
            {
                result.IsValid = false;
                result.ErrorMessage = "Email cannot exceed 100 characters";
                return result;
            }

            // Basic email validation
            var emailPattern = @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$";
            if (!Regex.IsMatch(email, emailPattern))
            {
                result.IsValid = false;
                result.ErrorMessage = "Invalid email format";
                return result;
            }

            if (ContainsSqlInjectionPattern(email))
            {
                result.IsValid = false;
                result.ErrorMessage = "Invalid characters detected in email";
                return result;
            }

            result.IsValid = true;
            result.SanitizedValue = SanitizeInput(email);
            return result;
        }
    }

    public class ValidationResult
    {
        public bool IsValid { get; set; } = true;
        public string ErrorMessage { get; set; } = string.Empty;
        public string SanitizedValue { get; set; } = string.Empty;
    }
}
