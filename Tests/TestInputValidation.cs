using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class TestInputValidation
    {
        private InputSanitizerService _sanitizer = null!;

        [SetUp]
        public void Setup()
        {
            _sanitizer = new InputSanitizerService();
        }

        #region XSS Tests

        [Test]
        public void TestForXSS_ScriptTag_ShouldBeSanitized()
        {
            // Arrange
            var maliciousInput = "<script>alert('XSS');</script>";

            // Act
            var result = _sanitizer.SanitizeInput(maliciousInput);

            // Assert
            Assert.That(result, Does.Not.Contain("<script>"));
            Assert.That(result, Does.Not.Contain("alert"));
            Assert.Pass($"XSS attack successfully prevented. Sanitized output: {result}");
        }

        [Test]
        public void TestForXSS_JavaScriptProtocol_ShouldBeSanitized()
        {
            // Arrange
            var maliciousInput = "javascript:alert('XSS')";

            // Act
            var result = _sanitizer.SanitizeInput(maliciousInput);

            // Assert
            Assert.That(result, Does.Not.Contain("javascript:"));
            Assert.Pass($"JavaScript protocol XSS prevented. Sanitized output: {result}");
        }

        [Test]
        public void TestForXSS_OnEventHandler_ShouldBeSanitized()
        {
            // Arrange
            var maliciousInput = "<img src=x onerror=alert('XSS')>";

            // Act
            var result = _sanitizer.SanitizeInput(maliciousInput);

            // Assert
            Assert.That(result, Does.Not.Contain("onerror="));
            Assert.That(result, Does.Not.Contain("<img"));
            Assert.Pass($"Event handler XSS prevented. Sanitized output: {result}");
        }

        [Test]
        public void TestForXSS_IFrameInjection_ShouldBeSanitized()
        {
            // Arrange
            var maliciousInput = "<iframe src='http://malicious.com'></iframe>";

            // Act
            var result = _sanitizer.SanitizeInput(maliciousInput);

            // Assert
            Assert.That(result, Does.Not.Contain("<iframe"));
            Assert.Pass($"IFrame injection prevented. Sanitized output: {result}");
        }

        [Test]
        public void TestForXSS_EvalFunction_ShouldBeSanitized()
        {
            // Arrange
            var maliciousInput = "eval(maliciousCode)";

            // Act
            var result = _sanitizer.SanitizeInput(maliciousInput);

            // Assert
            Assert.That(result, Does.Not.Contain("eval("));
            Assert.Pass($"Eval function XSS prevented. Sanitized output: {result}");
        }

        [Test]
        public void TestForXSS_MultipleAttacks_ShouldAllBeSanitized()
        {
            // Arrange
            var maliciousInput = "<script>alert('XSS')</script><img onerror='alert(1)' src=x>";

            // Act
            var result = _sanitizer.SanitizeInput(maliciousInput);

            // Assert
            Assert.That(result, Does.Not.Contain("<script>"));
            Assert.That(result, Does.Not.Contain("onerror"));
            Assert.That(result, Does.Not.Contain("<img"));
            Assert.Pass($"Multiple XSS attacks prevented. Sanitized output: {result}");
        }

        #endregion

        #region SQL Injection Detection Tests

        [Test]
        public void TestForSQLInjection_OrTautology_ShouldBeDetected()
        {
            // Arrange
            var maliciousInput = "admin' OR '1'='1";

            // Act
            var containsSqlInjection = _sanitizer.ContainsSqlInjectionPattern(maliciousInput);

            // Assert
            Assert.That(containsSqlInjection, Is.True);
            Assert.Pass($"SQL Injection detected: {maliciousInput}");
        }

        [Test]
        public void TestForSQLInjection_UnionAttack_ShouldBeDetected()
        {
            // Arrange
            var maliciousInput = "admin' UNION SELECT * FROM Users--";

            // Act
            var containsSqlInjection = _sanitizer.ContainsSqlInjectionPattern(maliciousInput);

            // Assert
            Assert.That(containsSqlInjection, Is.True);
            Assert.Pass($"UNION-based SQL Injection detected: {maliciousInput}");
        }

        [Test]
        public void TestForSQLInjection_CommentAttack_ShouldBeDetected()
        {
            // Arrange
            var maliciousInput = "admin'--";

            // Act
            var containsSqlInjection = _sanitizer.ContainsSqlInjectionPattern(maliciousInput);

            // Assert
            Assert.That(containsSqlInjection, Is.True);
            Assert.Pass($"Comment-based SQL Injection detected: {maliciousInput}");
        }

        [Test]
        public void TestForSQLInjection_DropTableAttack_ShouldBeDetected()
        {
            // Arrange
            var maliciousInput = "'; DROP TABLE Users; --";

            // Act
            var containsSqlInjection = _sanitizer.ContainsSqlInjectionPattern(maliciousInput);

            // Assert
            Assert.That(containsSqlInjection, Is.True);
            Assert.Pass($"DROP TABLE SQL Injection detected: {maliciousInput}");
        }

        [Test]
        public void TestForSQLInjection_StoredProcedureAttack_ShouldBeDetected()
        {
            // Arrange
            var maliciousInput = "admin'; EXEC xp_cmdshell('dir'); --";

            // Act
            var containsSqlInjection = _sanitizer.ContainsSqlInjectionPattern(maliciousInput);

            // Assert
            Assert.That(containsSqlInjection, Is.True);
            Assert.Pass($"Stored procedure SQL Injection detected: {maliciousInput}");
        }

        [Test]
        public void TestForSQLInjection_ValidInput_ShouldNotBeDetected()
        {
            // Arrange
            var validInput = "john_doe123";

            // Act
            var containsSqlInjection = _sanitizer.ContainsSqlInjectionPattern(validInput);

            // Assert
            Assert.That(containsSqlInjection, Is.False);
            Assert.Pass($"Valid input correctly identified: {validInput}");
        }

        #endregion

        #region Username Validation Tests

        [Test]
        public void ValidateUsername_ValidInput_ShouldPass()
        {
            // Arrange
            var validUsername = "john_doe123";

            // Act
            var result = _sanitizer.ValidateUsername(validUsername);

            // Assert
            Assert.That(result.IsValid, Is.True);
            Assert.That(result.SanitizedValue, Is.Not.Empty);
            Assert.Pass($"Valid username accepted: {validUsername}");
        }

        [Test]
        public void ValidateUsername_TooShort_ShouldFail()
        {
            // Arrange
            var shortUsername = "ab";

            // Act
            var result = _sanitizer.ValidateUsername(shortUsername);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("between 3 and 100 characters"));
            Assert.Pass($"Short username rejected: {shortUsername}");
        }

        [Test]
        public void ValidateUsername_InvalidCharacters_ShouldFail()
        {
            // Arrange
            var invalidUsername = "user@name";

            // Act
            var result = _sanitizer.ValidateUsername(invalidUsername);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.Pass($"Username with invalid characters rejected: {invalidUsername}");
        }

        [Test]
        public void ValidateUsername_SQLInjectionAttempt_ShouldFail()
        {
            // Arrange
            var maliciousUsername = "admin'--";

            // Act
            var result = _sanitizer.ValidateUsername(maliciousUsername);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.Pass($"SQL Injection in username rejected: {maliciousUsername}");
        }

        #endregion

        #region Email Validation Tests

        [Test]
        public void ValidateEmail_ValidInput_ShouldPass()
        {
            // Arrange
            var validEmail = "user@example.com";

            // Act
            var result = _sanitizer.ValidateEmail(validEmail);

            // Assert
            Assert.That(result.IsValid, Is.True);
            Assert.That(result.SanitizedValue, Is.Not.Empty);
            Assert.Pass($"Valid email accepted: {validEmail}");
        }

        [Test]
        public void ValidateEmail_InvalidFormat_ShouldFail()
        {
            // Arrange
            var invalidEmail = "notanemail";

            // Act
            var result = _sanitizer.ValidateEmail(invalidEmail);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("Invalid email format"));
            Assert.Pass($"Invalid email format rejected: {invalidEmail}");
        }

        [Test]
        public void ValidateEmail_SQLInjectionAttempt_ShouldFail()
        {
            // Arrange
            var maliciousEmail = "admin'@example.com OR '1'='1";

            // Act
            var result = _sanitizer.ValidateEmail(maliciousEmail);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.Pass($"SQL Injection in email rejected: {maliciousEmail}");
        }

        [Test]
        public void ValidateEmail_TooLong_ShouldFail()
        {
            // Arrange
            var longEmail = new string('a', 95) + "@example.com"; // 108 characters

            // Act
            var result = _sanitizer.ValidateEmail(longEmail);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.Pass($"Overly long email rejected");
        }

        #endregion

        #region Integration Tests

        [Test]
        public void SanitizeInput_NullOrEmpty_ShouldReturnEmpty()
        {
            // Arrange & Act
            var result1 = _sanitizer.SanitizeInput(null);
            var result2 = _sanitizer.SanitizeInput("");
            var result3 = _sanitizer.SanitizeInput("   ");

            // Assert
            Assert.That(result1, Is.Empty);
            Assert.That(result2, Is.Empty);
            Assert.That(result3, Is.Empty);
            Assert.Pass("Null/empty inputs handled correctly");
        }

        [Test]
        public void SanitizeInput_ValidText_ShouldPreserveContent()
        {
            // Arrange
            var validInput = "This is a valid message";

            // Act
            var result = _sanitizer.SanitizeInput(validInput);

            // Assert
            Assert.That(result, Does.Contain("valid message"));
            Assert.Pass($"Valid text preserved: {result}");
        }

        #endregion
    }
}
