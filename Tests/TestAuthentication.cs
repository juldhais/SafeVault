using NUnit.Framework;
using SafeVault.Services;
using Microsoft.Extensions.Logging;
using Moq;

namespace SafeVault.Tests
{
    [TestFixture]
    public class TestAuthentication
    {
        private UserRepository _repository = null!;
        private PasswordHashingService _passwordHashingService = null!;
        private AuthenticationService _authService = null!;
        private string _testDbPath = null!;
        private Mock<ILogger<AuthenticationService>> _mockLogger = null!;

        [SetUp]
        public void Setup()
        {
            _testDbPath = Path.Combine(Path.GetTempPath(), $"test_auth_{Guid.NewGuid()}.db");
            var connectionString = $"Data Source={_testDbPath}";
            _repository = new UserRepository(connectionString);
            _repository.InitializeDatabase();

            _passwordHashingService = new PasswordHashingService();
            _mockLogger = new Mock<ILogger<AuthenticationService>>();
            _authService = new AuthenticationService(_repository, _passwordHashingService, _mockLogger.Object);
        }

        [TearDown]
        public void TearDown()
        {
            if (File.Exists(_testDbPath))
            {
                File.Delete(_testDbPath);
            }
        }

        #region Password Hashing Tests

        [Test]
        public void HashPassword_ValidPassword_ShouldReturnHash()
        {
            // Arrange
            var password = "TestPassword123!";

            // Act
            var hash = _passwordHashingService.HashPassword(password);

            // Assert
            Assert.That(hash, Is.Not.Empty);
            Assert.That(hash, Does.StartWith("$2"));
            Assert.Pass($"Password hashed successfully: {hash.Substring(0, 20)}...");
        }

        [Test]
        public void HashPassword_SamePassword_ShouldGenerateDifferentHashes()
        {
            // Arrange
            var password = "TestPassword123!";

            // Act
            var hash1 = _passwordHashingService.HashPassword(password);
            var hash2 = _passwordHashingService.HashPassword(password);

            // Assert
            Assert.That(hash1, Is.Not.EqualTo(hash2));
            Assert.Pass("Same password generates different hashes (unique salts)");
        }

        [Test]
        public void VerifyPassword_CorrectPassword_ShouldReturnTrue()
        {
            // Arrange
            var password = "TestPassword123!";
            var hash = _passwordHashingService.HashPassword(password);

            // Act
            var isValid = _passwordHashingService.VerifyPassword(password, hash);

            // Assert
            Assert.That(isValid, Is.True);
            Assert.Pass("Correct password verified successfully");
        }

        [Test]
        public void VerifyPassword_IncorrectPassword_ShouldReturnFalse()
        {
            // Arrange
            var password = "TestPassword123!";
            var wrongPassword = "WrongPassword123!";
            var hash = _passwordHashingService.HashPassword(password);

            // Act
            var isValid = _passwordHashingService.VerifyPassword(wrongPassword, hash);

            // Assert
            Assert.That(isValid, Is.False);
            Assert.Pass("Incorrect password rejected");
        }

        [Test]
        public void VerifyPassword_NullPassword_ShouldReturnFalse()
        {
            // Arrange
            var hash = _passwordHashingService.HashPassword("TestPassword123!");

            // Act
            var isValid = _passwordHashingService.VerifyPassword(null!, hash);

            // Assert
            Assert.That(isValid, Is.False);
            Assert.Pass("Null password rejected");
        }

        [Test]
        public void VerifyPassword_EmptyPassword_ShouldReturnFalse()
        {
            // Arrange
            var hash = _passwordHashingService.HashPassword("TestPassword123!");

            // Act
            var isValid = _passwordHashingService.VerifyPassword("", hash);

            // Assert
            Assert.That(isValid, Is.False);
            Assert.Pass("Empty password rejected");
        }

        #endregion

        #region Password Strength Validation Tests

        [Test]
        public void ValidatePasswordStrength_StrongPassword_ShouldPass()
        {
            // Arrange
            var password = "SecurePass123!@#";

            // Act
            var result = _passwordHashingService.ValidatePasswordStrength(password);

            // Assert
            Assert.That(result.IsValid, Is.True);
            Assert.That(result.Errors, Is.Empty);
            Assert.Pass($"Strong password accepted: {password}");
        }

        [Test]
        public void ValidatePasswordStrength_TooShort_ShouldFail()
        {
            // Arrange
            var password = "Short1!";

            // Act
            var result = _passwordHashingService.ValidatePasswordStrength(password);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.That(result.Errors, Does.Contain("Password must be at least 8 characters long"));
            Assert.Pass("Short password rejected");
        }

        [Test]
        public void ValidatePasswordStrength_NoUppercase_ShouldFail()
        {
            // Arrange
            var password = "password123!";

            // Act
            var result = _passwordHashingService.ValidatePasswordStrength(password);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.That(result.Errors, Does.Contain("Password must contain at least one uppercase letter"));
            Assert.Pass("Password without uppercase rejected");
        }

        [Test]
        public void ValidatePasswordStrength_NoLowercase_ShouldFail()
        {
            // Arrange
            var password = "PASSWORD123!";

            // Act
            var result = _passwordHashingService.ValidatePasswordStrength(password);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.That(result.Errors, Does.Contain("Password must contain at least one lowercase letter"));
            Assert.Pass("Password without lowercase rejected");
        }

        [Test]
        public void ValidatePasswordStrength_NoDigit_ShouldFail()
        {
            // Arrange
            var password = "Password!@#";

            // Act
            var result = _passwordHashingService.ValidatePasswordStrength(password);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.That(result.Errors, Does.Contain("Password must contain at least one number"));
            Assert.Pass("Password without digit rejected");
        }

        [Test]
        public void ValidatePasswordStrength_NoSpecialChar_ShouldFail()
        {
            // Arrange
            var password = "Password123";

            // Act
            var result = _passwordHashingService.ValidatePasswordStrength(password);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.That(result.Errors.Any(e => e.Contains("special character")), Is.True);
            Assert.Pass("Password without special character rejected");
        }

        [Test]
        public void ValidatePasswordStrength_CommonPassword_ShouldFail()
        {
            // Arrange
            var password = "Password123!";

            // Act
            var result = _passwordHashingService.ValidatePasswordStrength(password);

            // Assert
            Assert.That(result.IsValid, Is.False);
            Assert.That(result.Errors.Any(e => e.Contains("too common")), Is.True);
            Assert.Pass("Common password rejected");
        }

        #endregion

        #region User Authentication Tests

        [Test]
        public void AuthenticateUser_ValidCredentials_ShouldSucceed()
        {
            // Arrange
            var username = "testuser";
            var password = "TestPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "test@example.com", passwordHash);

            // Act
            var result = _authService.AuthenticateUser(username, password);

            // Assert
            Assert.That(result.IsAuthenticated, Is.True);
            Assert.That(result.User, Is.Not.Null);
            Assert.That(result.User!.Username, Is.EqualTo(username));
            Assert.Pass($"User {username} authenticated successfully");
        }

        [Test]
        public void AuthenticateUser_InvalidPassword_ShouldFail()
        {
            // Arrange
            var username = "testuser";
            var password = "TestPass123!";
            var wrongPassword = "WrongPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "test@example.com", passwordHash);

            // Act
            var result = _authService.AuthenticateUser(username, wrongPassword);

            // Assert
            Assert.That(result.IsAuthenticated, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("Invalid username or password"));
            Assert.Pass("Invalid password rejected");
        }

        [Test]
        public void AuthenticateUser_NonExistentUser_ShouldFail()
        {
            // Arrange
            var username = "nonexistent";
            var password = "TestPass123!";

            // Act
            var result = _authService.AuthenticateUser(username, password);

            // Assert
            Assert.That(result.IsAuthenticated, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("Invalid username or password"));
            Assert.Pass("Non-existent user rejected");
        }

        [Test]
        public void AuthenticateUser_InactiveAccount_ShouldFail()
        {
            // Arrange
            var username = "inactiveuser";
            var password = "TestPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            var userId = _repository.InsertUserWithAuth(username, "inactive@example.com", passwordHash);
            _repository.UpdateUserStatus(userId, false);

            // Act
            var result = _authService.AuthenticateUser(username, password);

            // Assert
            Assert.That(result.IsAuthenticated, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("disabled"));
            Assert.Pass("Inactive account rejected");
        }

        [Test]
        public void AuthenticateUser_EmptyCredentials_ShouldFail()
        {
            // Act
            var result1 = _authService.AuthenticateUser("", "password");
            var result2 = _authService.AuthenticateUser("username", "");

            // Assert
            Assert.That(result1.IsAuthenticated, Is.False);
            Assert.That(result2.IsAuthenticated, Is.False);
            Assert.Pass("Empty credentials rejected");
        }

        [Test]
        public void AuthenticateUser_SQLInjectionAttempt_ShouldFail()
        {
            // Arrange
            var maliciousUsername = "admin' OR '1'='1";
            var password = "TestPass123!";
            _repository.InsertUserWithAuth("admin", "admin@example.com", 
                _passwordHashingService.HashPassword("AdminPass123!"));

            // Act
            var result = _authService.AuthenticateUser(maliciousUsername, password);

            // Assert
            Assert.That(result.IsAuthenticated, Is.False);
            Assert.Pass("SQL injection attempt in authentication failed safely");
        }

        #endregion

        #region User Registration Tests

        [Test]
        public void RegisterUser_ValidData_ShouldSucceed()
        {
            // Arrange
            var username = "newuser";
            var email = "newuser@example.com";
            var password = "NewPass123!";

            // Act
            var result = _authService.RegisterUser(username, email, password);

            // Assert
            Assert.That(result.IsSuccessful, Is.True);
            Assert.That(result.UserId, Is.GreaterThan(0));
            Assert.That(result.Errors, Is.Empty);
            Assert.Pass($"User {username} registered successfully with ID {result.UserId}");
        }

        [Test]
        public void RegisterUser_DuplicateUsername_ShouldFail()
        {
            // Arrange
            var username = "duplicate";
            var password = "TestPass123!";
            _repository.InsertUserWithAuth(username, "first@example.com", 
                _passwordHashingService.HashPassword(password));

            // Act
            var result = _authService.RegisterUser(username, "second@example.com", password);

            // Assert
            Assert.That(result.IsSuccessful, Is.False);
            Assert.That(result.Errors, Does.Contain("Username already exists"));
            Assert.Pass("Duplicate username rejected");
        }

        [Test]
        public void RegisterUser_DuplicateEmail_ShouldFail()
        {
            // Arrange
            var email = "duplicate@example.com";
            var password = "TestPass123!";
            _repository.InsertUserWithAuth("user1", email, 
                _passwordHashingService.HashPassword(password));

            // Act
            var result = _authService.RegisterUser("user2", email, password);

            // Assert
            Assert.That(result.IsSuccessful, Is.False);
            Assert.That(result.Errors, Does.Contain("Email already registered"));
            Assert.Pass("Duplicate email rejected");
        }

        [Test]
        public void RegisterUser_WeakPassword_ShouldFail()
        {
            // Arrange
            var username = "newuser";
            var email = "newuser@example.com";
            var weakPassword = "weak";

            // Act
            var result = _authService.RegisterUser(username, email, weakPassword);

            // Assert
            Assert.That(result.IsSuccessful, Is.False);
            Assert.That(result.Errors.Count, Is.GreaterThan(0));
            Assert.Pass($"Weak password rejected with {result.Errors.Count} validation errors");
        }

        [Test]
        public void RegisterUser_WithRole_ShouldSetCorrectRole()
        {
            // Arrange
            var username = "adminuser";
            var email = "admin@example.com";
            var password = "AdminPass123!";

            // Act
            var result = _authService.RegisterUser(username, email, password, "Admin");

            // Assert
            Assert.That(result.IsSuccessful, Is.True);
            var user = _repository.GetUserByUsername(username);
            Assert.That(user!.Role, Is.EqualTo("Admin"));
            Assert.Pass("User registered with Admin role");
        }

        #endregion

        #region Password Change Tests

        [Test]
        public void ChangePassword_ValidRequest_ShouldSucceed()
        {
            // Arrange
            var username = "changeuser";
            var oldPassword = "OldPass123!";
            var newPassword = "NewPass456!@#";
            var passwordHash = _passwordHashingService.HashPassword(oldPassword);
            var userId = _repository.InsertUserWithAuth(username, "change@example.com", passwordHash);

            // Act
            var result = _authService.ChangePassword(userId, oldPassword, newPassword);

            // Assert
            Assert.That(result.IsSuccessful, Is.True);
            
            // Verify new password works
            var authResult = _authService.AuthenticateUser(username, newPassword);
            Assert.That(authResult.IsAuthenticated, Is.True);
            Assert.Pass("Password changed successfully");
        }

        [Test]
        public void ChangePassword_IncorrectCurrentPassword_ShouldFail()
        {
            // Arrange
            var username = "changeuser";
            var password = "OldPass123!";
            var wrongOldPassword = "WrongOld123!";
            var newPassword = "NewPass456!@#";
            var passwordHash = _passwordHashingService.HashPassword(password);
            var userId = _repository.InsertUserWithAuth(username, "change@example.com", passwordHash);

            // Act
            var result = _authService.ChangePassword(userId, wrongOldPassword, newPassword);

            // Assert
            Assert.That(result.IsSuccessful, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("incorrect"));
            Assert.Pass("Incorrect current password rejected");
        }

        [Test]
        public void ChangePassword_SameAsOldPassword_ShouldFail()
        {
            // Arrange
            var username = "changeuser";
            var password = "OldPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            var userId = _repository.InsertUserWithAuth(username, "change@example.com", passwordHash);

            // Act
            var result = _authService.ChangePassword(userId, password, password);

            // Assert
            Assert.That(result.IsSuccessful, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("different"));
            Assert.Pass("Same password rejected");
        }

        [Test]
        public void ChangePassword_WeakNewPassword_ShouldFail()
        {
            // Arrange
            var username = "changeuser";
            var password = "OldPass123!";
            var weakNewPassword = "weak";
            var passwordHash = _passwordHashingService.HashPassword(password);
            var userId = _repository.InsertUserWithAuth(username, "change@example.com", passwordHash);

            // Act
            var result = _authService.ChangePassword(userId, password, weakNewPassword);

            // Assert
            Assert.That(result.IsSuccessful, Is.False);
            Assert.Pass("Weak new password rejected");
        }

        #endregion

        #region Role and Authorization Tests

        [Test]
        public void UserHasRole_CorrectRole_ShouldReturnTrue()
        {
            // Arrange
            var username = "roleuser";
            var password = "TestPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "role@example.com", passwordHash, "Admin");
            var user = _repository.GetUserByUsername(username);

            // Act
            var hasRole = _authService.UserHasRole(user!, "Admin");

            // Assert
            Assert.That(hasRole, Is.True);
            Assert.Pass("User has correct role");
        }

        [Test]
        public void UserHasRole_IncorrectRole_ShouldReturnFalse()
        {
            // Arrange
            var username = "roleuser";
            var password = "TestPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "role@example.com", passwordHash, "User");
            var user = _repository.GetUserByUsername(username);

            // Act
            var hasRole = _authService.UserHasRole(user!, "Admin");

            // Assert
            Assert.That(hasRole, Is.False);
            Assert.Pass("User does not have incorrect role");
        }

        [Test]
        public void IsAdmin_AdminUser_ShouldReturnTrue()
        {
            // Arrange
            var username = "adminuser";
            var password = "AdminPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "admin@example.com", passwordHash, "Admin");
            var user = _repository.GetUserByUsername(username);

            // Act
            var isAdmin = _authService.IsAdmin(user!);

            // Assert
            Assert.That(isAdmin, Is.True);
            Assert.Pass("Admin user identified correctly");
        }

        [Test]
        public void IsAdmin_RegularUser_ShouldReturnFalse()
        {
            // Arrange
            var username = "regularuser";
            var password = "UserPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "user@example.com", passwordHash, "User");
            var user = _repository.GetUserByUsername(username);

            // Act
            var isAdmin = _authService.IsAdmin(user!);

            // Assert
            Assert.That(isAdmin, Is.False);
            Assert.Pass("Regular user is not admin");
        }

        #endregion

        #region Security Tests

        [Test]
        public void PasswordHash_NotStoredAsPlainText_Verification()
        {
            // Arrange
            var username = "secureuser";
            var password = "SecurePass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "secure@example.com", passwordHash);

            // Act
            var user = _repository.GetUserByUsername(username);

            // Assert
            Assert.That(user!.PasswordHash, Is.Not.EqualTo(password));
            Assert.That(user.PasswordHash, Does.StartWith("$2"));
            Assert.Pass("Password is stored as hash, not plain text");
        }

        [Test]
        public void LastLoginTime_UpdatedAfterAuthentication()
        {
            // Arrange
            var username = "loginuser";
            var password = "LoginPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "login@example.com", passwordHash);
            
            var userBefore = _repository.GetUserByUsername(username);
            var lastLoginBefore = userBefore!.LastLoginAt;

            Thread.Sleep(100); // Ensure time difference

            // Act
            _authService.AuthenticateUser(username, password);
            var userAfter = _repository.GetUserByUsername(username);

            // Assert
            Assert.That(userAfter!.LastLoginAt, Is.Not.EqualTo(lastLoginBefore));
            Assert.That(userAfter.LastLoginAt, Is.Not.Null);
            Assert.Pass("Last login time updated after authentication");
        }

        #endregion
    }
}
