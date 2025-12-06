using NUnit.Framework;
using SafeVault.Services;
using Microsoft.Extensions.Logging;
using Moq;

namespace SafeVault.Tests
{
    [TestFixture]
    public class TestAuthorization
    {
        private UserRepository _repository = null!;
        private PasswordHashingService _passwordHashingService = null!;
        private AuthenticationService _authService = null!;
        private string _testDbPath = null!;
        private Mock<ILogger<AuthenticationService>> _mockLogger = null!;

        [SetUp]
        public void Setup()
        {
            _testDbPath = Path.Combine(Path.GetTempPath(), $"test_authz_{Guid.NewGuid()}.db");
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

        #region Role Assignment Tests

        [Test]
        public void CreateUser_DefaultRole_ShouldBeUser()
        {
            // Arrange & Act
            var result = _authService.RegisterUser("testuser", "test@example.com", "TestPass123!");

            // Assert
            Assert.That(result.IsSuccessful, Is.True);
            var user = _repository.GetUserByUsername("testuser");
            Assert.That(user!.Role, Is.EqualTo("User"));
            Assert.Pass("Default role is 'User'");
        }

        [Test]
        public void CreateUser_AdminRole_ShouldBeAdmin()
        {
            // Arrange & Act
            var result = _authService.RegisterUser("adminuser", "admin@example.com", "AdminPass123!", "Admin");

            // Assert
            Assert.That(result.IsSuccessful, Is.True);
            var user = _repository.GetUserByUsername("adminuser");
            Assert.That(user!.Role, Is.EqualTo("Admin"));
            Assert.Pass("Admin role assigned successfully");
        }

        [Test]
        public void UpdateUserRole_FromUserToAdmin_ShouldSucceed()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("TestPass123!");
            var userId = _repository.InsertUserWithAuth("testuser", "test@example.com", passwordHash, "User");

            // Act
            _repository.UpdateUserRole(userId, "Admin");
            var user = _repository.GetUserById(userId);

            // Assert
            Assert.That(user!.Role, Is.EqualTo("Admin"));
            Assert.Pass("User role updated to Admin");
        }

        [Test]
        public void UpdateUserRole_FromAdminToUser_ShouldSucceed()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("AdminPass123!");
            var userId = _repository.InsertUserWithAuth("adminuser", "admin@example.com", passwordHash, "Admin");

            // Act
            _repository.UpdateUserRole(userId, "User");
            var user = _repository.GetUserById(userId);

            // Assert
            Assert.That(user!.Role, Is.EqualTo("User"));
            Assert.Pass("Admin role downgraded to User");
        }

        #endregion

        #region Access Control Tests

        [Test]
        public void GetUsersByRole_AdminOnly_ShouldReturnOnlyAdmins()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("TestPass123!");
            _repository.InsertUserWithAuth("admin1", "admin1@example.com", passwordHash, "Admin");
            _repository.InsertUserWithAuth("admin2", "admin2@example.com", passwordHash, "Admin");
            _repository.InsertUserWithAuth("user1", "user1@example.com", passwordHash, "User");
            _repository.InsertUserWithAuth("user2", "user2@example.com", passwordHash, "User");

            // Act
            var admins = _repository.GetUsersByRole("Admin");

            // Assert
            Assert.That(admins.Count, Is.EqualTo(2));
            Assert.That(admins.All(u => u.Role == "Admin"), Is.True);
            Assert.Pass($"Retrieved {admins.Count} admin users");
        }

        [Test]
        public void GetUsersByRole_UserOnly_ShouldReturnOnlyUsers()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("TestPass123!");
            _repository.InsertUserWithAuth("admin1", "admin1@example.com", passwordHash, "Admin");
            _repository.InsertUserWithAuth("user1", "user1@example.com", passwordHash, "User");
            _repository.InsertUserWithAuth("user2", "user2@example.com", passwordHash, "User");
            _repository.InsertUserWithAuth("user3", "user3@example.com", passwordHash, "User");

            // Act
            var users = _repository.GetUsersByRole("User");

            // Assert
            Assert.That(users.Count, Is.EqualTo(3));
            Assert.That(users.All(u => u.Role == "User"), Is.True);
            Assert.Pass($"Retrieved {users.Count} regular users");
        }

        #endregion

        #region User Status Tests

        [Test]
        public void UpdateUserStatus_DeactivateUser_ShouldPreventLogin()
        {
            // Arrange
            var username = "testuser";
            var password = "TestPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            var userId = _repository.InsertUserWithAuth(username, "test@example.com", passwordHash);

            // Deactivate user
            _repository.UpdateUserStatus(userId, false);

            // Act
            var result = _authService.AuthenticateUser(username, password);

            // Assert
            Assert.That(result.IsAuthenticated, Is.False);
            Assert.That(result.ErrorMessage, Does.Contain("disabled"));
            Assert.Pass("Deactivated user cannot log in");
        }

        [Test]
        public void UpdateUserStatus_ReactivateUser_ShouldAllowLogin()
        {
            // Arrange
            var username = "testuser";
            var password = "TestPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            var userId = _repository.InsertUserWithAuth(username, "test@example.com", passwordHash);

            // Deactivate then reactivate
            _repository.UpdateUserStatus(userId, false);
            _repository.UpdateUserStatus(userId, true);

            // Act
            var result = _authService.AuthenticateUser(username, password);

            // Assert
            Assert.That(result.IsAuthenticated, Is.True);
            Assert.Pass("Reactivated user can log in");
        }

        [Test]
        public void CreateUser_DefaultStatus_ShouldBeActive()
        {
            // Arrange & Act
            var passwordHash = _passwordHashingService.HashPassword("TestPass123!");
            var userId = _repository.InsertUserWithAuth("testuser", "test@example.com", passwordHash);
            var user = _repository.GetUserById(userId);

            // Assert
            Assert.That(user!.IsActive, Is.True);
            Assert.Pass("New users are active by default");
        }

        #endregion

        #region Unauthorized Access Simulation Tests

        [Test]
        public void RegularUser_AccessingAdminFunction_ShouldBeDenied()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("UserPass123!");
            _repository.InsertUserWithAuth("regularuser", "user@example.com", passwordHash, "User");
            var user = _repository.GetUserByUsername("regularuser");

            // Act
            var isAdmin = _authService.IsAdmin(user!);

            // Assert
            Assert.That(isAdmin, Is.False);
            Assert.Pass("Regular user cannot access admin functions");
        }

        [Test]
        public void AdminUser_AccessingAdminFunction_ShouldBeAllowed()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("AdminPass123!");
            _repository.InsertUserWithAuth("adminuser", "admin@example.com", passwordHash, "Admin");
            var user = _repository.GetUserByUsername("adminuser");

            // Act
            var isAdmin = _authService.IsAdmin(user!);

            // Assert
            Assert.That(isAdmin, Is.True);
            Assert.Pass("Admin user can access admin functions");
        }

        [Test]
        public void CheckRole_CaseInsensitive_ShouldWork()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("AdminPass123!");
            _repository.InsertUserWithAuth("adminuser", "admin@example.com", passwordHash, "Admin");
            var user = _repository.GetUserByUsername("adminuser");

            // Act
            var hasRoleLower = _authService.UserHasRole(user!, "admin");
            var hasRoleUpper = _authService.UserHasRole(user!, "ADMIN");
            var hasRoleMixed = _authService.UserHasRole(user!, "AdMiN");

            // Assert
            Assert.That(hasRoleLower, Is.True);
            Assert.That(hasRoleUpper, Is.True);
            Assert.That(hasRoleMixed, Is.True);
            Assert.Pass("Role check is case-insensitive");
        }

        #endregion

        #region Multiple Roles Scenario Tests

        [Test]
        public void MultipleAdmins_AllCanAuthenticate()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("AdminPass123!");
            _repository.InsertUserWithAuth("admin1", "admin1@example.com", passwordHash, "Admin");
            _repository.InsertUserWithAuth("admin2", "admin2@example.com", passwordHash, "Admin");
            _repository.InsertUserWithAuth("admin3", "admin3@example.com", passwordHash, "Admin");

            // Act
            var result1 = _authService.AuthenticateUser("admin1", "AdminPass123!");
            var result2 = _authService.AuthenticateUser("admin2", "AdminPass123!");
            var result3 = _authService.AuthenticateUser("admin3", "AdminPass123!");

            // Assert
            Assert.That(result1.IsAuthenticated, Is.True);
            Assert.That(result2.IsAuthenticated, Is.True);
            Assert.That(result3.IsAuthenticated, Is.True);
            Assert.Pass("Multiple admins can authenticate");
        }

        [Test]
        public void MixedUsers_CorrectRoleAssignment()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("TestPass123!");
            _repository.InsertUserWithAuth("admin1", "admin1@example.com", passwordHash, "Admin");
            _repository.InsertUserWithAuth("user1", "user1@example.com", passwordHash, "User");
            _repository.InsertUserWithAuth("admin2", "admin2@example.com", passwordHash, "Admin");
            _repository.InsertUserWithAuth("user2", "user2@example.com", passwordHash, "User");

            // Act
            var allUsers = _repository.GetAllUsers();
            var admins = allUsers.Where(u => u.Role == "Admin").ToList();
            var users = allUsers.Where(u => u.Role == "User").ToList();

            // Assert
            Assert.That(admins.Count, Is.EqualTo(2));
            Assert.That(users.Count, Is.EqualTo(2));
            Assert.Pass($"Correctly separated {admins.Count} admins and {users.Count} users");
        }

        #endregion

        #region Security Boundary Tests

        [Test]
        public void DeactivatedAdmin_CannotLogin_EvenWithCorrectPassword()
        {
            // Arrange
            var username = "admin";
            var password = "AdminPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            var userId = _repository.InsertUserWithAuth(username, "admin@example.com", passwordHash, "Admin");
            _repository.UpdateUserStatus(userId, false);

            // Act
            var result = _authService.AuthenticateUser(username, password);

            // Assert
            Assert.That(result.IsAuthenticated, Is.False);
            Assert.Pass("Even admins cannot login when deactivated");
        }

        [Test]
        public void RoleChange_DoesNotAffectPassword()
        {
            // Arrange
            var username = "testuser";
            var password = "TestPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            var userId = _repository.InsertUserWithAuth(username, "test@example.com", passwordHash, "User");

            // Act - Change role to Admin
            _repository.UpdateUserRole(userId, "Admin");

            // Verify password still works
            var result = _authService.AuthenticateUser(username, password);

            // Assert
            Assert.That(result.IsAuthenticated, Is.True);
            Assert.That(result.User!.Role, Is.EqualTo("Admin"));
            Assert.Pass("Role change does not affect password");
        }

        [Test]
        public void PasswordChange_DoesNotAffectRole()
        {
            // Arrange
            var username = "admin";
            var oldPassword = "OldPass123!";
            var newPassword = "NewPass456!@#";
            var passwordHash = _passwordHashingService.HashPassword(oldPassword);
            var userId = _repository.InsertUserWithAuth(username, "admin@example.com", passwordHash, "Admin");

            // Act - Change password
            _authService.ChangePassword(userId, oldPassword, newPassword);

            // Verify role is still Admin
            var user = _repository.GetUserById(userId);

            // Assert
            Assert.That(user!.Role, Is.EqualTo("Admin"));
            Assert.Pass("Password change does not affect role");
        }

        #endregion

        #region Edge Cases

        [Test]
        public void GetUsersByRole_NonExistentRole_ShouldReturnEmpty()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("TestPass123!");
            _repository.InsertUserWithAuth("user1", "user1@example.com", passwordHash, "User");

            // Act
            var users = _repository.GetUsersByRole("SuperAdmin");

            // Assert
            Assert.That(users, Is.Empty);
            Assert.Pass("Non-existent role returns empty list");
        }

        [Test]
        public void UserHasRole_NullUser_ShouldReturnFalse()
        {
            // Act
            var hasRole = _authService.UserHasRole(null!, "Admin");

            // Assert
            Assert.That(hasRole, Is.False);
            Assert.Pass("Null user returns false for role check");
        }

        [Test]
        public void UserHasRole_EmptyRole_ShouldReturnFalse()
        {
            // Arrange
            var passwordHash = _passwordHashingService.HashPassword("TestPass123!");
            _repository.InsertUserWithAuth("testuser", "test@example.com", passwordHash, "User");
            var user = _repository.GetUserByUsername("testuser");

            // Act
            var hasRole = _authService.UserHasRole(user!, "");

            // Assert
            Assert.That(hasRole, Is.False);
            Assert.Pass("Empty role string returns false");
        }

        #endregion

        #region Audit and Tracking Tests

        [Test]
        public void CreateUser_ShouldSetCreatedAtTimestamp()
        {
            // Arrange
            var beforeCreate = DateTime.UtcNow.AddMinutes(-1);
            
            // Act
            var passwordHash = _passwordHashingService.HashPassword("TestPass123!");
            var userId = _repository.InsertUserWithAuth("testuser", "test@example.com", passwordHash);
            var afterCreate = DateTime.UtcNow.AddMinutes(1);
            
            var user = _repository.GetUserById(userId);

            // Assert
            Assert.That(user!.CreatedAt, Is.GreaterThan(beforeCreate));
            Assert.That(user.CreatedAt, Is.LessThan(afterCreate));
            Assert.Pass($"CreatedAt timestamp set correctly: {user.CreatedAt}");
        }

        [Test]
        public void AuthenticateUser_ShouldUpdateLastLoginTime()
        {
            // Arrange
            var username = "testuser";
            var password = "TestPass123!";
            var passwordHash = _passwordHashingService.HashPassword(password);
            _repository.InsertUserWithAuth(username, "test@example.com", passwordHash);

            var beforeLogin = DateTime.UtcNow.AddMinutes(-1);
            
            // Act
            _authService.AuthenticateUser(username, password);
            var afterLogin = DateTime.UtcNow.AddMinutes(1);
            
            var user = _repository.GetUserByUsername(username);

            // Assert
            Assert.That(user!.LastLoginAt, Is.Not.Null);
            Assert.That(user.LastLoginAt!.Value, Is.GreaterThan(beforeLogin));
            Assert.That(user.LastLoginAt.Value, Is.LessThan(afterLogin));
            Assert.Pass($"LastLoginAt updated: {user.LastLoginAt}");
        }

        #endregion
    }
}
