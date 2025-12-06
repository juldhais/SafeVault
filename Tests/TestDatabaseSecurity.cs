using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class TestDatabaseSecurity
    {
        private UserRepository _repository = null!;
        private string _testDbPath = null!;
        private InputSanitizerService _sanitizer = null!;

        [SetUp]
        public void Setup()
        {
            // Create a temporary database for each test
            _testDbPath = Path.Combine(Path.GetTempPath(), $"test_{Guid.NewGuid()}.db");
            var connectionString = $"Data Source={_testDbPath}";
            _repository = new UserRepository(connectionString);
            _repository.InitializeDatabase();
            _sanitizer = new InputSanitizerService();
        }

        [TearDown]
        public void TearDown()
        {
            // Clean up test database
            if (File.Exists(_testDbPath))
            {
                File.Delete(_testDbPath);
            }
        }

        #region Parameterized Query Tests

        [Test]
        public void InsertUser_ValidData_ShouldSucceed()
        {
            // Arrange
            var username = "testuser";
            var email = "test@example.com";

            // Act
            var userId = _repository.InsertUser(username, email);

            // Assert
            Assert.That(userId, Is.GreaterThan(0));
            var user = _repository.GetUserByUsername(username);
            Assert.That(user, Is.Not.Null);
            Assert.That(user!.Username, Is.EqualTo(username));
            Assert.That(user.Email, Is.EqualTo(email));
            Assert.Pass($"User inserted successfully with ID: {userId}");
        }

        [Test]
        public void GetUserByUsername_ParameterizedQuery_ShouldPreventSQLInjection()
        {
            // Arrange
            _repository.InsertUser("admin", "admin@example.com");
            var maliciousInput = "admin' OR '1'='1";

            // Act
            var user = _repository.GetUserByUsername(maliciousInput);

            // Assert
            // Should return null because no user has that exact username
            // If vulnerable, it would return the admin user
            Assert.That(user, Is.Null);
            Assert.Pass("SQL Injection attack prevented by parameterized query");
        }

        [Test]
        public void GetUserByEmail_SQLInjectionAttempt_ShouldNotReturnData()
        {
            // Arrange
            _repository.InsertUser("user1", "user1@example.com");
            var maliciousInput = "user1@example.com' OR '1'='1";

            // Act
            var user = _repository.GetUserByEmail(maliciousInput);

            // Assert
            Assert.That(user, Is.Null);
            Assert.Pass("SQL Injection prevented in email lookup");
        }

        [Test]
        public void SearchUsers_SQLInjectionWithUnion_ShouldNotExposeData()
        {
            // Arrange
            _repository.InsertUser("user1", "user1@example.com");
            _repository.InsertUser("user2", "user2@example.com");
            var maliciousInput = "user1' UNION SELECT 1,2,3--";

            // Act
            var users = _repository.SearchUsers(maliciousInput);

            // Assert
            // Should return no results because parameterized query treats entire input as literal
            Assert.That(users.Count, Is.EqualTo(0));
            Assert.Pass("UNION-based SQL Injection prevented");
        }

        [Test]
        public void SearchUsers_SQLInjectionWithDrop_ShouldNotExecute()
        {
            // Arrange
            _repository.InsertUser("admin", "admin@example.com");
            var maliciousInput = "'; DROP TABLE Users; --";

            // Act & Assert
            Assert.DoesNotThrow(() => _repository.SearchUsers(maliciousInput));
            
            // Verify table still exists by querying users
            var users = _repository.GetAllUsers();
            Assert.That(users, Is.Not.Null);
            Assert.Pass("DROP TABLE SQL Injection prevented");
        }

        [Test]
        public void SearchUsers_ValidSearchTerm_ShouldReturnMatches()
        {
            // Arrange
            _repository.InsertUser("john_doe", "john@example.com");
            _repository.InsertUser("jane_doe", "jane@example.com");
            _repository.InsertUser("bob_smith", "bob@example.com");

            // Act
            var users = _repository.SearchUsers("doe");

            // Assert
            Assert.That(users.Count, Is.EqualTo(2));
            Assert.That(users.Any(u => u.Username == "john_doe"), Is.True);
            Assert.That(users.Any(u => u.Username == "jane_doe"), Is.True);
            Assert.Pass($"Found {users.Count} matching users");
        }

        [Test]
        public void SearchUsers_SpecialCharactersInSearch_ShouldHandleSafely()
        {
            // Arrange
            _repository.InsertUser("test_user", "test@example.com");
            var searchTerms = new[] { "%", "_", "'", "\"", ";", "--", "/*", "*/" };

            // Act & Assert
            foreach (var term in searchTerms)
            {
                Assert.DoesNotThrow(() => _repository.SearchUsers(term));
            }
            Assert.Pass("Special characters handled safely in search");
        }

        #endregion

        #region Data Integrity Tests

        [Test]
        public void InsertUser_DuplicateUsername_ShouldPreventDuplicates()
        {
            // Arrange
            var username = "testuser";
            var email1 = "test1@example.com";
            var email2 = "test2@example.com";

            // Act
            var userId1 = _repository.InsertUser(username, email1);

            // Assert - Second insert should throw exception due to UNIQUE constraint
            Assert.Throws<Microsoft.Data.Sqlite.SqliteException>(() => 
                _repository.InsertUser(username, email2));
            Assert.Pass("UNIQUE constraint on username prevents duplicates");
        }

        [Test]
        public void GetAllUsers_MultipleUsers_ShouldReturnAll()
        {
            // Arrange
            _repository.InsertUser("user1", "user1@example.com");
            _repository.InsertUser("user2", "user2@example.com");
            _repository.InsertUser("user3", "user3@example.com");

            // Act
            var users = _repository.GetAllUsers();

            // Assert
            Assert.That(users.Count, Is.EqualTo(3));
            Assert.Pass($"Retrieved all {users.Count} users");
        }

        #endregion

        #region Integration Tests with Sanitizer

        [Test]
        public void InsertUser_WithValidation_MaliciousInput_ShouldBeRejected()
        {
            // Arrange
            var maliciousUsername = "admin'; DROP TABLE Users; --";
            var maliciousEmail = "test@example.com' OR '1'='1";

            // Act
            var usernameValidation = _sanitizer.ValidateUsername(maliciousUsername);
            var emailValidation = _sanitizer.ValidateEmail(maliciousEmail);

            // Assert
            Assert.That(usernameValidation.IsValid, Is.False);
            Assert.That(emailValidation.IsValid, Is.False);
            Assert.Pass("Malicious input rejected by validation layer");
        }

        [Test]
        public void InsertUser_SanitizedInput_ShouldStoreCleanData()
        {
            // Arrange
            var inputWithHtml = "<script>alert('xss')</script>user123";
            var sanitizedUsername = _sanitizer.SanitizeInput(inputWithHtml);

            // Act
            var userId = _repository.InsertUser(sanitizedUsername, "user@example.com");
            var user = _repository.GetUserByUsername(sanitizedUsername);

            // Assert
            Assert.That(user, Is.Not.Null);
            Assert.That(user!.Username, Does.Not.Contain("<script>"));
            Assert.Pass($"Sanitized username stored: {user.Username}");
        }

        [Test]
        public void SearchUsers_AfterValidation_MaliciousInput_ShouldBeBlocked()
        {
            // Arrange
            _repository.InsertUser("admin", "admin@example.com");
            var maliciousSearch = "' OR '1'='1";

            // Act
            var containsInjection = _sanitizer.ContainsSqlInjectionPattern(maliciousSearch);

            // Assert
            Assert.That(containsInjection, Is.True);
            // In production, this would prevent the search from executing
            Assert.Pass("Malicious search term detected before database query");
        }

        #endregion

        #region Stress Tests

        [Test]
        public void InsertUser_LargeNumberOfUsers_ShouldPerformWell()
        {
            // Arrange
            var userCount = 1000;
            var startTime = DateTime.Now;

            // Act
            for (int i = 0; i < userCount; i++)
            {
                _repository.InsertUser($"user{i}", $"user{i}@example.com");
            }
            var endTime = DateTime.Now;
            var duration = endTime - startTime;

            // Assert
            var allUsers = _repository.GetAllUsers();
            Assert.That(allUsers.Count, Is.EqualTo(userCount));
            Assert.Pass($"Inserted {userCount} users in {duration.TotalMilliseconds}ms");
        }

        #endregion

        #region Edge Cases

        [Test]
        public void GetUserByUsername_NonExistentUser_ShouldReturnNull()
        {
            // Arrange
            var username = "nonexistent";

            // Act
            var user = _repository.GetUserByUsername(username);

            // Assert
            Assert.That(user, Is.Null);
            Assert.Pass("Non-existent user correctly returns null");
        }

        [Test]
        public void SearchUsers_EmptyDatabase_ShouldReturnEmptyList()
        {
            // Act
            var users = _repository.SearchUsers("test");

            // Assert
            Assert.That(users, Is.Empty);
            Assert.Pass("Search on empty database returns empty list");
        }

        [Test]
        public void InsertUser_SpecialCharactersInData_ShouldHandleCorrectly()
        {
            // Arrange
            var username = "user_with-hyphen";
            var email = "test+tag@example.com";

            // Act
            var userId = _repository.InsertUser(username, email);
            var user = _repository.GetUserByUsername(username);

            // Assert
            Assert.That(user, Is.Not.Null);
            Assert.That(user!.Username, Is.EqualTo(username));
            Assert.That(user.Email, Is.EqualTo(email));
            Assert.Pass("Special characters in valid data handled correctly");
        }

        #endregion
    }
}
