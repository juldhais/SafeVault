using Microsoft.Data.Sqlite;
using SafeVault.Models;

namespace SafeVault.Services
{
    /// <summary>
    /// Repository for secure database operations using parameterized queries
    /// </summary>
    public class UserRepository
    {
        private readonly string _connectionString;

        public UserRepository(string connectionString)
        {
            _connectionString = connectionString;
        }

        /// <summary>
        /// Initializes the database with the Users table
        /// </summary>
        public void InitializeDatabase()
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            var createTableCommand = connection.CreateCommand();
            createTableCommand.CommandText = @"
                CREATE TABLE IF NOT EXISTS Users (
                    UserID INTEGER PRIMARY KEY AUTOINCREMENT,
                    Username TEXT NOT NULL UNIQUE,
                    Email TEXT NOT NULL UNIQUE,
                    PasswordHash TEXT NOT NULL DEFAULT '',
                    Role TEXT NOT NULL DEFAULT 'User',
                    CreatedAt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    LastLoginAt TEXT,
                    IsActive INTEGER NOT NULL DEFAULT 1
                )";
            createTableCommand.ExecuteNonQuery();
            
            connection.Close();
            SqliteConnection.ClearAllPools();
        }

        /// <summary>
        /// Inserts a new user with authentication fields using parameterized query
        /// </summary>
        public int InsertUserWithAuth(string username, string email, string passwordHash, string role = "User")
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                INSERT INTO Users (Username, Email, PasswordHash, Role, CreatedAt, IsActive) 
                VALUES (@username, @email, @passwordHash, @role, @createdAt, 1);
                SELECT last_insert_rowid();";

            command.Parameters.AddWithValue("@username", username);
            command.Parameters.AddWithValue("@email", email);
            command.Parameters.AddWithValue("@passwordHash", passwordHash);
            command.Parameters.AddWithValue("@role", role);
            command.Parameters.AddWithValue("@createdAt", DateTime.UtcNow.ToString("o"));

            var result = command.ExecuteScalar();
            
            connection.Close();
            SqliteConnection.ClearAllPools();
            
            return Convert.ToInt32(result);
        }

        /// <summary>
        /// Inserts a new user using parameterized query to prevent SQL injection (legacy method for backward compatibility)
        /// </summary>
        public int InsertUser(string username, string email)
        {
            return InsertUserWithAuth(username, email, "", "User");
        }

        /// <summary>
        /// Retrieves a user by ID
        /// </summary>
        public User? GetUserById(int userId)
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                SELECT UserID, Username, Email, PasswordHash, Role, CreatedAt, LastLoginAt, IsActive 
                FROM Users 
                WHERE UserID = @userId";

            command.Parameters.AddWithValue("@userId", userId);

            using var reader = command.ExecuteReader();
            User? user = null;
            if (reader.Read())
            {
                user = MapUserFromReader(reader);
            }
            
            reader.Close();
            connection.Close();
            SqliteConnection.ClearAllPools();

            return user;
        }

        /// <summary>
        /// Retrieves a user by username using parameterized query
        /// </summary>
        public User? GetUserByUsername(string username)
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                SELECT UserID, Username, Email, PasswordHash, Role, CreatedAt, LastLoginAt, IsActive 
                FROM Users 
                WHERE Username = @username";

            command.Parameters.AddWithValue("@username", username);

            using var reader = command.ExecuteReader();
            User? user = null;
            if (reader.Read())
            {
                user = MapUserFromReader(reader);
            }
            
            reader.Close();
            connection.Close();
            SqliteConnection.ClearAllPools();

            return user;
        }

        /// <summary>
        /// Retrieves a user by email using parameterized query
        /// </summary>
        public User? GetUserByEmail(string email)
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                SELECT UserID, Username, Email, PasswordHash, Role, CreatedAt, LastLoginAt, IsActive 
                FROM Users 
                WHERE Email = @email";

            command.Parameters.AddWithValue("@email", email);

            using var reader = command.ExecuteReader();
            User? user = null;
            if (reader.Read())
            {
                user = MapUserFromReader(reader);
            }
            
            reader.Close();
            connection.Close();
            SqliteConnection.ClearAllPools();

            return user;
        }

        /// <summary>
        /// Updates a user's password hash
        /// </summary>
        public void UpdatePasswordHash(int userId, string passwordHash)
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                UPDATE Users 
                SET PasswordHash = @passwordHash 
                WHERE UserID = @userId";

            command.Parameters.AddWithValue("@passwordHash", passwordHash);
            command.Parameters.AddWithValue("@userId", userId);

            command.ExecuteNonQuery();
            
            connection.Close();
            SqliteConnection.ClearAllPools();
        }

        /// <summary>
        /// Updates a user's last login time
        /// </summary>
        public void UpdateLastLogin(int userId)
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                UPDATE Users 
                SET LastLoginAt = @lastLoginAt 
                WHERE UserID = @userId";

            command.Parameters.AddWithValue("@lastLoginAt", DateTime.UtcNow.ToString("o"));
            command.Parameters.AddWithValue("@userId", userId);

            command.ExecuteNonQuery();
            
            connection.Close();
            SqliteConnection.ClearAllPools();
        }

        /// <summary>
        /// Updates a user's active status
        /// </summary>
        public void UpdateUserStatus(int userId, bool isActive)
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                UPDATE Users 
                SET IsActive = @isActive 
                WHERE UserID = @userId";

            command.Parameters.AddWithValue("@isActive", isActive ? 1 : 0);
            command.Parameters.AddWithValue("@userId", userId);

            command.ExecuteNonQuery();
            
            connection.Close();
            SqliteConnection.ClearAllPools();
        }

        /// <summary>
        /// Updates a user's role
        /// </summary>
        public void UpdateUserRole(int userId, string role)
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                UPDATE Users 
                SET Role = @role 
                WHERE UserID = @userId";

            command.Parameters.AddWithValue("@role", role);
            command.Parameters.AddWithValue("@userId", userId);

            command.ExecuteNonQuery();
            
            connection.Close();
            SqliteConnection.ClearAllPools();
        }

        /// <summary>
        /// Searches for users by username pattern using parameterized query
        /// </summary>
        public List<User> SearchUsers(string searchTerm)
        {
            var users = new List<User>();

            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            
            command.CommandText = @"
                SELECT UserID, Username, Email, PasswordHash, Role, CreatedAt, LastLoginAt, IsActive 
                FROM Users 
                WHERE Username LIKE @searchTerm OR Email LIKE @searchTerm";

            command.Parameters.AddWithValue("@searchTerm", $"%{searchTerm}%");

            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                users.Add(MapUserFromReader(reader));
            }
            
            reader.Close();
            connection.Close();
            SqliteConnection.ClearAllPools();

            return users;
        }

        /// <summary>
        /// Gets all users from the database
        /// </summary>
        public List<User> GetAllUsers()
        {
            var users = new List<User>();

            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            command.CommandText = "SELECT UserID, Username, Email, PasswordHash, Role, CreatedAt, LastLoginAt, IsActive FROM Users";

            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                users.Add(MapUserFromReader(reader));
            }
            
            reader.Close();
            connection.Close();
            SqliteConnection.ClearAllPools();

            return users;
        }

        /// <summary>
        /// Gets all users with a specific role
        /// </summary>
        public List<User> GetUsersByRole(string role)
        {
            var users = new List<User>();

            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            command.CommandText = @"
                SELECT UserID, Username, Email, PasswordHash, Role, CreatedAt, LastLoginAt, IsActive 
                FROM Users 
                WHERE Role = @role";

            command.Parameters.AddWithValue("@role", role);

            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                users.Add(MapUserFromReader(reader));
            }
            
            reader.Close();
            connection.Close();
            SqliteConnection.ClearAllPools();

            return users;
        }

        /// <summary>
        /// Deletes all users from the database
        /// </summary>
        public void DeleteAllUsers()
        {
            using var connection = new SqliteConnection(_connectionString);
            connection.Open();

            using var command = connection.CreateCommand();
            command.CommandText = "DELETE FROM Users";
            command.ExecuteNonQuery();
            
            connection.Close();
            SqliteConnection.ClearAllPools();
        }

        /// <summary>
        /// Maps database reader to User object
        /// </summary>
        private User MapUserFromReader(SqliteDataReader reader)
        {
            var user = new User
            {
                UserID = reader.GetInt32(0),
                Username = reader.GetString(1),
                Email = reader.GetString(2),
                PasswordHash = reader.IsDBNull(3) ? "" : reader.GetString(3),
                Role = reader.IsDBNull(4) ? "User" : reader.GetString(4),
                IsActive = reader.IsDBNull(7) ? true : reader.GetInt32(7) == 1
            };

            if (!reader.IsDBNull(5))
            {
                DateTime.TryParse(reader.GetString(5), out var createdAt);
                user.CreatedAt = createdAt;
            }

            if (!reader.IsDBNull(6))
            {
                DateTime.TryParse(reader.GetString(6), out var lastLoginAt);
                user.LastLoginAt = lastLoginAt;
            }

            return user;
        }
    }
}
