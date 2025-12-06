using SafeVault.Models;

namespace SafeVault.Services
{
    /// <summary>
    /// Service for user authentication and authorization
    /// </summary>
    public class AuthenticationService
    {
        private readonly UserRepository _userRepository;
        private readonly PasswordHashingService _passwordHashingService;
        private readonly ILogger<AuthenticationService> _logger;

        public AuthenticationService(
            UserRepository userRepository,
            PasswordHashingService passwordHashingService,
            ILogger<AuthenticationService> logger)
        {
            _userRepository = userRepository;
            _passwordHashingService = passwordHashingService;
            _logger = logger;
        }

        /// <summary>
        /// Authenticates a user with username and password
        /// </summary>
        public AuthenticationResult AuthenticateUser(string username, string password)
        {
            var result = new AuthenticationResult();

            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            {
                result.ErrorMessage = "Username and password are required";
                _logger.LogWarning("Authentication attempt with missing credentials");
                return result;
            }

            // Retrieve user from database
            var user = _userRepository.GetUserByUsername(username);
            
            if (user == null)
            {
                result.ErrorMessage = "Invalid username or password";
                _logger.LogWarning("Authentication failed: User not found - {Username}", username);
                return result;
            }

            // Check if account is active
            if (!user.IsActive)
            {
                result.ErrorMessage = "Account is disabled. Please contact support.";
                _logger.LogWarning("Authentication failed: Inactive account - {Username}", username);
                return result;
            }

            // Verify password
            if (!_passwordHashingService.VerifyPassword(password, user.PasswordHash))
            {
                result.ErrorMessage = "Invalid username or password";
                _logger.LogWarning("Authentication failed: Invalid password - {Username}", username);
                return result;
            }

            // Check if password hash needs upgrade
            if (_passwordHashingService.NeedsUpgrade(user.PasswordHash))
            {
                var newHash = _passwordHashingService.HashPassword(password);
                _userRepository.UpdatePasswordHash(user.UserID, newHash);
                _logger.LogInformation("Password hash upgraded for user {Username}", username);
            }

            // Update last login time
            _userRepository.UpdateLastLogin(user.UserID);

            result.IsAuthenticated = true;
            result.User = user;
            _logger.LogInformation("User authenticated successfully - {Username}", username);

            return result;
        }

        /// <summary>
        /// Registers a new user
        /// </summary>
        public RegistrationResult RegisterUser(string username, string email, string password, string role = "User")
        {
            var result = new RegistrationResult();

            // Validate password strength
            var strengthResult = _passwordHashingService.ValidatePasswordStrength(password);
            if (!strengthResult.IsValid)
            {
                result.Errors.AddRange(strengthResult.Errors);
                return result;
            }

            // Check if username already exists
            var existingUser = _userRepository.GetUserByUsername(username);
            if (existingUser != null)
            {
                result.Errors.Add("Username already exists");
                return result;
            }

            // Check if email already exists
            existingUser = _userRepository.GetUserByEmail(email);
            if (existingUser != null)
            {
                result.Errors.Add("Email already registered");
                return result;
            }

            // Hash password
            var passwordHash = _passwordHashingService.HashPassword(password);

            // Create user
            try
            {
                var userId = _userRepository.InsertUserWithAuth(username, email, passwordHash, role);
                result.IsSuccessful = true;
                result.UserId = userId;
                _logger.LogInformation("User registered successfully - {Username}, Role: {Role}", username, role);
            }
            catch (Exception ex)
            {
                result.Errors.Add("An error occurred during registration");
                _logger.LogError(ex, "Error registering user {Username}", username);
            }

            return result;
        }

        /// <summary>
        /// Changes a user's password
        /// </summary>
        public PasswordChangeResult ChangePassword(int userId, string currentPassword, string newPassword)
        {
            var result = new PasswordChangeResult();

            // Get user
            var user = _userRepository.GetUserById(userId);
            if (user == null)
            {
                result.ErrorMessage = "User not found";
                return result;
            }

            // Verify current password
            if (!_passwordHashingService.VerifyPassword(currentPassword, user.PasswordHash))
            {
                result.ErrorMessage = "Current password is incorrect";
                _logger.LogWarning("Password change failed: Incorrect current password - User {UserId}", userId);
                return result;
            }

            // Validate new password strength
            var strengthResult = _passwordHashingService.ValidatePasswordStrength(newPassword);
            if (!strengthResult.IsValid)
            {
                result.ErrorMessage = string.Join("; ", strengthResult.Errors);
                return result;
            }

            // Ensure new password is different from current
            if (_passwordHashingService.VerifyPassword(newPassword, user.PasswordHash))
            {
                result.ErrorMessage = "New password must be different from current password";
                return result;
            }

            // Hash and update password
            var newHash = _passwordHashingService.HashPassword(newPassword);
            _userRepository.UpdatePasswordHash(userId, newHash);

            result.IsSuccessful = true;
            _logger.LogInformation("Password changed successfully for user {UserId}", userId);

            return result;
        }

        /// <summary>
        /// Checks if a user has a specific role
        /// </summary>
        public bool UserHasRole(User user, string role)
        {
            if (user == null || string.IsNullOrWhiteSpace(role))
            {
                return false;
            }

            return user.Role.Equals(role, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Checks if a user is an admin
        /// </summary>
        public bool IsAdmin(User user)
        {
            return UserHasRole(user, "Admin");
        }
    }

    public class AuthenticationResult
    {
        public bool IsAuthenticated { get; set; }
        public User? User { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
    }

    public class RegistrationResult
    {
        public bool IsSuccessful { get; set; }
        public int UserId { get; set; }
        public List<string> Errors { get; set; } = new();
    }

    public class PasswordChangeResult
    {
        public bool IsSuccessful { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
    }
}
