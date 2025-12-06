# SafeVault - Secure Web Application

SafeVault is a comprehensive secure web application demonstrating industry best practices for preventing common web vulnerabilities including SQL Injection, Cross-Site Scripting (XSS) attacks, and implementing robust authentication and authorization.

## Security Features

### 1. Input Validation and Sanitization

**Location:** `Services/InputSanitizerService.cs`

The application implements comprehensive input validation:

- **Pattern Detection**: Identifies malicious patterns including SQL injection attempts, XSS scripts, and dangerous HTML elements
- **Regex Validation**: Ensures usernames contain only safe characters (letters, numbers, hyphens, underscores)
- **Email Validation**: Validates email format and checks for injection attempts
- **HTML Encoding**: Automatically encodes output to prevent XSS attacks

**Example Usage:**
```csharp
var sanitizer = new InputSanitizerService();
var usernameValidation = sanitizer.ValidateUsername(userInput);
if (usernameValidation.IsValid)
{
    var cleanUsername = usernameValidation.SanitizedValue;
}
```

### 2. SQL Injection Prevention

**Location:** `Services/UserRepository.cs`

All database queries use **parameterized statements** to prevent SQL injection:

```csharp
// SECURE: Parameterized query
command.CommandText = "SELECT * FROM Users WHERE Username = @username";
command.Parameters.AddWithValue("@username", username);
```

**Why Parameterized Queries Work:**
- User input is never concatenated into SQL strings
- Parameters are type-checked and escaped by the database driver
- Malicious input like `admin' OR '1'='1` is treated as a literal string
- **UNIQUE constraints** on username and email prevent duplicates

### 3. Authentication & Password Security

**Location:** `Services/PasswordHashingService.cs`, `Services/AuthenticationService.cs`

Robust authentication system with industry-standard security:

- **BCrypt Password Hashing**: Uses BCrypt with work factor 12 for secure password storage
- **Password Strength Validation**: Enforces strong passwords (8+ chars, uppercase, lowercase, digit, special character)
- **Common Password Detection**: Rejects commonly used passwords
- **Password Hash Upgrades**: Automatically upgrades older hashes when work factor increases
- **Account Status**: Support for active/inactive accounts
- **Last Login Tracking**: Records last login timestamps

**Example - Password Hashing:**
```csharp
var passwordHashingService = new PasswordHashingService();

// Hash password (automatically generates salt)
var hash = passwordHashingService.HashPassword("SecurePass123");

// Verify password
bool isValid = passwordHashingService.VerifyPassword("SecurePass123", hash);
```

**Example - User Authentication:**
```csharp
var authService = new AuthenticationService(repository, passwordHashingService, logger);

// Authenticate user
var result = authService.AuthenticateUser(username, password);
if (result.IsAuthenticated)
{
    // Login successful
    var user = result.User;
    Console.WriteLine($"Welcome {user.Username}! Role: {user.Role}");
}
```

### 4. Authorization & Role-Based Access Control

**Location:** `Attributes/RequireRoleAttribute.cs`, `Controllers/AdminController.cs`

Role-based access control system:

- **Role Assignment**: Users can be assigned roles (Admin, User)
- **Attribute-Based Authorization**: `[RequireRole]` and `[RequireAdmin]` attributes
- **Role-Based Access**: Admin dashboard and management features restricted to admins
- **Session Management**: Cookie-based authentication with configurable expiration

**Example - Protecting Admin Routes:**
```csharp
[RequireAdmin]
public class AdminController : Controller
{
    public IActionResult Dashboard()
    {
        // Only admins can access this
        return View();
    }
}
```

**Example - Checking User Roles:**
```csharp
// Check if user has specific role
bool isAdmin = authService.IsAdmin(user);
bool hasRole = authService.UserHasRole(user, "Admin");
```

### 5. Multi-Layer Security

The application implements defense in depth:

1. **Client-Side Validation**: HTML5 form validation and data annotations
2. **Model Validation**: ASP.NET Core ModelState validation with strong password requirements
3. **Custom Validation**: InputSanitizerService for additional security checks
4. **Database Layer**: Parameterized queries + UNIQUE constraints
5. **Authentication**: BCrypt password hashing, account status checks
6. **Authorization**: Role-based access control with attributes
7. **Session Security**: HttpOnly, Secure, SameSite cookies

## Testing

### Running Tests

```bash
cd Tests
dotnet test
```

### Test Coverage - 94 Tests Total ?

**Input Validation Tests** (`Tests/TestInputValidation.cs`) - 24 tests:
- ? XSS script tag injection
- ? JavaScript protocol attacks
- ? Event handler injection
- ? IFrame injection
- ? Eval function detection
- ? SQL injection pattern detection
- ? Username validation (length, characters, SQL injection)
- ? Email validation (format, SQL injection, length)

**Database Security Tests** (`Tests/TestDatabaseSecurity.cs`) - 14 tests:
- ? SQL injection with OR tautology
- ? UNION-based attacks
- ? DROP TABLE attempts
- ? Stored procedure execution
- ? Search functionality security
- ? Parameterized query effectiveness
- ? UNIQUE constraint enforcement

**Authentication Tests** (`Tests/TestAuthentication.cs`) - 34 tests:
- ? Password hashing (BCrypt, unique salts)
- ? Password verification (correct, incorrect, null, empty)
- ? Password strength validation (length, uppercase, lowercase, digits, special chars, common passwords)
- ? User authentication (valid credentials, invalid password, non-existent user, inactive account, SQL injection attempts)
- ? User registration (duplicate username/email detection, weak password rejection, role assignment)
- ? Password change (current password verification, new password validation, same password rejection)
- ? Role checking (correct role, incorrect role, admin identification)
- ? Security verification (password not stored as plain text, last login tracking)

**Authorization Tests** (`Tests/TestAuthorization.cs`) - 22 tests:
- ? Role assignment (default role, admin role, role updates)
- ? Access control (role-based user retrieval, filtering by role)
- ? User status management (deactivation prevents login, reactivation allows login)
- ? Unauthorized access prevention (regular users vs admin functions)
- ? Case-insensitive role checking
- ? Multiple users with different roles
- ? Security boundaries (deactivated admins, role changes don't affect passwords)
- ? Edge cases (null users, empty roles, non-existent roles)
- ? Audit tracking (CreatedAt, LastLoginAt timestamps)

## Project Structure

```
SafeVault/
??? Controllers/
?   ??? HomeController.cs          # Main controller
?   ??? UserController.cs          # User registration & management
?   ??? AuthController.cs          # Authentication (Login, Register, Logout, Password Change)
?   ??? AdminController.cs         # Admin dashboard (role-restricted)
??? Models/
?   ??? User.cs                    # User entity with auth fields
?   ??? UserRegistrationModel.cs   # Form model with validation
?   ??? AuthenticationModels.cs    # Login, Register, ChangePassword models
?   ??? ErrorViewModel.cs          # Error handling
??? Services/
?   ??? InputSanitizerService.cs   # Input validation & sanitization
?   ??? UserRepository.cs          # Secure database operations
?   ??? PasswordHashingService.cs  # BCrypt password hashing
?   ??? AuthenticationService.cs   # User authentication & authorization
??? Attributes/
?   ??? RequireRoleAttribute.cs    # Role-based authorization attributes
??? Views/
?   ??? Auth/
?   ?   ??? Login.cshtml           # Login form
?   ?   ??? Register.cshtml        # Registration form
?   ?   ??? ChangePassword.cshtml  # Password change form
?   ?   ??? AccessDenied.cshtml    # Access denied page
?   ??? Admin/
?   ?   ??? Dashboard.cshtml       # Admin dashboard
?   ?   ??? ManageUsers.cshtml     # User management
?   ??? User/
?   ?   ??? Register.cshtml        # Legacy user registration
?   ?   ??? Success.cshtml         # Registration success
?   ?   ??? List.cshtml            # User listing
?   ?   ??? Search.cshtml          # User search results
?   ??? Home/
?       ??? Index.cshtml           # Landing page
??? Tests/
    ??? TestInputValidation.cs     # XSS & input validation tests (24 tests)
    ??? TestDatabaseSecurity.cs    # SQL injection tests (14 tests)
    ??? TestAuthentication.cs      # Authentication tests (34 tests)
    ??? TestAuthorization.cs       # Authorization tests (22 tests)
```

## Running the Application

1. **Restore dependencies:**
   ```bash
   dotnet restore
   ```

2. **Build the project:**
   ```bash
   dotnet build
   ```

3. **Run the application:**
   ```bash
   dotnet run
   ```

4. **Navigate to:** `https://localhost:5001`

5. **Default Admin Account:**
   - Username: `admin`
   - Password: `Admin123!@#`
   - ?? **IMPORTANT**: Change this password immediately after first login!

## Key Endpoints

### Public Endpoints
- `/` - Home page
- `/Auth/Login` - User login
- `/Auth/Register` - User registration
- `/User/List` - View all registered users
- `/User/Search?searchTerm=xyz` - Search users

### Authenticated Endpoints
- `/Auth/ChangePassword` - Change password (requires login)
- `/Auth/Logout` - Logout

### Admin-Only Endpoints
- `/Admin/Dashboard` - Admin dashboard (requires Admin role)
- `/Admin/ManageUsers` - User management (requires Admin role)

## Security Demonstrations

### 1. XSS Prevention Example

**Malicious Input:**
```html
<script>alert('XSS')</script>
```

**Result:** Sanitized and HTML-encoded, script tags removed

### 2. SQL Injection Prevention Example

**Malicious Input:**
```sql
admin' OR '1'='1
```

**Result:** Treated as literal string, query returns no results

### 3. Authentication Security Example

**Weak Password Attempt:**
```
Password: weak123
```

**Result:** Rejected - must contain uppercase, lowercase, digit, and special character

**Password Storage:**
- Plain text: `MyPassword123!` ? NEVER STORED
- Stored hash: `$2a$12$KIXxH8vtF4...` ? BCrypt with salt

### 4. Authorization Example

**Regular User Attempting Admin Access:**
```
GET /Admin/Dashboard
```

**Result:** Redirected to `/Auth/AccessDenied`

## Technologies Used

- **.NET 10.0**: Latest .NET framework
- **ASP.NET Core MVC**: Web framework
- **SQLite**: Lightweight database with UNIQUE constraints
- **Microsoft.Data.Sqlite**: Database driver with parameterized query support
- **BCrypt.Net-Next**: Industry-standard password hashing
- **Cookie Authentication**: Secure session management
- **NUnit**: Testing framework (94 tests, 100% passing)
- **Moq**: Mocking framework for unit tests
- **Bootstrap**: UI framework (via default template)

## Best Practices Implemented

### Input Security
1. ? **Never trust user input** - All inputs are validated and sanitized
2. ? **Use parameterized queries** - No string concatenation in SQL
3. ? **HTML encode output** - Prevent XSS in rendered content
4. ? **Validate on multiple layers** - Client, server, and database layers
5. ? **Use strong typing** - Models with data annotations

### Authentication & Authorization
6. ? **BCrypt password hashing** - Industry-standard with configurable work factor
7. ? **Strong password requirements** - Enforced at validation layer
8. ? **Never store plain text passwords** - Only BCrypt hashes stored
9. ? **Account status management** - Active/inactive accounts
10. ? **Role-based access control** - Attribute-based authorization
11. ? **Session security** - HttpOnly, Secure, SameSite cookies
12. ? **CSRF protection** - Anti-forgery tokens on all forms

### Database Security
13. ? **UNIQUE constraints** - Prevent duplicate usernames/emails
14. ? **Connection pooling cleanup** - Prevent database file locks
15. ? **Proper null handling** - Safe data type conversions

### Application Security
16. ? **HTTPS enforcement** - Secure communication (default in ASP.NET Core)
17. ? **Comprehensive logging** - Track security events and authentication attempts
18. ? **Comprehensive testing** - 94 automated security tests
19. ? **Defense in depth** - Multiple security layers

## Security Compliance

This implementation follows:

- ? **OWASP Top 10 2021**
  - A01:2021 - Broken Access Control ? (Role-based authorization)
  - A02:2021 - Cryptographic Failures ? (BCrypt password hashing)
  - A03:2021 - Injection ? (Parameterized queries, input validation)
  - A05:2021 - Security Misconfiguration ? (Secure defaults, HTTPS)
  - A07:2021 - Identification and Authentication Failures ? (Strong passwords, BCrypt)

- ? **OWASP ASVS** - Application Security Verification Standard
- ? **CWE-89** - SQL Injection Prevention
- ? **CWE-79** - Cross-Site Scripting Prevention
- ? **CWE-259** - Hard-Coded Password (Warning on first run to change default admin password)
- ? **CWE-327** - Use of Broken Crypto (BCrypt, not MD5/SHA1)
- ? **PCI DSS** - Secure coding practices for password handling

## Documentation

- **README.md** (this file) - Complete overview
- **QUICK_START.md** - 5-minute getting started guide
- **TESTING_GUIDE.md** - Comprehensive testing documentation
- **ATTACK_PREVENTION_EXAMPLES.md** - Real-world attack scenarios and prevention

## Author

Juldhais Hengkyawan

---

## Summary of Security Implementation

SafeVault successfully demonstrates:

? **94/94 Tests Passing** (100% pass rate)
? **SQL Injection Prevention** - Parameterized queries, UNIQUE constraints
? **XSS Prevention** - Input sanitization, HTML encoding
? **Authentication** - BCrypt password hashing (work factor 12)
? **Authorization** - Role-based access control with attributes
? **Password Security** - Strong password requirements, common password detection
? **Account Management** - Active/inactive status, last login tracking
? **Session Security** - Secure cookies with HttpOnly, Secure, SameSite flags
? **Multi-Layer Defense** - 7 layers of security validation
? **Comprehensive Testing** - 94 automated tests covering all security features
