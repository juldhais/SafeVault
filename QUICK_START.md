# SafeVault - Quick Start Guide

## ?? Getting Started in 5 Minutes

### Prerequisites
- .NET 10.0 SDK
- A code editor (Visual Studio, VS Code, or Rider)

### Step 1: Build the Application

```bash
cd D:\others\SafeVault
dotnet build
```

Expected output: `Build succeeded`

### Step 2: Run the Application

```bash
dotnet run
```

Expected output:
```
Now listening on: https://localhost:5001
Now listening on: http://localhost:5000
```

### Step 3: Open in Browser

Navigate to: **https://localhost:5001**

### Step 4: Try the Features

#### Register a User
1. Click "Register New User"
2. Enter:
   - Username: `john_doe`
   - Email: `john@example.com`
3. Click Submit
4. ? Success message appears

#### View All Users
1. Click "View All Users"
2. See the registered user in the table

#### Search Users
1. In the search box, enter: `john`
2. Click Search
3. See matching results

### Step 5: Test Security (Try to Hack It!)

#### Try SQL Injection
1. Go to Register
2. Username: `admin' OR '1'='1`
3. Email: `test@example.com`
4. Click Submit
5. ? **Validation error!** Attack prevented!

#### Try XSS
1. Username: `<script>alert('XSS')</script>`
2. Email: `test@example.com`
3. Click Submit
4. ? **Validation error!** Attack prevented!

### Step 6: Run Security Tests

```bash
cd Tests
dotnet test
```

Expected output:
```
Test summary: total: 38, failed: 0, succeeded: 38
```

## ?? Key Features Demonstrated

| Feature | Location | What It Does |
|---------|----------|--------------|
| **Input Validation** | `Services/InputSanitizerService.cs` | Validates and sanitizes all user inputs |
| **SQL Injection Prevention** | `Services/UserRepository.cs` | Uses parameterized queries |
| **XSS Prevention** | `Services/InputSanitizerService.cs` | Removes dangerous HTML/JavaScript |
| **User Registration** | `/User/Register` | Secure form with multi-layer validation |
| **User Search** | `/User/List` | Safe search with parameterized queries |
| **Security Tests** | `Tests/*.cs` | 38 automated security tests |

## ?? Project Structure

```
SafeVault/
??? Controllers/
?   ??? HomeController.cs          ? Landing page
?   ??? UserController.cs          ? User management (secure!)
??? Models/
?   ??? User.cs                    ? User entity
?   ??? UserRegistrationModel.cs   ? Validated form model
??? Services/
?   ??? InputSanitizerService.cs   ? Input validation & XSS prevention
?   ??? UserRepository.cs          ? SQL injection prevention
??? Views/
?   ??? User/
?       ??? Register.cshtml        ? Registration form
?       ??? List.cshtml            ? User list with search
?       ??? Success.cshtml         ? Success page
??? Tests/
?   ??? TestInputValidation.cs     ? XSS & validation tests
?   ??? TestDatabaseSecurity.cs    ? SQL injection tests
??? README.md                      ? Full documentation
??? TESTING_GUIDE.md              ? Testing instructions
??? ATTACK_PREVENTION_EXAMPLES.md ? Attack scenarios & prevention
```

## ??? Security Layers

1. **Client-Side Validation** ? HTML5 + JavaScript
2. **Model Validation** ? Data Annotations
3. **Custom Validation** ? InputSanitizerService
4. **Parameterized Queries** ? SQL Injection proof
5. **Output Encoding** ? Razor auto-escapes HTML

## ?? Testing Scenarios

### Run All Tests
```bash
cd Tests
dotnet test
```

### Run Specific Test Category
```bash
# XSS tests only
dotnet test --filter "FullyQualifiedName~TestForXSS"

# SQL injection tests only
dotnet test --filter "FullyQualifiedName~TestForSQLInjection"
```

### Run Single Test
```bash
dotnet test --filter "FullyQualifiedName~TestForXSS_ScriptTag_ShouldBeSanitized"
```

## ?? Test Results

All 38 tests passing:

- ? 6 XSS Prevention Tests
- ? 6 SQL Injection Detection Tests
- ? 4 Username Validation Tests
- ? 4 Email Validation Tests
- ? 4 General Sanitization Tests
- ? 7 Parameterized Query Tests
- ? 7 Integration & Edge Case Tests

## ?? Learning Path

### 1. Understand the Problem
Read: `ATTACK_PREVENTION_EXAMPLES.md`
- See real attack scenarios
- Understand how they work
- Learn how SafeVault prevents them

### 2. Explore the Code
Start with:
1. `Services/InputSanitizerService.cs` - Input validation
2. `Services/UserRepository.cs` - Database security
3. `Controllers/UserController.cs` - Integration

### 3. Run the Tests
```bash
cd Tests
dotnet test --verbosity normal
```
Watch the tests prevent attacks in real-time!

### 4. Try Breaking It
1. Run the application
2. Try the attack scenarios from `ATTACK_PREVENTION_EXAMPLES.md`
3. Watch them fail safely!

### 5. Build Your Own
Use SafeVault as a template:
- Copy `InputSanitizerService.cs` to your project
- Use the parameterized query pattern
- Implement similar validation

## ?? Common Attack Attempts (All Blocked!)

| Attack Type | Example Input | SafeVault Defense |
|------------|---------------|-------------------|
| SQL Injection | `admin' OR '1'='1` | Parameterized queries |
| XSS | `<script>alert('XSS')</script>` | Pattern detection + HTML encoding |
| Event Handler | `<img onerror=alert(1)>` | Pattern removal + encoding |
| UNION Attack | `' UNION SELECT * FROM Users--` | Parameterized queries |
| DROP TABLE | `'; DROP TABLE Users; --` | Parameterized queries |
| JavaScript Protocol | `javascript:alert('xss')` | Pattern detection |

## ?? Documentation

- **README.md** - Overview and architecture
- **TESTING_GUIDE.md** - Complete testing guide
- **ATTACK_PREVENTION_EXAMPLES.md** - Attack scenarios
- **This file** - Quick start

## ?? Configuration

### Database Location
```
D:\others\SafeVault\safevault.db
```

### Change Database Path
Edit `Program.cs`:
```csharp
var dbPath = Path.Combine(builder.Environment.ContentRootPath, "safevault.db");
```

### Reset Database
Simply delete the `safevault.db` file and restart the application.

## ?? Tips

### Tip 1: View Database
Use SQLite browser to inspect the database:
```bash
# Install: https://sqlitebrowser.org/
# Open: D:\others\SafeVault\safevault.db
```

### Tip 2: Enable Detailed Logging
In `appsettings.Development.json`:
```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "SafeVault": "Debug"
    }
  }
}
```

### Tip 3: Watch Tests in Real-Time
```bash
cd Tests
dotnet watch test
```
Tests automatically re-run when code changes!

## ?? Important Notes

### For Production
This is a **demonstration project**. For production:

1. ? Add unique constraints on username/email
2. ? Implement password hashing (bcrypt/Argon2)
3. ? Add rate limiting
4. ? Implement CAPTCHA
5. ? Add comprehensive logging
6. ? Use a production database (PostgreSQL, SQL Server)
7. ? Implement proper error handling
8. ? Add Content Security Policy headers
9. ? Enable CORS properly
10. ? Implement authentication & authorization

### For Learning
This project is **perfect** for:

- ? Understanding secure coding
- ? Learning attack prevention
- ? Studying test-driven security
- ? Reference implementation
- ? Teaching security concepts

## ?? Next Steps

### Beginner
1. Run the application
2. Try the attack examples
3. Read the code comments
4. Run the tests

### Intermediate
1. Modify validation rules
2. Add new test cases
3. Implement additional features
4. Study the attack prevention guide

### Advanced
1. Add new security features
2. Implement authentication
3. Add audit logging
4. Create penetration tests
5. Integrate with OWASP ZAP

## ?? Troubleshooting

### Build Errors
```bash
dotnet clean
dotnet restore
dotnet build
```

### Test Failures
```bash
cd Tests
dotnet clean
dotnet restore
dotnet test
```

### Port Already in Use
Edit `Properties/launchSettings.json`:
```json
{
  "applicationUrl": "https://localhost:7001;http://localhost:7000"
}
```

### Database Locked
```bash
# Delete and restart
rm safevault.db
dotnet run
```

## ?? Success Criteria

You know it's working when:

1. ? Application runs at https://localhost:5001
2. ? All 38 tests pass
3. ? SQL injection attempts are blocked
4. ? XSS attempts are sanitized
5. ? Users can be registered and listed

## ?? Support

For issues or questions:
- Review the documentation files
- Check the test cases for examples
- Examine the inline code comments

## ?? Challenge Yourself

1. **Try to break it!** Attempt various attacks
2. **Read the tests** - They show what's protected
3. **Modify the code** - Add new features securely
4. **Share your findings** - Learn and teach others

---

**Remember:** Security is not a feature, it's a requirement. SafeVault shows that with the right techniques, building secure applications doesn't have to be difficult!

Happy Secure Coding! ??
