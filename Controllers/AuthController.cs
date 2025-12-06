using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Attributes;
using SafeVault.Models;
using SafeVault.Services;
using System.Security.Claims;
using AuthService = SafeVault.Services.AuthenticationService;

namespace SafeVault.Controllers
{
    public class AuthController : Controller
    {
        private readonly AuthService _authService;
        private readonly InputSanitizerService _sanitizer;
        private readonly ILogger<AuthController> _logger;

        public AuthController(
            AuthService authService,
            InputSanitizerService sanitizer,
            ILogger<AuthController> logger)
        {
            _authService = authService;
            _sanitizer = sanitizer;
            _logger = logger;
        }

        [HttpGet]
        public IActionResult Login(string? returnUrl = null)
        {
            ViewData["ReturnUrl"] = returnUrl;
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(LoginModel model, string? returnUrl = null)
        {
            ViewData["ReturnUrl"] = returnUrl;

            if (!ModelState.IsValid)
            {
                return View(model);
            }

            // Validate inputs for SQL injection
            if (_sanitizer.ContainsSqlInjectionPattern(model.Username))
            {
                ModelState.AddModelError(string.Empty, "Invalid characters detected in username");
                _logger.LogWarning("Login attempt with SQL injection pattern: {Username}", model.Username);
                return View(model);
            }

            // Authenticate user
            var result = _authService.AuthenticateUser(model.Username, model.Password);

            if (!result.IsAuthenticated)
            {
                ModelState.AddModelError(string.Empty, result.ErrorMessage);
                return View(model);
            }

            // Create claims
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, result.User!.UserID.ToString()),
                new Claim(ClaimTypes.Name, result.User.Username),
                new Claim(ClaimTypes.Email, result.User.Email),
                new Claim(ClaimTypes.Role, result.User.Role)
            };

            var claimsIdentity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            var authProperties = new AuthenticationProperties
            {
                IsPersistent = model.RememberMe,
                ExpiresUtc = model.RememberMe 
                    ? DateTimeOffset.UtcNow.AddDays(30) 
                    : DateTimeOffset.UtcNow.AddHours(8)
            };

            await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                new ClaimsPrincipal(claimsIdentity),
                authProperties);

            _logger.LogInformation("User {Username} logged in successfully", model.Username);

            // Redirect to return URL or home
            if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl))
            {
                return Redirect(returnUrl);
            }

            // Redirect admins to dashboard, users to home
            if (result.User.Role == "Admin")
            {
                return RedirectToAction("Dashboard", "Admin");
            }

            return RedirectToAction("Index", "Home");
        }

        [HttpGet]
        public IActionResult Register()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Register(RegisterUserModel model)
        {
            if (!ModelState.IsValid)
            {
                return View(model);
            }

            // Additional validation
            var usernameValidation = _sanitizer.ValidateUsername(model.Username);
            if (!usernameValidation.IsValid)
            {
                ModelState.AddModelError(nameof(model.Username), usernameValidation.ErrorMessage);
                return View(model);
            }

            var emailValidation = _sanitizer.ValidateEmail(model.Email);
            if (!emailValidation.IsValid)
            {
                ModelState.AddModelError(nameof(model.Email), emailValidation.ErrorMessage);
                return View(model);
            }

            // Register user
            var result = _authService.RegisterUser(
                usernameValidation.SanitizedValue,
                emailValidation.SanitizedValue,
                model.Password);

            if (!result.IsSuccessful)
            {
                foreach (var error in result.Errors)
                {
                    ModelState.AddModelError(string.Empty, error);
                }
                return View(model);
            }

            TempData["SuccessMessage"] = "Registration successful! Please log in.";
            return RedirectToAction("Login");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [RequireRole]
        public async Task<IActionResult> Logout()
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            _logger.LogInformation("User logged out");
            return RedirectToAction("Index", "Home");
        }

        [HttpGet]
        [RequireRole]
        public IActionResult ChangePassword()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [RequireRole]
        public IActionResult ChangePassword(ChangePasswordModel model)
        {
            if (!ModelState.IsValid)
            {
                return View(model);
            }

            var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            if (string.IsNullOrEmpty(userIdClaim) || !int.TryParse(userIdClaim, out int userId))
            {
                return RedirectToAction("Login");
            }

            var result = _authService.ChangePassword(userId, model.CurrentPassword, model.NewPassword);

            if (!result.IsSuccessful)
            {
                ModelState.AddModelError(string.Empty, result.ErrorMessage);
                return View(model);
            }

            TempData["SuccessMessage"] = "Password changed successfully!";
            return RedirectToAction("Index", "Home");
        }

        [HttpGet]
        public IActionResult AccessDenied()
        {
            return View();
        }
    }
}
