using Microsoft.AspNetCore.Mvc;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    public class UserController : Controller
    {
        private readonly InputSanitizerService _sanitizer;
        private readonly UserRepository _userRepository;
        private readonly ILogger<UserController> _logger;

        public UserController(
            InputSanitizerService sanitizer, 
            UserRepository userRepository,
            ILogger<UserController> logger)
        {
            _sanitizer = sanitizer;
            _userRepository = userRepository;
            _logger = logger;
        }

        [HttpGet]
        public IActionResult Register()
        {
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Submit(UserRegistrationModel model)
        {
            try
            {
                // First layer: Model validation with data annotations
                if (!ModelState.IsValid)
                {
                    return View("Register", model);
                }

                // Second layer: Additional security validation
                var usernameValidation = _sanitizer.ValidateUsername(model.Username);
                if (!usernameValidation.IsValid)
                {
                    ModelState.AddModelError(nameof(model.Username), usernameValidation.ErrorMessage);
                    return View("Register", model);
                }

                var emailValidation = _sanitizer.ValidateEmail(model.Email);
                if (!emailValidation.IsValid)
                {
                    ModelState.AddModelError(nameof(model.Email), emailValidation.ErrorMessage);
                    return View("Register", model);
                }

                // Check for existing user
                var existingUser = _userRepository.GetUserByUsername(usernameValidation.SanitizedValue);
                if (existingUser != null)
                {
                    ModelState.AddModelError(nameof(model.Username), "Username already exists");
                    return View("Register", model);
                }

                existingUser = _userRepository.GetUserByEmail(emailValidation.SanitizedValue);
                if (existingUser != null)
                {
                    ModelState.AddModelError(nameof(model.Email), "Email already registered");
                    return View("Register", model);
                }

                // Insert user with sanitized values
                var userId = _userRepository.InsertUser(
                    usernameValidation.SanitizedValue, 
                    emailValidation.SanitizedValue);

                _logger.LogInformation("User registered successfully: {Username}", usernameValidation.SanitizedValue);

                TempData["SuccessMessage"] = "User registered successfully!";
                return RedirectToAction("Success", new { userId });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during user registration");
                ModelState.AddModelError(string.Empty, "An error occurred during registration. Please try again.");
                return View("Register", model);
            }
        }

        [HttpGet]
        public IActionResult Success(int userId)
        {
            var user = _userRepository.GetUserByUsername(""); // Will be null, just for display
            ViewBag.UserId = userId;
            ViewBag.Message = TempData["SuccessMessage"];
            return View();
        }

        [HttpGet]
        public IActionResult Search(string? searchTerm)
        {
            if (string.IsNullOrWhiteSpace(searchTerm))
            {
                return View(new List<User>());
            }

            // Validate search term to prevent injection
            if (_sanitizer.ContainsSqlInjectionPattern(searchTerm))
            {
                ModelState.AddModelError(string.Empty, "Invalid search term");
                return View(new List<User>());
            }

            var sanitizedSearchTerm = _sanitizer.SanitizeInput(searchTerm);
            var users = _userRepository.SearchUsers(sanitizedSearchTerm);
            
            return View(users);
        }

        [HttpGet]
        public IActionResult List()
        {
            var users = _userRepository.GetAllUsers();
            return View(users);
        }
    }
}
