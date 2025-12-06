using Microsoft.AspNetCore.Mvc;
using SafeVault.Attributes;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    [RequireAdmin]
    public class AdminController : Controller
    {
        private readonly UserRepository _userRepository;
        private readonly ILogger<AdminController> _logger;

        public AdminController(
            UserRepository userRepository,
            ILogger<AdminController> logger)
        {
            _userRepository = userRepository;
            _logger = logger;
        }

        [HttpGet]
        public IActionResult Dashboard()
        {
            var totalUsers = _userRepository.GetAllUsers().Count;
            var activeUsers = _userRepository.GetAllUsers().Count(u => u.IsActive);
            var adminUsers = _userRepository.GetUsersByRole("Admin").Count;

            ViewBag.TotalUsers = totalUsers;
            ViewBag.ActiveUsers = activeUsers;
            ViewBag.AdminUsers = adminUsers;

            return View();
        }

        [HttpGet]
        public IActionResult ManageUsers()
        {
            var users = _userRepository.GetAllUsers();
            return View(users);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult ToggleUserStatus(int userId)
        {
            var user = _userRepository.GetUserById(userId);
            if (user == null)
            {
                TempData["ErrorMessage"] = "User not found";
                return RedirectToAction("ManageUsers");
            }

            _userRepository.UpdateUserStatus(userId, !user.IsActive);
            _logger.LogInformation("User {UserId} status changed to {Status}", userId, !user.IsActive);

            TempData["SuccessMessage"] = $"User {user.Username} {(!user.IsActive ? "activated" : "deactivated")} successfully";
            return RedirectToAction("ManageUsers");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult ChangeUserRole(int userId, string newRole)
        {
            if (string.IsNullOrWhiteSpace(newRole) || !new[] { "Admin", "User" }.Contains(newRole))
            {
                TempData["ErrorMessage"] = "Invalid role";
                return RedirectToAction("ManageUsers");
            }

            var user = _userRepository.GetUserById(userId);
            if (user == null)
            {
                TempData["ErrorMessage"] = "User not found";
                return RedirectToAction("ManageUsers");
            }

            _userRepository.UpdateUserRole(userId, newRole);
            _logger.LogInformation("User {UserId} role changed to {Role}", userId, newRole);

            TempData["SuccessMessage"] = $"User {user.Username} role changed to {newRole}";
            return RedirectToAction("ManageUsers");
        }

        [HttpGet]
        public IActionResult ViewLogs()
        {
            // Placeholder for audit logs functionality
            return View();
        }
    }
}
