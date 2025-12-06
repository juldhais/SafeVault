using Microsoft.AspNetCore.Authentication.Cookies;
using SafeVault.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddControllersWithViews();

// Register security and database services
builder.Services.AddSingleton<InputSanitizerService>();
builder.Services.AddSingleton<PasswordHashingService>();
builder.Services.AddScoped<AuthenticationService>();

// Configure SQLite database
var dbPath = Path.Combine(builder.Environment.ContentRootPath, "safevault.db");
var connectionString = $"Data Source={dbPath}";
builder.Services.AddSingleton(new UserRepository(connectionString));

// Configure Cookie Authentication
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/Login";
        options.LogoutPath = "/Auth/Logout";
        options.AccessDeniedPath = "/Auth/AccessDenied";
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = true;
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
    });

builder.Services.AddAuthorization();

var app = builder.Build();

// Initialize database
using (var scope = app.Services.CreateScope())
{
    var userRepository = scope.ServiceProvider.GetRequiredService<UserRepository>();
    userRepository.InitializeDatabase();
    
    // Create default admin user if none exists
    var adminUsers = userRepository.GetUsersByRole("Admin");
    if (!adminUsers.Any())
    {
        var passwordHashingService = scope.ServiceProvider.GetRequiredService<PasswordHashingService>();
        var defaultAdminPassword = "Admin123!@#";
        var passwordHash = passwordHashingService.HashPassword(defaultAdminPassword);
        userRepository.InsertUserWithAuth("admin", "admin@safevault.local", passwordHash, "Admin");
        
        var logger = scope.ServiceProvider.GetRequiredService<ILogger<Program>>();
        logger.LogWarning("Default admin account created - Username: admin, Password: {Password}", defaultAdminPassword);
        logger.LogWarning("IMPORTANT: Change the default admin password immediately!");
    }
}

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();
