using System;
using System.Web.Mvc;

public class UserController : Controller
{
    private readonly UserRepository userRepository;
    
    public UserController()
    {
        string connectionString = System.Configuration.ConfigurationManager.ConnectionStrings["SafeVaultDB"].ConnectionString;
        userRepository = new UserRepository(connectionString);
    }
    
    [HttpGet]
    public ActionResult Index()
    {
        return View();
    }
    
    [HttpPost]
    [ValidateAntiForgeryToken]
    public ActionResult Submit(string username, string email)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email))
        {
            ViewBag.Error = "Username and email are required.";
            return View("Index");
        }
        
        if (InputValidation.ContainsSqlKeywords(username) || InputValidation.ContainsSqlKeywords(email))
        {
            ViewBag.Error = "Invalid input detected.";
            return View("Index");
        }
        
        string sanitizedUsername = InputValidation.SanitizeUsername(username);
        string sanitizedEmail = InputValidation.SanitizeEmail(email);
        
        if (string.IsNullOrEmpty(sanitizedUsername))
        {
            ViewBag.Error = "Invalid username format.";
            return View("Index");
        }
        
        if (string.IsNullOrEmpty(sanitizedEmail))
        {
            ViewBag.Error = "Invalid email format.";
            return View("Index");
        }
        
        bool success = userRepository.AddUser(sanitizedUsername, sanitizedEmail);
        
        if (success)
        {
            ViewBag.Message = "User created successfully.";
            return View("Success");
        }
        else
        {
            ViewBag.Error = "Failed to create user.";
            return View("Index");
        }
    }
    
    [HttpGet]
    public ActionResult Search(string query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return View("SearchResults", new List<User>());
        }
        
        if (InputValidation.ContainsSqlKeywords(query))
        {
            ViewBag.Error = "Invalid search query.";
            return View("SearchResults", new List<User>());
        }
        
        var users = userRepository.SearchUsers(query);
        
        foreach (var user in users)
        {
            user.Username = InputValidation.SanitizeHtml(user.Username);
            user.Email = InputValidation.SanitizeHtml(user.Email);
        }
        
        return View("SearchResults", users);
    }
    
    [HttpGet]
    public JsonResult GetUser(string username)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return Json(new { error = "Username required" }, JsonRequestBehavior.AllowGet);
        }
        
        if (InputValidation.ContainsSqlKeywords(username))
        {
            return Json(new { error = "Invalid username" }, JsonRequestBehavior.AllowGet);
        }
        
        var user = userRepository.GetUserByUsername(username);
        
        if (user != null)
        {
            return Json(new
            {
                userId = user.UserID,
                username = InputValidation.SanitizeHtml(user.Username),
                email = InputValidation.SanitizeHtml(user.Email)
            }, JsonRequestBehavior.AllowGet);
        }
        
        return Json(new { error = "User not found" }, JsonRequestBehavior.AllowGet);
    }
}
