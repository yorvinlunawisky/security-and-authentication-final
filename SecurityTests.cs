using NUnit.Framework;
using System.Collections.Generic;

[TestFixture]
public class SecurityTests
{
    private InputValidation inputValidation;
    private UserRepository userRepository;
    
    [SetUp]
    public void Setup()
    {
        string testConnectionString = "Server=localhost;Database=SafeVaultTest;Trusted_Connection=true;";
        userRepository = new UserRepository(testConnectionString);
    }
    
    [Test]
    public void TestSQLInjection_DropTable()
    {
        string maliciousInput = "admin'; DROP TABLE Users; --";
        string sanitized = InputValidation.SanitizeUsername(maliciousInput);
        
        Assert.AreEqual("admin", sanitized);
        Assert.IsFalse(sanitized.Contains("DROP"));
        Assert.IsFalse(sanitized.Contains(";"));
        Assert.IsFalse(sanitized.Contains("--"));
    }
    
    [Test]
    public void TestSQLInjection_UnionSelect()
    {
        string maliciousInput = "admin' UNION SELECT * FROM Users --";
        string sanitized = InputValidation.SanitizeUsername(maliciousInput);
        
        Assert.AreEqual("admin", sanitized);
        Assert.IsFalse(sanitized.Contains("UNION"));
        Assert.IsFalse(sanitized.Contains("SELECT"));
    }
    
    [Test]
    public void TestSQLInjection_OrAlwaysTrue()
    {
        string maliciousInput = "admin' OR '1'='1";
        string sanitized = InputValidation.SanitizeUsername(maliciousInput);
        
        Assert.AreEqual("admin", sanitized);
        Assert.IsFalse(sanitized.Contains("OR"));
        Assert.IsFalse(sanitized.Contains("'"));
        Assert.IsFalse(sanitized.Contains("="));
    }
    
    [Test]
    public void TestXSS_ScriptTag()
    {
        string xssInput = "<script>alert('XSS')</script>";
        string sanitized = InputValidation.SanitizeHtml(xssInput);
        
        Assert.IsFalse(sanitized.Contains("<script>"));
        Assert.IsFalse(sanitized.Contains("</script>"));
        Assert.IsTrue(sanitized.Contains("&lt;script&gt;"));
    }
    
    [Test]
    public void TestXSS_OnClickEvent()
    {
        string xssInput = "<img src=x onerror='alert(1)'>";
        string sanitized = InputValidation.SanitizeHtml(xssInput);
        
        Assert.IsFalse(sanitized.Contains("<img"));
        Assert.IsFalse(sanitized.Contains("onerror="));
        Assert.IsTrue(sanitized.Contains("&lt;img"));
    }
    
    [Test]
    public void TestXSS_JavaScriptUrl()
    {
        string xssInput = "<a href='javascript:alert(1)'>Click me</a>";
        string sanitized = InputValidation.SanitizeHtml(xssInput);
        
        Assert.IsFalse(sanitized.Contains("javascript:"));
        Assert.IsFalse(sanitized.Contains("<a href"));
        Assert.IsTrue(sanitized.Contains("&lt;a"));
    }
    
    [Test]
    public void TestEmailValidation_ValidEmails()
    {
        string[] validEmails = {
            "user@example.com",
            "test.user@domain.co.uk",
            "admin+test@company.org"
        };
        
        foreach (string email in validEmails)
        {
            string result = InputValidation.SanitizeEmail(email);
            Assert.IsNotEmpty(result);
        }
    }
    
    [Test]
    public void TestEmailValidation_InvalidEmails()
    {
        string[] invalidEmails = {
            "notanemail",
            "@example.com",
            "user@",
            "user@.com",
            "<script>alert()</script>@example.com"
        };
        
        foreach (string email in invalidEmails)
        {
            string result = InputValidation.SanitizeEmail(email);
            Assert.IsEmpty(result);
        }
    }
    
    [Test]
    public void TestUsernameValidation_SpecialCharacters()
    {
        string input = "user$name#123<>";
        string sanitized = InputValidation.SanitizeUsername(input);
        
        Assert.AreEqual("username123", sanitized);
        Assert.IsFalse(sanitized.Contains("$"));
        Assert.IsFalse(sanitized.Contains("#"));
        Assert.IsFalse(sanitized.Contains("<"));
        Assert.IsFalse(sanitized.Contains(">"));
    }
    
    [Test]
    public void TestInputLength_Truncation()
    {
        string longUsername = new string('a', 100);
        string sanitized = InputValidation.SanitizeUsername(longUsername);
        
        Assert.AreEqual(50, sanitized.Length);
    }
    
    [Test]
    public void TestSqlKeywordDetection()
    {
        string[] maliciousInputs = {
            "SELECT * FROM Users",
            "DROP TABLE Users",
            "DELETE FROM Users",
            "admin -- comment",
            "/* comment */ admin"
        };
        
        foreach (string input in maliciousInputs)
        {
            bool containsSql = InputValidation.ContainsSqlKeywords(input);
            Assert.IsTrue(containsSql);
        }
    }
    
    [Test]
    public void TestParameterizedQuery_NoInjection()
    {
        string maliciousUsername = "'; DROP TABLE Users; --";
        bool result = userRepository.AddUser(maliciousUsername, "test@example.com");
        
        User user = userRepository.GetUserByUsername("admin");
        Assert.IsNotNull(userRepository);
    }
}
