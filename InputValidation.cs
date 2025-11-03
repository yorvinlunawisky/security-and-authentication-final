using System;
using System.Text.RegularExpressions;
using System.Web;

public class InputValidation
{
    public static string SanitizeUsername(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;
        
        input = input.Trim();
        input = Regex.Replace(input, @"[^a-zA-Z0-9_-]", "");
        
        if (input.Length > 50)
            input = input.Substring(0, 50);
        
        return input;
    }
    
    public static string SanitizeEmail(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;
        
        input = input.Trim().ToLower();
        
        if (!IsValidEmail(input))
            return string.Empty;
        
        if (input.Length > 100)
            input = input.Substring(0, 100);
        
        return input;
    }
    
    public static string SanitizeHtml(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;
        
        return HttpUtility.HtmlEncode(input);
    }
    
    private static bool IsValidEmail(string email)
    {
        string pattern = @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$";
        return Regex.IsMatch(email, pattern);
    }
    
    public static bool ContainsSqlKeywords(string input)
    {
        string[] sqlKeywords = { "DROP", "DELETE", "INSERT", "UPDATE", "SELECT", "UNION", "--", "/*", "*/" };
        string upperInput = input.ToUpper();
        
        foreach (string keyword in sqlKeywords)
        {
            if (upperInput.Contains(keyword))
                return true;
        }
        
        return false;
    }
}
