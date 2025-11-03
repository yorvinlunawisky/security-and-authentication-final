using System;
using System.Data;
using System.Data.SqlClient;
using System.Collections.Generic;

public class UserRepository
{
    private readonly string connectionString;
    
    public UserRepository(string connectionString)
    {
        this.connectionString = connectionString;
    }
    
    public bool AddUser(string username, string email)
    {
        string sanitizedUsername = InputValidation.SanitizeUsername(username);
        string sanitizedEmail = InputValidation.SanitizeEmail(email);
        
        if (string.IsNullOrEmpty(sanitizedUsername) || string.IsNullOrEmpty(sanitizedEmail))
            return false;
        
        string query = "INSERT INTO Users (Username, Email) VALUES (@Username, @Email)";
        
        using (SqlConnection connection = new SqlConnection(connectionString))
        {
            using (SqlCommand command = new SqlCommand(query, connection))
            {
                command.Parameters.Add("@Username", SqlDbType.VarChar, 100).Value = sanitizedUsername;
                command.Parameters.Add("@Email", SqlDbType.VarChar, 100).Value = sanitizedEmail;
                
                try
                {
                    connection.Open();
                    int result = command.ExecuteNonQuery();
                    return result > 0;
                }
                catch (Exception)
                {
                    return false;
                }
            }
        }
    }
    
    public User GetUserByUsername(string username)
    {
        string sanitizedUsername = InputValidation.SanitizeUsername(username);
        
        if (string.IsNullOrEmpty(sanitizedUsername))
            return null;
        
        string query = "SELECT UserID, Username, Email FROM Users WHERE Username = @Username";
        
        using (SqlConnection connection = new SqlConnection(connectionString))
        {
            using (SqlCommand command = new SqlCommand(query, connection))
            {
                command.Parameters.Add("@Username", SqlDbType.VarChar, 100).Value = sanitizedUsername;
                
                try
                {
                    connection.Open();
                    using (SqlDataReader reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            return new User
                            {
                                UserID = reader.GetInt32(0),
                                Username = reader.GetString(1),
                                Email = reader.GetString(2)
                            };
                        }
                    }
                }
                catch (Exception)
                {
                    return null;
                }
            }
        }
        
        return null;
    }
    
    public List<User> SearchUsers(string searchTerm)
    {
        List<User> users = new List<User>();
        string sanitizedTerm = InputValidation.SanitizeUsername(searchTerm);
        
        if (string.IsNullOrEmpty(sanitizedTerm))
            return users;
        
        string query = "SELECT UserID, Username, Email FROM Users WHERE Username LIKE @SearchTerm";
        
        using (SqlConnection connection = new SqlConnection(connectionString))
        {
            using (SqlCommand command = new SqlCommand(query, connection))
            {
                command.Parameters.Add("@SearchTerm", SqlDbType.VarChar, 100).Value = "%" + sanitizedTerm + "%";
                
                try
                {
                    connection.Open();
                    using (SqlDataReader reader = command.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            users.Add(new User
                            {
                                UserID = reader.GetInt32(0),
                                Username = reader.GetString(1),
                                Email = reader.GetString(2)
                            });
                        }
                    }
                }
                catch (Exception)
                {
                    return users;
                }
            }
        }
        
        return users;
    }
}

public class User
{
    public int UserID { get; set; }
    public string Username { get; set; }
    public string Email { get; set; }
}
