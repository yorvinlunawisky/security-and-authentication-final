CREATE DATABASE SafeVault;
USE SafeVault;

CREATE TABLE Users (
    UserID INT PRIMARY KEY IDENTITY(1,1),
    Username NVARCHAR(50) NOT NULL UNIQUE,
    Email NVARCHAR(100) NOT NULL,
    CreatedAt DATETIME2 DEFAULT GETDATE(),
    UpdatedAt DATETIME2 DEFAULT GETDATE(),
    IsActive BIT DEFAULT 1,
    CONSTRAINT CK_Username_Length CHECK (LEN(Username) >= 3),
    CONSTRAINT CK_Username_Format CHECK (Username NOT LIKE '%[^a-zA-Z0-9_-]%'),
    CONSTRAINT CK_Email_Format CHECK (Email LIKE '%_@_%.__%'),
    CONSTRAINT CK_No_SQL_Keywords CHECK (
        UPPER(Username) NOT LIKE '%DROP%' 
        AND UPPER(Username) NOT LIKE '%DELETE%' 
        AND UPPER(Username) NOT LIKE '%INSERT%' 
        AND UPPER(Username) NOT LIKE '%UPDATE%' 
        AND UPPER(Username) NOT LIKE '%SELECT%'
        AND UPPER(Username) NOT LIKE '%--%'
        AND UPPER(Email) NOT LIKE '%DROP%' 
        AND UPPER(Email) NOT LIKE '%DELETE%' 
        AND UPPER(Email) NOT LIKE '%INSERT%' 
        AND UPPER(Email) NOT LIKE '%UPDATE%' 
        AND UPPER(Email) NOT LIKE '%SELECT%'
        AND UPPER(Email) NOT LIKE '%--%'
    )
);

CREATE INDEX IX_Users_Username ON Users(Username);
CREATE INDEX IX_Users_Email ON Users(Email);

CREATE TABLE AuditLog (
    LogID INT PRIMARY KEY IDENTITY(1,1),
    UserID INT,
    Action NVARCHAR(50),
    Details NVARCHAR(MAX),
    IPAddress NVARCHAR(45),
    UserAgent NVARCHAR(500),
    Timestamp DATETIME2 DEFAULT GETDATE(),
    FOREIGN KEY (UserID) REFERENCES Users(UserID)
);

CREATE TABLE SecurityAttempts (
    AttemptID INT PRIMARY KEY IDENTITY(1,1),
    AttemptType NVARCHAR(50),
    InputValue NVARCHAR(500),
    IPAddress NVARCHAR(45),
    Timestamp DATETIME2 DEFAULT GETDATE(),
    Blocked BIT DEFAULT 1
);

CREATE PROCEDURE sp_AddUser
    @Username NVARCHAR(50),
    @Email NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;
    
    IF EXISTS (SELECT 1 FROM Users WHERE Username = @Username)
    BEGIN
        RAISERROR('Username already exists', 16, 1);
        RETURN;
    END
    
    INSERT INTO Users (Username, Email)
    VALUES (@Username, @Email);
    
    SELECT SCOPE_IDENTITY() AS UserID;
END;

CREATE PROCEDURE sp_GetUserByUsername
    @Username NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;
    
    SELECT UserID, Username, Email, CreatedAt, IsActive
    FROM Users
    WHERE Username = @Username AND IsActive = 1;
END;

CREATE PROCEDURE sp_SearchUsers
    @SearchTerm NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;
    
    SELECT UserID, Username, Email
    FROM Users
    WHERE Username LIKE '%' + @SearchTerm + '%'
        AND IsActive = 1
    ORDER BY Username;
END;

CREATE PROCEDURE sp_LogSecurityAttempt
    @AttemptType NVARCHAR(50),
    @InputValue NVARCHAR(500),
    @IPAddress NVARCHAR(45)
AS
BEGIN
    SET NOCOUNT ON;
    
    INSERT INTO SecurityAttempts (AttemptType, InputValue, IPAddress)
    VALUES (@AttemptType, @InputValue, @IPAddress);
END;

GRANT EXECUTE ON sp_AddUser TO [SafeVaultApp];
GRANT EXECUTE ON sp_GetUserByUsername TO [SafeVaultApp];
GRANT EXECUTE ON sp_SearchUsers TO [SafeVaultApp];
GRANT EXECUTE ON sp_LogSecurityAttempt TO [SafeVaultApp];

DENY DELETE ON Users TO [SafeVaultApp];
DENY DROP ON Users TO [SafeVaultApp];
DENY ALTER ON Users TO [SafeVaultApp];
