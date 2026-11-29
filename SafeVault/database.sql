-- database.sql
CREATE TABLE Users (
    UserID INT PRIMARY KEY AUTO_INCREMENT,
    Username VARCHAR(100) NOT NULL UNIQUE,
    Email VARCHAR(100) NOT NULL,
    PasswordHash VARCHAR(256) NOT NULL,       -- PBKDF2 hash with salt; plaintext passwords are never stored
    FailedLoginCount INT NOT NULL DEFAULT 0,  -- consecutive failed logins, for brute-force lockout
    LockoutEndUtc DATETIME NULL               -- account is locked until this UTC time
);

-- Least privilege (OWASP A01/A02): the application's database account can only read and write
-- user rows. It cannot alter or drop tables, so even a successful injection could not run
-- "DROP TABLE Users". Adjust the account name and host for your environment.
-- CREATE USER 'safevault_app'@'localhost' IDENTIFIED BY '<strong secret from a vault>';
-- GRANT SELECT, INSERT, UPDATE ON Users TO 'safevault_app'@'localhost';
