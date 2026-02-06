CREATE TABLE Users (
    UserID INT PRIMARY KEY AUTO_INCREMENT,
    Username VARCHAR(100) NOT NULL,
    Email VARCHAR(100) NOT NULL
);

-- ปรับปรุงตาราง Users เดิม
ALTER TABLE Users 
ADD PasswordHash VARCHAR(255) NOT NULL,
ADD Role VARCHAR(20) DEFAULT 'User'; -- เช่น 'Admin', 'User'