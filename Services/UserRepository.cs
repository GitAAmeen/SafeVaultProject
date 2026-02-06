using System;
using Microsoft.Data.SqlClient;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;

public class UserRepository
{
    private string _connectionString = "Your_Connection_String_Here";

    // ฟังก์ชันตรวจสอบการเข้าสู่ระบบ
    public bool AuthenticateUser(string username, string providedPassword)
    {
        string storedHash = "";

        // 1. ดึง PasswordHash จากฐานข้อมูลด้วย Parameterized Query
        string query = "SELECT PasswordHash FROM Users WHERE Username = @username";

        using (SqlConnection connection = new SqlConnection(_connectionString))
        {
            SqlCommand command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@username", username);

            try
            {
                connection.Open();
                var result = command.ExecuteScalar();
                if (result != null)
                {
                    storedHash = result.ToString();
                }
                else
                {
                    return false; // ไม่พบ User นี้
                }
            }
            catch (Exception)
            {
                return false; // เกิดข้อผิดพลาดทางเทคนิค
            }
        }

        // 2. ตรวจสอบรหัสผ่านที่ผู้ใช้กรอก เทียบกับ Hash ที่เก็บไว้
        return VerifyPassword(providedPassword, storedHash);
    }

    // ฟังก์ชันตรวจสอบ Hash (ในทางปฏิบัติควรใช้ Library เช่น BCrypt หรือ Argon2)
    // นี่คือตัวอย่างการเช็คแบบง่าย (Concept)
    private bool VerifyPassword(string providedPassword, string storedHash)
    {
        // ในระบบจริง คุณจะใช้ฟังก์ชันอย่าง BCrypt.Verify หรือ 
        // การทำ Hash รหัสผ่านที่รับมาใหม่แล้วเทียบกับของเก่า
        // สมมติว่าเราใช้ฟังก์ชันสมมติในการเทียบ:
        return providedPassword == storedHash; // **หมายเหตุ: ในโปรดักชั่นจริงต้องใช้การ Hash**
    }

    public string GetUserRole(string username)
{
    string role = "User"; // ค่าเริ่มต้น
    string query = "SELECT Role FROM Users WHERE Username = @username";

    using (SqlConnection connection = new SqlConnection(_connectionString))
    {
        SqlCommand command = new SqlCommand(query, connection);
        command.Parameters.AddWithValue("@username", username);
        
        connection.Open();
        var result = command.ExecuteScalar();
        if (result != null) role = result.ToString();
    }
    return role;
}

    // วิธีใช้งาน
    public void AccessControl(string username)
    {
        string role = GetUserRole(username);
        
        if (role == "Admin") {
            Console.WriteLine("Access Granted: ยินดีต้อนรับผู้ดูแลระบบ");
        } else {
            Console.WriteLine("Access Denied: สิทธิ์ของคุณไม่เพียงพอ");
        }
    }

    // เพิ่มฟังก์ชันนี้ใน UserRepository.cs
    public string GetUserRole(string username)
    {
        string query = "SELECT Role FROM Users WHERE Username = @username";

        using (var connection = new SqlConnection(_connectionString))
        {
            var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@username", username);

            connection.Open();
            var result = command.ExecuteScalar();
            
            // ถ้าไม่พบ Role ให้คืนค่าเป็น "Guest" หรือ "User"
            return result != null ? result.ToString() : "Guest";
        }
    }
}