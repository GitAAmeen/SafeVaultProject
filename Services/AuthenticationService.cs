using BCrypt.Net; // ใช้ BCrypt สำหรับ Hashing
using Microsoft.Data.SqlClient;

public class AuthenticationService
{
    private string _connectionString = "Your_Connection_String_Here";

    // --- ส่วนที่ 1: การลงทะเบียน (Hashing Password ก่อนเก็บลง DB) ---
    public bool RegisterUser(string username, string email, string password)
    {
        // ทำการ Hash รหัสผ่านด้วย Salt อัตโนมัติ (Work Factor 12)
        string passwordHash = BCrypt.Net.BCrypt.HashPassword(password);

        string query = "INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES (@username, @email, @hash, 'User')";

        using (var connection = new SqlConnection(_connectionString))
        {
            var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@username", username);
            command.Parameters.AddWithValue("@email", email);
            command.Parameters.AddWithValue("@hash", passwordHash);

            connection.Open();
            return command.ExecuteNonQuery() > 0;
        }
    }

    // --- ส่วนที่ 2: การ Login (Verifying Username and Password) ---
    public bool AuthenticateUser(string username, string providedPassword)
    {
        string storedHash = "";

        // ดึง PasswordHash มาจาก DB ตาม Username
        string query = "SELECT PasswordHash FROM Users WHERE Username = @username";

        using (var connection = new SqlConnection(_connectionString))
        {
            var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@username", username);

            connection.Open();
            var result = command.ExecuteScalar();
            
            if (result == null) return false; // ไม่พบ User
            storedHash = result.ToString();
        }

        // ใช้ BCrypt ตรวจสอบว่ารหัสที่กรอกมา เมื่อนำไป Hash แล้วตรงกับใน DB หรือไม่
        // ฟังก์ชัน Verify จะทำหน้าที่เปรียบเทียบค่า Hash และ Salt ให้โดยอัตโนมัติ
        return BCrypt.Net.BCrypt.Verify(providedPassword, storedHash);
    }

    public bool AuthorizeAdmin(string username)
    {
        UserRepository repo = new UserRepository();
        string userRole = repo.GetUserRole(username);

        if (userRole == "Admin")
        {
            Console.WriteLine($"Access Granted: ยินดีต้อนรับ {username} เข้าสู่ระบบจัดการ");
            return true;
        }
        else
        {
            Console.WriteLine($"Access Denied: ผู้ใช้ {username} ไม่มีสิทธิ์เข้าถึงหน้านี้");
            return false;
        }
    }

    public void SearchUser(string userInput)
    {
        // แก้ไข: ใช้ @searchTerm เป็น Placeholder เสมอ
        string query = "SELECT UserID, Username FROM Users WHERE Username LIKE @searchTerm";

        using (var connection = new SqlConnection(_connectionString))
        {
            var command = new SqlCommand(query, connection);
            // เติม % เพื่อทำ Partial Search อย่างปลอดภัย
            command.Parameters.AddWithValue("@searchTerm", "%" + userInput + "%");

            connection.Open();
            // ... ดำเนินการต่อ ...
        }
    }

    public void SafeSearchUser(string userInput)
    {
        // ใช้ @username เป็น placeholder
        string query = "SELECT UserID, Username, Email FROM Users WHERE Username = @username";

        using (SqlConnection connection = new SqlConnection(_connectionString))
        {
            using (SqlCommand command = new SqlCommand(query, connection))
            {
                // กำหนดค่าให้พารามิเตอร์ ระบบจะมองข้อมูลเป็น "ข้อความ" เท่านั้น ไม่ใช่ "คำสั่ง"
                command.Parameters.Add("@username", SqlDbType.VarChar, 100).Value = userInput;

                connection.Open();
                // ดำเนินการดึงข้อมูล...
            }
        }
    }
}