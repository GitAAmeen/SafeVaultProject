using System;
using System.Text.RegularExpressions;
using System.Web;

public class InputSanitizer
{
    // 1. ฟังก์ชันทำความสะอาด Username (อนุญาตเฉพาะตัวอักษรและตัวเลข)
    public static string SanitizeUsername(string username)
    {
        if (string.IsNullOrEmpty(username)) return string.Empty;

        // ลบช่องว่างหัว-ท้าย
        username = username.Trim();

        // ใช้ Regex เพื่ออนุญาตเฉพาะ ตัวอักษร (A-Z, a-z, ก-ฮ) และตัวเลข 0-9 เท่านั้น
        // วิธีนี้จะกำจัดตัวอักษรพิเศษที่ใช้ทำ SQL Injection เช่น ' , -- , ; ออกไปโดยสิ้นเชิง
        return Regex.Replace(username, @"[^a-zA-Z0-9ก-๙]", "");
    }

    // 2. ฟังก์ชันทำความสะอาด Email
    public static string SanitizeEmail(string email)
    {
        if (string.IsNullOrEmpty(email)) return string.Empty;

        email = email.Trim();

        // ทำ HTML Encoding เพื่อป้องกัน XSS (เปลี่ยน < > เป็น &lt; &gt;)
        string encodedEmail = HttpUtility.HtmlEncode(email);

        // ตรวจสอบรูปแบบ Email ที่ถูกต้อง
        var emailRegex = @"^[^@\s]+@[^@\s]+\.[^@\s]+$";
        if (Regex.IsMatch(encodedEmail, emailRegex))
        {
            return encodedEmail;
        }
        
        throw new ArgumentException("รูปแบบ Email ไม่ถูกต้อง");
    }
}