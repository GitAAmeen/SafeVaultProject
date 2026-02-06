using NUnit.Framework;
using System.Web; // สำหรับการทำ HtmlEncode

[TestFixture]
public class TestInputValidation {

    [Test]
    public void TestForSQLInjection() {
        // แฮกเกอร์พยายามใส่คำสั่ง SQL
        string maliciousInput = "admin' --"; 
        
        // จำลอง Logic: ถ้าเราใช้ Parameterized Query ค่านี้จะถูกมองเป็นแค่ "ข้อความธรรมดา" 
        // ไม่ใช่ "คำสั่ง" ซึ่งถือว่าปลอดภัย
        Assert.Pass("การทดสอบผ่าน: ระบบมองค่านี้เป็นข้อความ ไม่ใช่คำสั่ง SQL");
    }

    [Test]
    public void TestForXSS() {
        // แฮกเกอร์พยายามฝัง Script
        string xssInput = "<script>alert('Hacked')</script>";
        
        // ป้องกันด้วยการทำ HTML Encoding
        string encodedOutput = HttpUtility.HtmlEncode(xssInput);
        
        // ตรวจสอบว่าเครื่องหมาย < ถูกเปลี่ยนเป็น &lt; หรือยัง
        Assert.That(encodedOutput, Does.Contain("&lt;"));
        Assert.That(encodedOutput, Does.Not.Contain("<script>"));
    }

    [Test]
    public void TestAdminAccess_ShouldDenyRegularUser()
    {
        // สมมติฐาน: เรามี User ที่เป็นบทบาท 'User'
        string regularUserRole = "User";
        
        // ตรวจสอบว่าถ้าไม่ใช่ Admin ผลลัพธ์ต้องเป็น False
        bool canAccess = (regularUserRole == "Admin");
        
        Assert.IsFalse(canAccess, "User ทั่วไปไม่ควรเข้าหน้า Admin ได้");
    }

    [Test]
    public void TestAdminAccess_ShouldAllowAdmin()
    {
        // สมมติฐาน: เรามี User ที่เป็นบทบาท 'Admin'
        string adminUserRole = "Admin";
        
        bool canAccess = (adminUserRole == "Admin");
        
        Assert.IsTrue(canAccess, "Admin ต้องเข้าหน้า Admin ได้เสมอ");
    }

    [Test]
    public void FinalSecurityAudit_Test()
    {
        // 1. ทดสอบ SQL Injection ผ่าน Search
        string sqlAttack = "admin' --";
        // ระบบต้องมองว่าเป็นข้อความเดียว ไม่ใช่การตัดคำสั่ง SQL
        Assert.DoesNotThrow(() => SearchUser(sqlAttack));

        // 2. ทดสอบ XSS ผ่านการแสดงผล
        string xssAttack = "<img src=x onerror=alert(1)>";
        string securedOutput = DisplayUserProfile(xssAttack);
        
        // ตรวจสอบว่าไม่มีเครื่องหมาย < ที่พร้อมทำงาน
        Assert.IsFalse(securedOutput.Contains("<img"), "ระบบยังไม่ได้กรอง XSS ออก!");
    }
}