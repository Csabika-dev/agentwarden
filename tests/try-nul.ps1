param([switch]$Add)
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class Sd {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("advapi32.dll", SetLastError=true)] static extern uint GetSecurityInfo(IntPtr h, int type, uint what, IntPtr o, IntPtr g, IntPtr d, IntPtr s, out IntPtr sd);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint rev, uint what, out IntPtr s, out uint len);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s, uint rev, out IntPtr sd, out uint len);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool SetKernelObjectSecurity(IntPtr h, uint what, IntPtr sd);
  public static string Set(string name, string sddl) {
    IntPtr h = CreateFileW(name, 0x60000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero); IntPtr sd; uint n;
    if (h == new IntPtr(-1)) return "cannot open: " + Marshal.GetLastWin32Error();
    string r = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, out n) && SetKernelObjectSecurity(h, 4, sd) ? "set" : "error " + Marshal.GetLastWin32Error();
    CloseHandle(h); return r;
  }
  public static string Of(string name) {
    IntPtr h = CreateFileW(name, 0x20000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
    if (h == new IntPtr(-1)) return "cannot open: " + Marshal.GetLastWin32Error();
    IntPtr sd; uint e = GetSecurityInfo(h, 1, 0x17, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd);
    if (e != 0) { CloseHandle(h); return "error " + e; }
    IntPtr s; uint n; string r = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x17, out s, out n) ? Marshal.PtrToStringUni(s) : "cannot convert";
    CloseHandle(h); return r;
  }
}
'@
if ($Add) { "adding: " + [Sd]::Set('\\.\NUL', 'D:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)(A;;0x1201bf;;;AC)(A;;0x1201bf;;;S-1-15-2-2)') }
"NUL:   " + [Sd]::Of('\\.\NUL')
