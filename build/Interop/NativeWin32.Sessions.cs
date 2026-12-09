// Interop/NativeWin32.Sessions.cs - Active Interactive Session Launching, WTS/RDP Idle, IPC Boot Token & Wake Timers
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Daysproject.USBLock
{
    internal static partial class NativeWin32
    {
        public static bool IsInputDesktopLockedOrNonDefault(out string desktopNameOut)
        {
            desktopNameOut = string.Empty;
            IntPtr hDesk = IntPtr.Zero;
            try
            {
                hDesk = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
                if (hDesk == IntPtr.Zero)
                {
                    int err = Marshal.GetLastWin32Error();
                    desktopNameOut = "Win32=" + err;
                    // V19-M7: Fail closed on ANY OpenInputDesktop failure (Secure Desktop, desktop switch, etc.)
                    return true;
                }
                byte[] buf = new byte[256];
                int needed;
                if (GetUserObjectInformationW(hDesk, UOI_NAME, buf, buf.Length, out needed) && needed > 2)
                {
                    desktopNameOut = Encoding.Unicode.GetString(buf, 0, Math.Min(buf.Length, needed)).TrimEnd('\0');
                    return !string.Equals(desktopNameOut, "Default", StringComparison.OrdinalIgnoreCase);
                }
                return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hDesk != IntPtr.Zero)
                {
                    try { CloseDesktop(hDesk); } catch { }
                }
            }
        }

        public static uint FindActiveInteractiveSessionId()
        {
            uint consoleSid = 0xFFFFFFFF;
            try { consoleSid = WTSGetActiveConsoleSessionId(); } catch { }

            IntPtr pSessions = IntPtr.Zero;
            int count = 0;
            uint firstActive = 0xFFFFFFFF;
            bool consoleConfirmedActive = false;
            try
            {
                if (WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out pSessions, out count) && pSessions != IntPtr.Zero && count > 0)
                {
                    int sz = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr ptr = new IntPtr(pSessions.ToInt64() + (long)i * sz);
                        WTS_SESSION_INFO info = (WTS_SESSION_INFO)Marshal.PtrToStructure(ptr, typeof(WTS_SESSION_INFO));
                        if (info.SessionId > 0 && info.State == WTSActive)
                        {
                            if (info.SessionId == consoleSid) consoleConfirmedActive = true;
                            if (firstActive == 0xFFFFFFFF) firstActive = info.SessionId;
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (pSessions != IntPtr.Zero)
                {
                    try { WTSFreeMemory(pSessions); } catch { }
                }
            }

            if (consoleConfirmedActive && consoleSid > 0 && consoleSid != 0xFFFFFFFF) return consoleSid;
            if (firstActive > 0 && firstActive != 0xFFFFFFFF) return firstActive;
            if (consoleSid > 0 && consoleSid != 0xFFFFFFFF) return consoleSid;
            return 0xFFFFFFFF;
        }

        public static bool HasOtherActiveInteractiveSession(uint excludeSessionId)
        {
            IntPtr pSessions = IntPtr.Zero;
            int count = 0;
            try
            {
                if (WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out pSessions, out count) && pSessions != IntPtr.Zero && count > 0)
                {
                    int sz = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr ptr = new IntPtr(pSessions.ToInt64() + (long)i * sz);
                        WTS_SESSION_INFO info = (WTS_SESSION_INFO)Marshal.PtrToStructure(ptr, typeof(WTS_SESSION_INFO));
                        if (info.SessionId > 0 && info.SessionId != excludeSessionId && info.State == WTSActive)
                        {
                            return true;
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (pSessions != IntPtr.Zero)
                {
                    try { WTSFreeMemory(pSessions); } catch { }
                }
            }
            return false;
        }

        public static string GetActiveInteractiveUserName()
        {
            try
            {
                int mySession = Process.GetCurrentProcess().SessionId;
                if (mySession != 0)
                {
                    string localUser = Environment.UserName ?? string.Empty;
                    if (!string.IsNullOrEmpty(localUser)) return localUser;
                }
                uint sid = FindActiveInteractiveSessionId();
                if (sid != 0 && sid != 0xFFFFFFFF)
                {
                    IntPtr buf = IntPtr.Zero;
                    int bytes = 0;
                    try
                    {
                        if (WTSQuerySessionInformationW(IntPtr.Zero, sid, WTSUserName, out buf, out bytes) &&
                            buf != IntPtr.Zero && bytes > 2)
                        {
                            string wtsUser = Marshal.PtrToStringUni(buf);
                            if (!string.IsNullOrWhiteSpace(wtsUser))
                            {
                                return wtsUser.Trim();
                            }
                        }
                    }
                    finally
                    {
                        if (buf != IntPtr.Zero)
                        {
                            try { WTSFreeMemory(buf); } catch { }
                        }
                    }
                }
                if (mySession == 0)
                {
                    return "Layar Login";
                }
            }
            catch { }
            string fb = Environment.UserName ?? string.Empty;
            return string.IsNullOrEmpty(fb) ? "Layar Login" : fb;
        }

        private static void TryEnablePrivilege(IntPtr hToken, string privilegeName)
        {
            TrySetPrivilege(hToken, privilegeName, true);
        }

        private static void TrySetPrivilege(IntPtr hToken, string privilegeName, bool enable)
        {
            try
            {
                LUID luid;
                if (LookupPrivilegeValueW(null, privilegeName, out luid))
                {
                    TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                    tp.PrivilegeCount = 1;
                    tp.Luid = luid;
                    tp.Attributes = enable ? SE_PRIVILEGE_ENABLED : 0U;
                    AdjustTokenPrivileges(hToken, false, ref tp, Marshal.SizeOf(typeof(TOKEN_PRIVILEGES)), IntPtr.Zero, IntPtr.Zero);
                }
            }
            catch { }
        }

        public static bool RunExeInActiveUserSessionAsSystem(
            string exePath,
            string arguments,
            int waitMs,
            out uint exitCodeOut,
            out string errorOut)
        {
            return RunExeInActiveUserSessionAsSystem(exePath, arguments, @"winsta0\default", waitMs, out exitCodeOut, out errorOut);
        }

        public static bool RunExeInActiveUserSessionAsSystem(
            string exePath,
            string arguments,
            string desktopName,
            int waitMs,
            out uint exitCodeOut,
            out string errorOut)
        {
            exitCodeOut = 999;
            errorOut = string.Empty;
            uint targetSid = FindActiveInteractiveSessionId();
            if (targetSid == 0 || targetSid == 0xFFFFFFFF)
            {
                errorOut = "Belum ada sesi desktop aktif di Windows";
                return false;
            }

            IntPtr hSelf = IntPtr.Zero;
            IntPtr hDup = IntPtr.Zero;
            PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
            try
            {
                uint access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES;
                if (!OpenProcessToken(GetCurrentProcess(), access, out hSelf))
                {
                    errorOut = "OpenProcessToken gagal (Win32=" + Marshal.GetLastWin32Error() + ")";
                    return false;
                }
                TryEnablePrivilege(hSelf, "SeTcbPrivilege");
                TryEnablePrivilege(hSelf, "SeAssignPrimaryTokenPrivilege");

                if (!DuplicateTokenEx(hSelf, MAXIMUM_ALLOWED, IntPtr.Zero, 2, 1, out hDup))
                {
                    errorOut = "DuplicateTokenEx gagal (Win32=" + Marshal.GetLastWin32Error() + ")";
                    return false;
                }
                if (!SetTokenInformation(hDup, TokenSessionIdClass, ref targetSid, 4))
                {
                    errorOut = "SetTokenInformation(Session=" + targetSid + ") gagal (Win32=" + Marshal.GetLastWin32Error() + ")";
                    return false;
                }

                STARTUPINFO si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = string.IsNullOrEmpty(desktopName) ? @"winsta0\default" : desktopName;
                si.dwFlags = STARTF_USESHOWWINDOW;
                si.wShowWindow = 0; // SW_HIDE

                StringBuilder cmd = new StringBuilder();
                cmd.Append('"').Append(exePath).Append('"');
                if (!string.IsNullOrEmpty(arguments))
                {
                    cmd.Append(' ').Append(arguments);
                }

                string workDir = Path.GetDirectoryName(exePath);
                bool ok = CreateProcessAsUserW(
                    hDup,
                    exePath,
                    cmd,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    CREATE_NO_WINDOW | NORMAL_PRIORITY_CLASS,
                    IntPtr.Zero,
                    workDir,
                    ref si,
                    out pi);
                if (!ok)
                {
                    errorOut = "CreateProcessAsUserW(Session=" + targetSid + ") gagal (Win32=" + Marshal.GetLastWin32Error() + ")";
                    return false;
                }

                if (pi.hThread != IntPtr.Zero) { CloseHandle(pi.hThread); pi.hThread = IntPtr.Zero; }
                if (waitMs > 0 && pi.hProcess != IntPtr.Zero)
                {
                    uint waitRes = WaitForSingleObject(pi.hProcess, (uint)waitMs);
                    if (waitRes == 0)
                    {
                        GetExitCodeProcess(pi.hProcess, out exitCodeOut);
                    }
                    else
                    {
                        try { TerminateProcess(pi.hProcess, 1U); } catch { }
                        try { WaitForSingleObject(pi.hProcess, 500); } catch { }
                        errorOut = "Timeout helper sesi " + targetSid;
                        return false;
                    }
                }
                else
                {
                    exitCodeOut = 0;
                }
                return true;
            }
            catch (Exception ex)
            {
                errorOut = ex.Message;
                return false;
            }
            finally
            {
                if (pi.hThread != IntPtr.Zero) { try { CloseHandle(pi.hThread); } catch { } }
                if (pi.hProcess != IntPtr.Zero) { try { CloseHandle(pi.hProcess); } catch { } }
                if (hDup != IntPtr.Zero) { try { CloseHandle(hDup); } catch { } }
                if (hSelf != IntPtr.Zero) { try { CloseHandle(hSelf); } catch { } }
            }
        }

        private static readonly HashSet<string> AllowedHelperEnvVars = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "SystemRoot", "WINDIR", "SystemDrive", "ComSpec", "ProgramData",
            "ProgramFiles", "ProgramFiles(x86)", "CommonProgramFiles", "CommonProgramFiles(x86)",
            "USERNAME", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE", "USERPROFILE",
            "LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "OS", "PROCESSOR_ARCHITECTURE",
            "NUMBER_OF_PROCESSORS", "PATHEXT", "HOMEDRIVE", "HOMEPATH", "ALLUSERSPROFILE",
            "PUBLIC", "SESSIONNAME", "CLIENTNAME", "LOGONSERVER"
        };

        // V20-H2: Only strictly per-user variables may be read from CreateEnvironmentBlock (HKCU\Environment);
        // OS-invariant variables (SystemRoot, WINDIR, ComSpec, Path, ProgramFiles, etc.) are ALWAYS sourced from trusted Machine/OS env!
        private static readonly HashSet<string> AllowedUserOnlyHelperEnvVars = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "USERNAME", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE", "USERPROFILE",
            "LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "HOMEDRIVE", "HOMEPATH",
            "SESSIONNAME", "CLIENTNAME", "LOGONSERVER"
        };

        private static readonly string[] TrustedOsHelperEnvVars = new string[]
        {
            "SystemRoot", "WINDIR", "SystemDrive", "ComSpec", "Path", "PATHEXT",
            "ProgramData", "ProgramFiles", "ProgramFiles(x86)",
            "CommonProgramFiles", "CommonProgramFiles(x86)",
            "ALLUSERSPROFILE", "PUBLIC", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"
        };

        // V18-M1 / V19-H4: Strict allowlist + explicit blocklist for .NET Framework 4.x APPDOMAIN_MANAGER_*/DEVPATH/CLR profiler hijacking
        internal static bool IsBlockedHelperEnvVar(string key)
        {
            if (string.IsNullOrEmpty(key)) return true;
            if (string.Equals(key, "__COMPAT_LAYER", StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(key, "DEVPATH", StringComparison.OrdinalIgnoreCase)) return true;
            if (key.StartsWith("APPDOMAIN_MANAGER_", StringComparison.OrdinalIgnoreCase)) return true;
            if (key.StartsWith("COMPLUS_", StringComparison.OrdinalIgnoreCase)) return true;
            if (key.StartsWith("COR_", StringComparison.OrdinalIgnoreCase)) return true;
            if (key.StartsWith("CORECLR_", StringComparison.OrdinalIgnoreCase)) return true;
            if (key.StartsWith("DOTNET_", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        internal static bool IsAllowedHelperEnvVar(string key)
        {
            return !string.IsNullOrEmpty(key) && !IsBlockedHelperEnvVar(key) && AllowedHelperEnvVars.Contains(key);
        }

        internal static Dictionary<string, string> BuildSanitizedHelperEnvDict(Dictionary<string, string> rawUserEnv)
        {
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (rawUserEnv != null)
            {
                foreach (KeyValuePair<string, string> kv in rawUserEnv)
                {
                    if (!string.IsNullOrEmpty(kv.Key)
                        && !IsBlockedHelperEnvVar(kv.Key)
                        && AllowedUserOnlyHelperEnvVars.Contains(kv.Key))
                    {
                        map[kv.Key] = kv.Value ?? string.Empty;
                    }
                }
            }

            // V20-H2: Unconditionally overwrite OS-invariant variables from trusted Machine/OS environment (blocks HKCU\Environment SystemRoot/ComSpec hijacking & avoids broken empty-block fallback)
            for (int i = 0; i < TrustedOsHelperEnvVars.Length; i++)
            {
                string ok = TrustedOsHelperEnvVars[i];
                try
                {
                    string ov = Environment.GetEnvironmentVariable(ok, EnvironmentVariableTarget.Machine);
                    if (string.IsNullOrEmpty(ov))
                    {
                        ov = Environment.GetEnvironmentVariable(ok);
                    }
                    if (!string.IsNullOrEmpty(ov))
                    {
                        map[ok] = ov;
                    }
                }
                catch { }
            }

            // V21-L4: Prefer USERPROFILE\AppData\Local\Temp or Machine TEMP (never leak unreadable LocalSystem systemprofile Temp into user helper!)
            string userProfVal;
            string derivedUserTemp = (map.TryGetValue("USERPROFILE", out userProfVal) && !string.IsNullOrWhiteSpace(userProfVal))
                ? Path.Combine(userProfVal.Trim(), @"AppData\Local\Temp")
                : string.Empty;
            string[] tempFallback = new string[] { "TEMP", "TMP" };
            for (int i = 0; i < tempFallback.Length; i++)
            {
                string tk = tempFallback[i];
                string curVal;
                if (!map.TryGetValue(tk, out curVal) || string.IsNullOrEmpty(curVal))
                {
                    try
                    {
                        string fv = derivedUserTemp;
                        if (string.IsNullOrEmpty(fv)) fv = Environment.GetEnvironmentVariable(tk, EnvironmentVariableTarget.Machine);
                        if (string.IsNullOrEmpty(fv)) fv = Environment.GetEnvironmentVariable(tk);
                        if (!string.IsNullOrEmpty(fv)) map[tk] = fv;
                    }
                    catch { }
                }
            }

            map["__COMPAT_LAYER"] = "RunAsInvoker";
            return map;
        }

        private static IntPtr BuildUserEnvironmentBlockWithRunAsInvoker(IntPtr hUserToken)
        {
            Dictionary<string, string> rawUserEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            IntPtr rawEnv = IntPtr.Zero;
            try
            {
                if (hUserToken != IntPtr.Zero && CreateEnvironmentBlock(out rawEnv, hUserToken, false) && rawEnv != IntPtr.Zero)
                {
                    int charIdx = 0;
                    const int maxChars = 65536;
                    int varsScanned = 0;
                    while (charIdx < maxChars && varsScanned < 2048)
                    {
                        StringBuilder sb = new StringBuilder();
                        while (charIdx < maxChars)
                        {
                            char c = (char)Marshal.ReadInt16(rawEnv, charIdx * 2);
                            charIdx++;
                            if (c == '\0') break;
                            sb.Append(c);
                        }
                        if (sb.Length == 0) break;
                        varsScanned++;
                        string line = sb.ToString();
                        int eq = line.IndexOf('=');
                        if (eq > 0)
                        {
                            string k = line.Substring(0, eq);
                            // V21-L4: Filter allowlist before storing so >512 junk HKCU vars never evict USERPROFILE/TEMP!
                            if (!string.IsNullOrEmpty(k) && AllowedUserOnlyHelperEnvVars.Contains(k) && !rawUserEnv.ContainsKey(k))
                            {
                                rawUserEnv[k] = line.Substring(eq + 1);
                            }
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (rawEnv != IntPtr.Zero) { try { DestroyEnvironmentBlock(rawEnv); } catch { } }
            }

            Dictionary<string, string> finalMap = BuildSanitizedHelperEnvDict(rawUserEnv);
            List<KeyValuePair<string, string>> entries = new List<KeyValuePair<string, string>>(finalMap);
            entries.Sort(delegate(KeyValuePair<string, string> a, KeyValuePair<string, string> b)
            {
                return StringComparer.OrdinalIgnoreCase.Compare(a.Key, b.Key);
            });

            StringBuilder block = new StringBuilder();
            foreach (KeyValuePair<string, string> kv in entries)
            {
                block.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            }
            block.Append('\0');

            byte[] bytes = Encoding.Unicode.GetBytes(block.ToString());
            IntPtr mem = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, mem, bytes.Length);
            return mem;
        }

        public static bool RunExeInActiveUserSessionAsLoggedInUser(
            string exePath,
            string arguments,
            int waitMs,
            out uint exitCodeOut,
            out string errorOut)
        {
            return RunExeInActiveUserSessionAsLoggedInUser(exePath, arguments, waitMs, false, out exitCodeOut, out errorOut);
        }

        public static bool RunExeInActiveUserSessionAsLoggedInUser(
            string exePath,
            string arguments,
            int waitMs,
            bool hideWindow,
            out uint exitCodeOut,
            out string errorOut)
        {
            uint dummyPid, dummySid;
            return RunExeInActiveUserSessionAsLoggedInUser(exePath, arguments, waitMs, hideWindow, out exitCodeOut, out dummyPid, out dummySid, out errorOut);
        }

        public static bool RunExeInActiveUserSessionAsLoggedInUser(
            string exePath,
            string arguments,
            int waitMs,
            bool hideWindow,
            out uint exitCodeOut,
            out uint childPidOut,
            out uint childSessionIdOut,
            out string errorOut)
        {
            IntPtr unusedHandle;
            bool ok = RunExeInActiveUserSessionAsLoggedInUser(
                exePath, arguments, waitMs, hideWindow, false,
                out exitCodeOut, out childPidOut, out childSessionIdOut, out unusedHandle, out errorOut);
            if (unusedHandle != IntPtr.Zero) { try { CloseHandle(unusedHandle); } catch { } }
            return ok;
        }

        public static bool RunExeInActiveUserSessionAsLoggedInUser(
            string exePath,
            string arguments,
            int waitMs,
            bool hideWindow,
            bool keepProcessHandle,
            out uint exitCodeOut,
            out uint childPidOut,
            out uint childSessionIdOut,
            out IntPtr childProcessHandleOut,
            out string errorOut)
        {
            exitCodeOut = 999;
            childPidOut = 0;
            childSessionIdOut = 0;
            childProcessHandleOut = IntPtr.Zero;
            errorOut = string.Empty;
            uint targetSid = FindActiveInteractiveSessionId();
            if (targetSid == 0 || targetSid == 0xFFFFFFFF)
            {
                errorOut = "Belum ada sesi desktop aktif di Windows";
                return false;
            }
            childSessionIdOut = targetSid;

            IntPtr hUser = IntPtr.Zero;
            IntPtr hDup = IntPtr.Zero;
            IntPtr envBlock = IntPtr.Zero;
            PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
            try
            {
                if (!WTSQueryUserToken(targetSid, out hUser) || hUser == IntPtr.Zero)
                {
                    errorOut = "WTSQueryUserToken gagal (Win32=" + Marshal.GetLastWin32Error() + ")";
                    return false;
                }
                if (!DuplicateTokenEx(hUser, MAXIMUM_ALLOWED, IntPtr.Zero, 2, 1, out hDup) || hDup == IntPtr.Zero)
                {
                    errorOut = "DuplicateTokenEx(user) gagal (Win32=" + Marshal.GetLastWin32Error() + ")";
                    return false;
                }

                envBlock = BuildUserEnvironmentBlockWithRunAsInvoker(hDup);

                STARTUPINFO si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = @"winsta0\default";
                si.dwFlags = STARTF_USESHOWWINDOW;
                si.wShowWindow = hideWindow ? (short)0 : (short)1;

                StringBuilder cmd = new StringBuilder();
                cmd.Append('"').Append(exePath).Append('"');
                if (!string.IsNullOrEmpty(arguments))
                {
                    cmd.Append(' ').Append(arguments);
                }

                uint flags = NORMAL_PRIORITY_CLASS | CREATE_UNICODE_ENVIRONMENT | (hideWindow ? CREATE_NO_WINDOW : 0U);
                string workDir = Path.GetDirectoryName(exePath);
                if (!CreateProcessAsUserW(hDup, exePath, cmd, IntPtr.Zero, IntPtr.Zero, false, flags, envBlock, workDir, ref si, out pi))
                {
                    errorOut = "CreateProcessAsUserW(user) gagal (Win32=" + Marshal.GetLastWin32Error() + ")";
                    return false;
                }
                childPidOut = pi.dwProcessId;

                if (pi.hThread != IntPtr.Zero) { CloseHandle(pi.hThread); pi.hThread = IntPtr.Zero; }
                if (waitMs > 0 && pi.hProcess != IntPtr.Zero)
                {
                    if (WaitForSingleObject(pi.hProcess, (uint)waitMs) == 0) GetExitCodeProcess(pi.hProcess, out exitCodeOut);
                    else
                    {
                        try { TerminateProcess(pi.hProcess, 1U); } catch { }
                        try { WaitForSingleObject(pi.hProcess, 500); } catch { }
                        errorOut = "Timeout helper user sesi " + targetSid;
                        return false;
                    }
                }
                else
                {
                    exitCodeOut = 0;
                    if (keepProcessHandle && pi.hProcess != IntPtr.Zero)
                    {
                        // Transfer live OS process handle ownership to caller (prevents PID-reuse races!)
                        childProcessHandleOut = pi.hProcess;
                        pi.hProcess = IntPtr.Zero;
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                errorOut = ex.Message;
                return false;
            }
            finally
            {
                if (envBlock != IntPtr.Zero) { try { Marshal.FreeHGlobal(envBlock); } catch { } }
                if (pi.hThread != IntPtr.Zero) { try { CloseHandle(pi.hThread); } catch { } }
                if (pi.hProcess != IntPtr.Zero) { try { CloseHandle(pi.hProcess); } catch { } }
                if (hDup != IntPtr.Zero) { try { CloseHandle(hDup); } catch { } }
                if (hUser != IntPtr.Zero) { try { CloseHandle(hUser); } catch { } }
            }
        }

        public static bool ShowSessionMessageBoxSafe(string title, string message)
        {
            return ShowSessionMessageBoxSafe(title, message, 30);
        }

        public static bool ShowSessionMessageBoxSafe(string title, string message, int timeoutSeconds)
        {
            try
            {
                uint targetSid = FindActiveInteractiveSessionId();
                if (targetSid == 0 || targetSid == 0xFFFFFFFF) return false;
                string activeUser = GetActiveInteractiveUserName();
                if (string.IsNullOrWhiteSpace(activeUser) || string.Equals(activeUser, "Layar Login", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                string t = string.IsNullOrEmpty(title) ? "Pesan Administrator" : title;
                string m = message ?? string.Empty;
                int safeTimeout = timeoutSeconds < 5 ? 5 : (timeoutSeconds > 300 ? 300 : timeoutSeconds);
                uint resp;
                // MB_OK (0x0) | MB_ICONWARNING (0x30) | MB_TOPMOST (0x40000) | MB_SETFOREGROUND (0x10000)
                const uint style = 0x00050030U;
                return WTSSendMessageW(IntPtr.Zero, targetSid, t, t.Length * 2, m, m.Length * 2, style, safeTimeout, out resp, false);
            }
            catch
            {
                return false;
            }
        }

        public static bool TryGetRdpSessionIdleSeconds(out uint idleSecondsOut)
        {
            idleSecondsOut = 0U;
            try
            {
                uint targetSid = FindActiveInteractiveSessionId();
                if (targetSid == 0 || targetSid == 0xFFFFFFFF) return false;
                IntPtr buf = IntPtr.Zero;
                int retLen = 0;
                if (!WTSQuerySessionInformationW(IntPtr.Zero, targetSid, WTSSessionInfo, out buf, out retLen) || buf == IntPtr.Zero)
                    return false;
                try
                {
                    if (retLen < Marshal.SizeOf(typeof(WTSINFO))) return false;
                    WTSINFO info = (WTSINFO)Marshal.PtrToStructure(buf, typeof(WTSINFO));
                    string ws = info.WinStationName ?? string.Empty;
                    if (!ws.StartsWith("RDP-", StringComparison.OrdinalIgnoreCase)) return false;
                    if (info.LastInputTime <= 0 || info.CurrentTime < info.LastInputTime) return false;
                    long diffSec = (info.CurrentTime - info.LastInputTime) / 10000000L;
                    if (diffSec < 0) diffSec = 0;
                    if (diffSec > 86400L * 365L) return false;
                    idleSecondsOut = (uint)diffSec;
                    return true;
                }
                finally
                {
                    WTSFreeMemory(buf);
                }
            }
            catch
            {
                return false;
            }
        }

        public static volatile bool UseIsolatedProcessIpcToken = false;
        private static readonly object _adminBootTokenLock = new object();
        private static string _cachedAdminBootToken = null;
        private const string AdminOnlyRegSddl = "D:P(A;;KA;;;SY)(A;;KA;;;BA)";

        public static string GenerateSecureHexToken(int byteCount)
        {
            if (byteCount < 8) byteCount = 8;
            if (byteCount > 64) byteCount = 64;
            byte[] buf = new byte[byteCount];
            using (System.Security.Cryptography.RNGCryptoServiceProvider rng = new System.Security.Cryptography.RNGCryptoServiceProvider())
            {
                rng.GetBytes(buf);
            }
            StringBuilder sb = new StringBuilder(byteCount * 2);
            for (int i = 0; i < buf.Length; i++)
            {
                sb.Append(buf[i].ToString("x2"));
            }
            return sb.ToString();
        }

        public static bool IsValidHexToken(string token, int minLen, int maxLen)
        {
            if (string.IsNullOrEmpty(token)) return false;
            if (token.Length < minLen || token.Length > maxLen) return false;
            for (int i = 0; i < token.Length; i++)
            {
                char c = token[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!ok) return false;
            }
            return true;
        }

        private const string VolatileIpcSubKey = @"SOFTWARE\Daysproject\USBLock\VolatileIpc";

        private static RegistryKey OpenHklm64SubKey(string subKeyPath, bool writable)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    return baseKey.OpenSubKey(subKeyPath, writable);
                }
            }
            catch
            {
                return Registry.LocalMachine.OpenSubKey(subKeyPath, writable);
            }
        }

        // V10-M2 + Low#1: Atomically creates volatile Admin/SYSTEM-only key with KEY_WOW64_64KEY and writes initialValue
        // directly to the open hKey before closing (reduces boot-time creator/reader race window to microseconds).
        private static bool TryCreateAdminVolatileSubKeyWithInitialValue(
            string subKeyPath,
            string valueName,
            string initialValue,
            out uint disposition,
            out bool wroteInitial)
        {
            disposition = 0;
            wroteInitial = false;
            IntPtr sd = IntPtr.Zero;
            uint sdSize;
            IntPtr hKey = IntPtr.Zero;
            uint sam = KEY_READ_WRITE | KEY_WOW64_64KEY;
            try
            {
                int rc;
                if (ConvertStringSecurityDescriptorToSecurityDescriptorW(AdminOnlyRegSddl, SDDL_REVISION_1, out sd, out sdSize) && sd != IntPtr.Zero)
                {
                    SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
                    sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
                    sa.lpSecurityDescriptor = sd;
                    sa.bInheritHandle = false;
                    rc = RegCreateKeyExWithSecurityW(
                        HKEY_LOCAL_MACHINE,
                        subKeyPath,
                        0,
                        null,
                        REG_OPTION_VOLATILE,
                        sam,
                        ref sa,
                        out hKey,
                        out disposition);
                }
                else
                {
                    rc = RegCreateKeyExW(
                        HKEY_LOCAL_MACHINE,
                        subKeyPath,
                        0,
                        null,
                        REG_OPTION_VOLATILE,
                        sam,
                        IntPtr.Zero,
                        out hKey,
                        out disposition);
                }
                if (rc == 0 && hKey != IntPtr.Zero)
                {
                    if (disposition == REG_CREATED_NEW_KEY && !string.IsNullOrEmpty(valueName) && !string.IsNullOrEmpty(initialValue))
                    {
                        uint cbData = (uint)((initialValue.Length + 1) * 2);
                        int wrc = RegSetValueExW(hKey, valueName, 0, REG_SZ, initialValue, cbData);
                        wroteInitial = (wrc == 0);
                    }
                    RegCloseKey(hKey);
                    hKey = IntPtr.Zero;
                    return true;
                }
                return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hKey != IntPtr.Zero) { try { RegCloseKey(hKey); } catch { } }
                if (sd != IntPtr.Zero) { try { LocalFree(sd); } catch { } }
            }
        }

        // V10-H2: Persist active Service helper stop-event name inside Admin/SYSTEM-only VolatileIpc so Install/Uninstall
        // can immediately stop orphaned v4.0.7+ random-token helpers without exposing the name to standard users.
        public static void SetActiveHelperStopEventName(string stopEventName)
        {
            if (UseIsolatedProcessIpcToken) return;
            try
            {
                // Ensure VolatileIpc exists & is hardened before writing
                GetOrCreateAdminBootIpcToken();
                using (RegistryKey vk = OpenHklm64SubKey(VolatileIpcSubKey, true))
                {
                    if (vk == null) return;
                    if (string.IsNullOrEmpty(stopEventName))
                    {
                        vk.DeleteValue("ActiveHelperStop", false);
                    }
                    else
                    {
                        vk.SetValue("ActiveHelperStop", stopEventName, RegistryValueKind.String);
                    }
                }
            }
            catch { }
        }

        public static string GetActiveHelperStopEventName()
        {
            if (UseIsolatedProcessIpcToken) return string.Empty;
            try
            {
                using (RegistryKey vk = OpenHklm64SubKey(VolatileIpcSubKey, false))
                {
                    if (vk != null)
                    {
                        return (vk.GetValue("ActiveHelperStop") as string ?? string.Empty).Trim();
                    }
                }
            }
            catch { }
            return string.Empty;
        }

        // Per-boot 128-bit IPC secret shared ONLY between SYSTEM and Administrators via Admin/SYSTEM-hardened volatile HKLM key.
        // Eliminates Global\ object pre-creation/squatting by standard Windows users (V9-H1..H6, V10-M2).
        public static string GetOrCreateAdminBootIpcToken()
        {
            string cached = _cachedAdminBootToken;
            if (!string.IsNullOrEmpty(cached)) return cached;

            lock (_adminBootTokenLock)
            {
                if (!string.IsNullOrEmpty(_cachedAdminBootToken)) return _cachedAdminBootToken;

                if (UseIsolatedProcessIpcToken)
                {
                    _cachedAdminBootToken = GenerateSecureHexToken(16);
                    return _cachedAdminBootToken;
                }

                try
                {
                    using (RegistryKey rk = OpenHklm64SubKey(VolatileIpcSubKey, false))
                    {
                        if (rk != null)
                        {
                            string existing = (rk.GetValue("Token") as string ?? string.Empty).Trim();
                            if (IsValidHexToken(existing, 16, 64))
                            {
                                _cachedAdminBootToken = existing;
                                return _cachedAdminBootToken;
                            }
                        }
                    }
                }
                catch { }

                try
                {
                    // Ensure non-volatile parent exists & is Admin/SYSTEM-hardened BEFORE creating volatile child
                    UsbEngine.HardenSecretRegistryKey(@"SOFTWARE\Daysproject\USBLock");

                    string fresh = GenerateSecureHexToken(16);
                    uint disp;
                    bool wroteInitial;
                    if (TryCreateAdminVolatileSubKeyWithInitialValue(VolatileIpcSubKey, "Token", fresh, out disp, out wroteInitial))
                    {
                        if (disp == REG_CREATED_NEW_KEY)
                        {
                            if (!wroteInitial)
                            {
                                using (RegistryKey vk = OpenHklm64SubKey(VolatileIpcSubKey, true))
                                {
                                    if (vk != null)
                                    {
                                        string curVal = (vk.GetValue("Token") as string ?? string.Empty).Trim();
                                        if (IsValidHexToken(curVal, 16, 64))
                                        {
                                            fresh = curVal;
                                            wroteInitial = true;
                                        }
                                        else
                                        {
                                            vk.SetValue("Token", fresh, RegistryValueKind.String);
                                            wroteInitial = true;
                                        }
                                    }
                                }
                            }
                            if (wroteInitial)
                            {
                                UsbEngine.HardenSecretRegistryKey(VolatileIpcSubKey);
                                _cachedAdminBootToken = fresh;
                                return _cachedAdminBootToken;
                            }
                        }
                        else
                        {
                            // Wait up to 2000ms for creator to flush Token value (under heavy boot contention)
                            for (int w = 0; w < 100; w++)
                            {
                                try
                                {
                                    using (RegistryKey vk = OpenHklm64SubKey(VolatileIpcSubKey, false))
                                    {
                                        if (vk != null)
                                        {
                                            string val = (vk.GetValue("Token") as string ?? string.Empty).Trim();
                                            if (IsValidHexToken(val, 16, 64))
                                            {
                                                _cachedAdminBootToken = val;
                                                return _cachedAdminBootToken;
                                            }
                                        }
                                    }
                                }
                                catch { }
                                try { Thread.Sleep(20); } catch { break; }
                            }
                            string recovery = GenerateSecureHexToken(16);
                            bool wroteRec = false;
                            using (RegistryKey vkW = OpenHklm64SubKey(VolatileIpcSubKey, true))
                            {
                                if (vkW != null)
                                {
                                    string recheck = (vkW.GetValue("Token") as string ?? string.Empty).Trim();
                                    if (IsValidHexToken(recheck, 16, 64))
                                    {
                                        _cachedAdminBootToken = recheck;
                                        return _cachedAdminBootToken;
                                    }
                                    vkW.SetValue("Token", recovery, RegistryValueKind.String);
                                    wroteRec = true;
                                }
                            }
                            if (wroteRec)
                            {
                                UsbEngine.HardenSecretRegistryKey(VolatileIpcSubKey);
                                _cachedAdminBootToken = recovery;
                                return _cachedAdminBootToken;
                            }
                        }
                    }
                }
                catch { }

                // Non-admin fallback: unpredictable per-process secret (never a static/squattable literal)
                _cachedAdminBootToken = GenerateSecureHexToken(16);
                return _cachedAdminBootToken;
            }
        }

        // V18-H10: Re-persist cached boot IPC token into VolatileIpc before starting Service on in-session reinstall
        public static bool TryReseedAdminBootIpcTokenToRegistry()
        {
            if (UseIsolatedProcessIpcToken) return false;
            lock (_adminBootTokenLock)
            {
                string tok = _cachedAdminBootToken;
                if (!IsValidHexToken(tok, 16, 64)) return false;
                try
                {
                    UsbEngine.HardenSecretRegistryKey(@"SOFTWARE\Daysproject\USBLock");
                    uint disp;
                    bool wroteInit;
                    TryCreateAdminVolatileSubKeyWithInitialValue(VolatileIpcSubKey, "Token", tok, out disp, out wroteInit);
                    using (RegistryKey vk = OpenHklm64SubKey(VolatileIpcSubKey, true))
                    {
                        if (vk != null)
                        {
                            vk.SetValue("Token", tok, RegistryValueKind.String);
                            UsbEngine.HardenSecretRegistryKey(VolatileIpcSubKey);
                            return true;
                        }
                    }
                }
                catch { }
                return false;
            }
        }

        private delegate bool EnumThreadWndProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumThreadWindows(uint dwThreadId, EnumThreadWndProc lpfn, IntPtr lParam);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern IntPtr GetLastActivePopup(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PostMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

        private const uint WM_CLOSE      = 0x0010U;
        private const uint WM_CANCELMODE = 0x001FU;
        private const uint WM_COMMAND    = 0x0111U;

        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentProcessId();

        private static bool IsNativeDialog32770(IntPtr h)
        {
            if (h == IntPtr.Zero || !IsWindowVisible(h)) return false;
            StringBuilder cls = new StringBuilder(64);
            return GetClassNameW(h, cls, cls.Capacity) > 0 && string.Equals(cls.ToString(), "#32770", StringComparison.Ordinal);
        }

        private static List<IntPtr> CollectVisibleNativeDialogsInProcess(IntPtr excludeHwnd)
        {
            List<IntPtr> ordered = new List<IntPtr>();
            HashSet<IntPtr> seen = new HashSet<IntPtr>();
            uint myPid = GetCurrentProcessId();
            List<IntPtr> roots = new List<IntPtr>();
            EnumWindows(delegate(IntPtr h, IntPtr lp)
            {
                try
                {
                    if (h != IntPtr.Zero && h != excludeHwnd)
                    {
                        uint wPid;
                        GetWindowThreadProcessId(h, out wPid);
                        if (wPid == myPid && IsNativeDialog32770(h)) roots.Add(h);
                    }
                }
                catch { }
                return true;
            }, IntPtr.Zero);
            // Put deepest child modal popups first so nested confirmations close before parent IFileDialog
            for (int i = 0; i < roots.Count; i++)
            {
                IntPtr pop = GetLastActivePopup(roots[i]);
                if (pop != IntPtr.Zero && pop != excludeHwnd && pop != roots[i] && IsNativeDialog32770(pop) && seen.Add(pop))
                {
                    ordered.Add(pop);
                }
            }
            for (int i = 0; i < roots.Count; i++)
            {
                if (seen.Add(roots[i])) ordered.Add(roots[i]);
            }
            return ordered;
        }

        // V19-H19: Check if any elevated Win32 #32770 dialog (UI thread or Shell worker thread) remains visible in this process
        public static bool HasVisibleNativeDialogsInProcess(IntPtr excludeHwnd)
        {
            try { return CollectVisibleNativeDialogsInProcess(excludeHwnd).Count > 0; }
            catch { return false; }
        }

        [DllImport("user32.dll")]
        private static extern IntPtr GetDlgItem(IntPtr hDlg, int nIDDlgItem);

        [DllImport("user32.dll")]
        private static extern int GetDlgCtrlID(IntPtr hwndCtl);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

        private const uint TDM_CLICK_BUTTON = 0x0466U; // WM_USER + 102
        private const uint BM_CLICK_MSG     = 0x00F5U;

        // V18-H5 / V19-H19 / V20-M11 / V21-M6: Dismiss ALL visible Win32 #32770 dialogs (classic MB_YESNO AND Vista+/Win11 TaskDialogIndirect DirectUIHWND Yes/No prompts!)
        public static int DismissAllNativeDialogsInProcess(IntPtr excludeHwnd)
        {
            int closed = 0;
            try
            {
                List<IntPtr> targets = CollectVisibleNativeDialogsInProcess(excludeHwnd);
                for (int i = 0; i < targets.Count; i++)
                {
                    IntPtr dlg = targets[i];
                    bool hasCancel = (GetDlgItem(dlg, 2) != IntPtr.Zero);
                    IntPtr noBtn = GetDlgItem(dlg, 7);
                    IntPtr ignoreBtn = GetDlgItem(dlg, 5);
                    bool hasDirectUi = false;
                    try
                    {
                        EnumChildWindows(dlg, delegate(IntPtr ch, IntPtr lp)
                        {
                            try
                            {
                                StringBuilder csb = new StringBuilder(64);
                                if (GetClassNameW(ch, csb, csb.Capacity) > 0)
                                {
                                    string cls = csb.ToString();
                                    if (string.Equals(cls, "DirectUIHWND", StringComparison.OrdinalIgnoreCase))
                                    {
                                        hasDirectUi = true;
                                    }
                                    else if (string.Equals(cls, "Button", StringComparison.OrdinalIgnoreCase))
                                    {
                                        int cid = GetDlgCtrlID(ch);
                                        if (cid == 2) hasCancel = true;
                                        else if (cid == 7 && noBtn == IntPtr.Zero) noBtn = ch;
                                        else if (cid == 5 && ignoreBtn == IntPtr.Zero) ignoreBtn = ch;
                                    }
                                }
                            }
                            catch { }
                            return true;
                        }, IntPtr.Zero);
                    }
                    catch { }

                    PostMessageW(dlg, WM_CANCELMODE, IntPtr.Zero, IntPtr.Zero);
                    if (!hasCancel)
                    {
                        if (hasDirectUi)
                        {
                            // TaskDialogIndirect Yes/No overwrite/delete confirmation: click IDNO cleanly
                            PostMessageW(dlg, TDM_CLICK_BUTTON, new IntPtr(7), IntPtr.Zero);
                        }
                        if (noBtn != IntPtr.Zero)
                        {
                            PostMessageW(noBtn, BM_CLICK_MSG, IntPtr.Zero, IntPtr.Zero);
                            PostMessageW(dlg, WM_COMMAND, new IntPtr(7), IntPtr.Zero);
                        }
                        else if (ignoreBtn != IntPtr.Zero)
                        {
                            PostMessageW(dlg, WM_COMMAND, new IntPtr(5), IntPtr.Zero);
                        }
                    }
                    PostMessageW(dlg, WM_COMMAND, new IntPtr(2), IntPtr.Zero); // IDCANCEL
                    PostMessageW(dlg, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                    closed++;
                }
            }
            catch { }
            return closed;
        }

        public static int DismissOwnedNativeDialogsOnThread(IntPtr ownerHwnd)
        {
            return DismissAllNativeDialogsInProcess(ownerHwnd);
        }

        // V19-L1: Validate strict absolute http(s) URL without control/whitespace/shell metacharacters
        internal static bool IsSafeHttpUrl(string url, out string normalizedOut)
        {
            normalizedOut = string.Empty;
            if (string.IsNullOrWhiteSpace(url)) return false;
            string clean = url.Trim();
            if (clean.Length > 2048) return false;
            for (int i = 0; i < clean.Length; i++)
            {
                char c = clean[i];
                if (char.IsControl(c) || char.IsWhiteSpace(c) || c == '"' || c == '\\' || c == '<' || c == '>') return false;
            }
            Uri u;
            if (!Uri.TryCreate(clean, UriKind.Absolute, out u) || u == null) return false;
            if (!string.Equals(u.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(u.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            if (string.IsNullOrEmpty(u.Host)) return false;
            normalizedOut = u.AbsoluteUri;
            return true;
        }

        // V18-M11 / V19-L1: Launch external http(s) URL via desktop Explorer medium-integrity COM so elevated app never spawns an Admin browser
        public static bool TryLaunchUrlNonElevated(string url)
        {
            string safeUrl;
            if (!IsSafeHttpUrl(url, out safeUrl)) return false;
            object shellWindows = null;
            object desktopWin = null;
            object doc = null;
            object shellApp = null;
            try
            {
                Type swType = Type.GetTypeFromCLSID(new Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39"), false);
                if (swType == null) return false;
                shellWindows = Activator.CreateInstance(swType);
                if (shellWindows == null) return false;
                object empty = null;
                object hwndObj = 0;
                // FindWindowSW(CSIDL_DESKTOP=0, VT_EMPTY, SWC_DESKTOP=8, out hwnd, SWFO_NEEDDISPATCH=1)
                object[] findArgs = new object[] { 0, empty, 8, hwndObj, 1 };
                System.Reflection.ParameterModifier pm = new System.Reflection.ParameterModifier(5);
                pm[3] = true;
                desktopWin = swType.InvokeMember("FindWindowSW", System.Reflection.BindingFlags.InvokeMethod, null, shellWindows, findArgs, new System.Reflection.ParameterModifier[] { pm }, null, null);
                if (desktopWin == null) return false;
                doc = desktopWin.GetType().InvokeMember("Document", System.Reflection.BindingFlags.GetProperty, null, desktopWin, null);
                if (doc == null) return false;
                shellApp = doc.GetType().InvokeMember("Application", System.Reflection.BindingFlags.GetProperty, null, doc, null);
                if (shellApp == null) return false;
                shellApp.GetType().InvokeMember("ShellExecute", System.Reflection.BindingFlags.InvokeMethod, null, shellApp, new object[] { safeUrl, "", "", "open", 1 });
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (shellApp != null) Marshal.FinalReleaseComObject(shellApp); } catch { }
                try { if (doc != null) Marshal.FinalReleaseComObject(doc); } catch { }
                try { if (desktopWin != null) Marshal.FinalReleaseComObject(desktopWin); } catch { }
                try { if (shellWindows != null) Marshal.FinalReleaseComObject(shellWindows); } catch { }
            }
        }

        // V9-M2 & V9-M4: Queries ONLY the current session's connect state (works for standard users even on hardened RDP servers where WTSEnumerateSessionsW fails)
        public static bool IsCurrentSessionActive()
        {
            IntPtr buf = IntPtr.Zero;
            int retLen = 0;
            try
            {
                if (!WTSQuerySessionInformationW(IntPtr.Zero, WTS_CURRENT_SESSION, WTSConnectState, out buf, out retLen) || buf == IntPtr.Zero || retLen < 4)
                {
                    return true;
                }
                int state = Marshal.ReadInt32(buf);
                return state == WTSActive;
            }
            catch
            {
                return true;
            }
            finally
            {
                if (buf != IntPtr.Zero) { try { WTSFreeMemory(buf); } catch { } }
            }
        }

        public static string GetOrCreateOsBootSignature()
        {
            try
            {
                string shutdownHex = "0";
                try
                {
                    using (RegistryKey wk = OpenHklm64SubKey(@"SYSTEM\CurrentControlSet\Control\Windows", false))
                    {
                        if (wk != null)
                        {
                            byte[] sdBytes = wk.GetValue("ShutdownTime") as byte[];
                            if (sdBytes != null && sdBytes.Length >= 8)
                            {
                                shutdownHex = BitConverter.ToInt64(sdBytes, 0).ToString("X16");
                            }
                        }
                    }
                }
                catch { }

                const string bootSubKey = @"SOFTWARE\Daysproject\USBLock\VolatileBoot";
                // Fast read-only path (also avoids live HKLM writes during isolated tests)
                try
                {
                    using (RegistryKey existingKey = OpenHklm64SubKey(bootSubKey, false))
                    {
                        if (existingKey != null)
                        {
                            string existingId = (existingKey.GetValue("BootSessionId") as string ?? string.Empty).Trim();
                            if (!string.IsNullOrEmpty(existingId))
                            {
                                return "VB1:" + existingId + ":" + shutdownHex;
                            }
                        }
                    }
                }
                catch { }

                if (UseIsolatedProcessIpcToken)
                {
                    return "VB1:ISOTEST:" + shutdownHex;
                }

                // Always ensure parent SOFTWARE\Daysproject\USBLock exists as NON-VOLATILE and hardened first
                try { UsbEngine.HardenSecretRegistryKey(@"SOFTWARE\Daysproject\USBLock"); } catch { }

                // V9-H6 & V10-M2: Race-free volatile key creation writing BootSessionId directly to hKey before close
                string freshId = GenerateSecureHexToken(8);
                uint disp;
                bool wroteBoot;
                if (TryCreateAdminVolatileSubKeyWithInitialValue(bootSubKey, "BootSessionId", freshId, out disp, out wroteBoot))
                {
                    if (disp == REG_CREATED_NEW_KEY)
                    {
                        if (!wroteBoot)
                        {
                            using (RegistryKey vk = OpenHklm64SubKey(bootSubKey, true))
                            {
                                if (vk != null)
                                {
                                    string curId = (vk.GetValue("BootSessionId") as string ?? string.Empty).Trim();
                                    if (!string.IsNullOrEmpty(curId)) freshId = curId;
                                    else vk.SetValue("BootSessionId", freshId, RegistryValueKind.String);
                                }
                            }
                        }
                        UsbEngine.HardenSecretRegistryKey(bootSubKey);
                        return "VB1:" + freshId + ":" + shutdownHex;
                    }
                    else
                    {
                        for (int w = 0; w < 100; w++)
                        {
                            try
                            {
                                using (RegistryKey vk = OpenHklm64SubKey(bootSubKey, false))
                                {
                                    if (vk != null)
                                    {
                                        string bootId = (vk.GetValue("BootSessionId") as string ?? string.Empty).Trim();
                                        if (!string.IsNullOrEmpty(bootId))
                                        {
                                            return "VB1:" + bootId + ":" + shutdownHex;
                                        }
                                    }
                                }
                            }
                            catch { }
                            try { Thread.Sleep(20); } catch { break; }
                        }
                        using (RegistryKey vkW = OpenHklm64SubKey(bootSubKey, true))
                        {
                            if (vkW != null)
                            {
                                string bootId = (vkW.GetValue("BootSessionId") as string ?? string.Empty).Trim();
                                if (string.IsNullOrEmpty(bootId))
                                {
                                    bootId = GenerateSecureHexToken(8);
                                    vkW.SetValue("BootSessionId", bootId, RegistryValueKind.String);
                                }
                                return "VB1:" + bootId + ":" + shutdownHex;
                            }
                        }
                    }
                }
            }
            catch { }

            try
            {
                long upMs = (long)GetTickCount64();
                long bootTicks = DateTime.UtcNow.Ticks - (upMs * TimeSpan.TicksPerMillisecond);
                long bucket = bootTicks / (TimeSpan.TicksPerMinute * 3L);
                return "TB1:" + bucket.ToString();
            }
            catch
            {
                return "0";
            }
        }

        public static bool LockActiveUserWorkstationSmart()
        {
            int curSid = 0;
            try { curSid = Process.GetCurrentProcess().SessionId; } catch { }
            if (curSid != 0)
            {
                try { return LockWorkStation(); } catch { return false; }
            }

            uint targetSid = FindActiveInteractiveSessionId();
            if (targetSid == 0 || targetSid == 0xFFFFFFFF) return false;

            // From Session 0 (SYSTEM), run rundll32 LockWorkStation using logged-in user's token
            IntPtr hUser = IntPtr.Zero;
            IntPtr hDup = IntPtr.Zero;
            PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
            try
            {
                if (WTSQueryUserToken(targetSid, out hUser) && hUser != IntPtr.Zero)
                {
                    if (DuplicateTokenEx(hUser, MAXIMUM_ALLOWED, IntPtr.Zero, 2, 1, out hDup) && hDup != IntPtr.Zero)
                    {
                        STARTUPINFO si = new STARTUPINFO();
                        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                        si.lpDesktop = @"winsta0\default";
                        si.dwFlags = STARTF_USESHOWWINDOW;
                        si.wShowWindow = 0;
                        string sysDir = Environment.SystemDirectory;
                        string rundll = Path.Combine(sysDir, "rundll32.exe");
                        StringBuilder cmd = new StringBuilder("\"" + rundll + "\" user32.dll,LockWorkStation");
                        if (CreateProcessAsUserW(hDup, rundll, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_NO_WINDOW, IntPtr.Zero, sysDir, ref si, out pi))
                        {
                            if (pi.hProcess != IntPtr.Zero) WaitForSingleObject(pi.hProcess, 1500);
                            return true;
                        }
                    }
                }
            }
            catch { }
            finally
            {
                if (pi.hThread != IntPtr.Zero) { try { CloseHandle(pi.hThread); } catch { } }
                if (pi.hProcess != IntPtr.Zero) { try { CloseHandle(pi.hProcess); } catch { } }
                if (hDup != IntPtr.Zero) { try { CloseHandle(hDup); } catch { } }
                if (hUser != IntPtr.Zero) { try { CloseHandle(hUser); } catch { } }
            }

            // Fallback: disconnect active console session (locks screen cleanly)
            try { return WTSDisconnectSession(IntPtr.Zero, (int)targetSid, false); } catch { return false; }
        }

        public static uint GetUserIdleSeconds()
        {
            try
            {
                LASTINPUTINFO lii = new LASTINPUTINFO();
                lii.cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO));
                if (GetLastInputInfo(ref lii))
                {
                    uint nowTick = unchecked((uint)Environment.TickCount);
                    uint elapsedMs = unchecked(nowTick - lii.dwTime);
                    return elapsedMs / 1000U;
                }
            }
            catch { }
            return 0U;
        }

        public static ulong GetSystemUptimeSeconds()
        {
            try { return GetTickCount64() / 1000UL; }
            catch { return 9999UL; }
        }

        public const string LocalWakeTaskName = "DaysprojectUSBLockLocalWake";

        public static string BuildLocalWakeTaskXml(string daysCsv, string timeHm)
        {
            string[] dayTagNames = new string[] { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" };
            HashSet<int> selected = new HashSet<int>();
            foreach (string tok in (daysCsv ?? string.Empty).Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int dn;
                if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) selected.Add(dn);
            }
            if (selected.Count == 0) { for (int d = 1; d <= 5; d++) selected.Add(d); }

            StringBuilder daysXml = new StringBuilder();
            for (int d = 1; d <= 7; d++)
            {
                if (selected.Contains(d)) daysXml.AppendFormat("          <{0} />\r\n", dayTagNames[d - 1]);
            }

            string rawHm = (timeHm ?? string.Empty).Trim();
            string[] hmParts = rawHm.Split(':');
            int hh, mm;
            if (hmParts.Length != 2
                || hmParts[0].Length < 1 || hmParts[0].Length > 2
                || hmParts[1].Length != 2
                || !int.TryParse(hmParts[0], out hh)
                || !int.TryParse(hmParts[1], out mm)
                || hh < 0 || hh > 23 || mm < 0 || mm > 59)
            {
                throw new ArgumentException("Format jam bangun harus HH:mm (00:00-23:59).", "timeHm");
            }
            string cleanHm = string.Format("{0:00}:{1:00}", hh, mm);
            string startBoundary = SecurityElement.Escape("2020-01-01T" + cleanHm + ":00");
            string cmdExe = SecurityElement.Escape(Path.Combine(Environment.SystemDirectory, "cmd.exe"));

            StringBuilder xml = new StringBuilder();
            xml.AppendLine("<?xml version=\"1.0\" encoding=\"UTF-16\"?>");
            xml.AppendLine("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">");
            xml.AppendLine("  <RegistrationInfo>");
            xml.AppendLine("    <Description>USB Lock Management - Jadwal Bangun Otomatis PC Lokal (Wake Timer)</Description>");
            xml.AppendLine("  </RegistrationInfo>");
            xml.AppendLine("  <Triggers>");
            xml.AppendLine("    <CalendarTrigger>");
            xml.AppendLine("      <StartBoundary>" + startBoundary + "</StartBoundary>");
            xml.AppendLine("      <Enabled>true</Enabled>");
            xml.AppendLine("      <ScheduleByWeek>");
            xml.AppendLine("        <DaysOfWeek>");
            xml.Append(daysXml.ToString());
            xml.AppendLine("        </DaysOfWeek>");
            xml.AppendLine("        <WeeksInterval>1</WeeksInterval>");
            xml.AppendLine("      </ScheduleByWeek>");
            xml.AppendLine("    </CalendarTrigger>");
            xml.AppendLine("  </Triggers>");
            xml.AppendLine("  <Principals>");
            xml.AppendLine("    <Principal id=\"Author\">");
            xml.AppendLine("      <UserId>S-1-5-18</UserId>");
            xml.AppendLine("      <RunLevel>HighestAvailable</RunLevel>");
            xml.AppendLine("    </Principal>");
            xml.AppendLine("  </Principals>");
            xml.AppendLine("  <Settings>");
            xml.AppendLine("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
            xml.AppendLine("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
            xml.AppendLine("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
            xml.AppendLine("    <AllowHardTerminate>true</AllowHardTerminate>");
            xml.AppendLine("    <StartWhenAvailable>false</StartWhenAvailable>");
            xml.AppendLine("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>");
            xml.AppendLine("    <AllowStartOnDemand>true</AllowStartOnDemand>");
            xml.AppendLine("    <Enabled>true</Enabled>");
            xml.AppendLine("    <Hidden>true</Hidden>");
            xml.AppendLine("    <WakeToRun>true</WakeToRun>");
            xml.AppendLine("    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>");
            xml.AppendLine("  </Settings>");
            xml.AppendLine("  <Actions Context=\"Author\">");
            xml.AppendLine("    <Exec>");
            xml.AppendLine("      <Command>" + cmdExe + "</Command>");
            xml.AppendLine("      <Arguments>/c exit 0</Arguments>");
            xml.AppendLine("    </Exec>");
            xml.AppendLine("  </Actions>");
            xml.AppendLine("</Task>");
            return xml.ToString();
        }

        public static void EnableActivePlanWakeTimers()
        {
            try
            {
                string pcfg = Path.Combine(Environment.SystemDirectory, "powercfg.exe");
                if (!File.Exists(pcfg)) return;
                RunShutdownExe(pcfg, "/SETACVALUEINDEX SCHEME_CURRENT SUB_SLEEP RTCWAKE 1");
                RunShutdownExe(pcfg, "/SETDCVALUEINDEX SCHEME_CURRENT SUB_SLEEP RTCWAKE 1");
                RunShutdownExe(pcfg, "/SETACTIVE SCHEME_CURRENT");
            }
            catch { }
        }

    }
}
