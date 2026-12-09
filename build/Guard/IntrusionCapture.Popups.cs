// Guard/IntrusionCapture.Popups.cs - Session-Safe Admin Broadcast 2-Way Reply Popup, Power Countdown Cancel Popup & Duplex Pipes
// Isolated WinForms/Drawing/Service file to avoid WPF namespace collisions. Strict C# 5 syntax.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

namespace Daysproject.USBLock
{
    internal static partial class IntrusionCaptureHelper
    {
        public const string PublicStateRegistrySubKey = @"SOFTWARE\Daysproject\USBLockState";
        private const string PowerCancelRegSubKey = PublicStateRegistrySubKey;
        private const string PowerCancelRegValue = "PowerPopupCancelSeq";
        private static int _powerPopupCancelGen;

        public static void EnsurePublicStateRegistryKeyAcl()
        {
            try
            {
                RegistrySecurity rs = new RegistrySecurity();
                rs.SetAccessRuleProtection(true, false);
                rs.AddAccessRule(new RegistryAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                rs.AddAccessRule(new RegistryAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                rs.AddAccessRule(new RegistryAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    RegistryRights.ReadKey,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                rs.AddAccessRule(new RegistryAccessRule(
                    new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                    RegistryRights.ReadKey,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                // V10-C1: Explicitly request RegistryRights.ChangePermissions (WRITE_DAC) so SetAccessControl succeeds!
                using (Microsoft.Win32.RegistryKey baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
                {
                    UsbEngine.ApplyRegistryKeySecurityWithWriteDac(baseKey, PowerCancelRegSubKey, rs);
                }
            }
            catch { }
        }

        // V18-M2 / V19-H6: Serialize PowerPopupCancelSeq & PendingSleepUntilUtcTicks across Service (SYSTEM) & GUI (Admins) via explicit Admin/SYSTEM ACL mutex
        internal static void WithPowerStateRegLock(Action body)
        {
            Mutex mtx = null;
            bool acquired = false;
            try
            {
                string mName = @"Global\DaysprojectUSBLockPowerSeq_" + NativeWin32.GetOrCreateAdminBootIpcToken();
                try
                {
                    MutexSecurity ms = new MutexSecurity();
                    ms.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), MutexRights.FullControl, AccessControlType.Allow));
                    ms.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), MutexRights.FullControl, AccessControlType.Allow));
                    bool createdDummy;
                    mtx = new Mutex(false, mName, out createdDummy, ms);
                }
                catch
                {
                    try { mtx = Mutex.OpenExisting(mName, MutexRights.Synchronize | MutexRights.Modify); }
                    catch { mtx = null; }
                }
                if (mtx != null)
                {
                    try { acquired = mtx.WaitOne(1500); }
                    catch (AbandonedMutexException) { acquired = true; }
                }
                body();
            }
            finally
            {
                if (acquired && mtx != null) { try { mtx.ReleaseMutex(); } catch { } }
                if (mtx != null) { try { mtx.Dispose(); } catch { } }
            }
        }

        public static void SignalCancelActivePowerPopups()
        {
            SignalCancelActivePowerPopupsAndReturnSeq();
        }

        public static int SignalCancelActivePowerPopupsAndReturnSeq()
        {
            Interlocked.Increment(ref _powerPopupCancelGen);
            int nextSeq = 0;
            WithPowerStateRegLock(delegate
            {
                try
                {
                    EnsurePublicStateRegistryKeyAcl();
                    using (Microsoft.Win32.RegistryKey baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
                    using (Microsoft.Win32.RegistryKey rk = baseKey.CreateSubKey(PowerCancelRegSubKey))
                    {
                        if (rk != null)
                        {
                            int cur = 0;
                            object v = rk.GetValue(PowerCancelRegValue, 0);
                            if (v != null) int.TryParse(v.ToString(), out cur);
                            nextSeq = (cur == int.MaxValue || cur < 0) ? 1 : (cur + 1);
                            rk.SetValue(PowerCancelRegValue, nextSeq, Microsoft.Win32.RegistryValueKind.DWord);
                        }
                    }
                }
                catch { }
            });
            return nextSeq;
        }

        public static int ReadPowerPopupCancelSeq()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
                using (Microsoft.Win32.RegistryKey rk = baseKey.OpenSubKey(PowerCancelRegSubKey, false))
                {
                    if (rk != null)
                    {
                        object v = rk.GetValue(PowerCancelRegValue, 0);
                        int seq;
                        if (v != null && int.TryParse(v.ToString(), out seq)) return seq;
                    }
                }
            }
            catch { }
            return 0;
        }

        public static void SetPendingSleepDeadline(int delaySeconds)
        {
            SetPendingSleepDeadline(delaySeconds, 0);
        }

        public static void SetPendingSleepDeadline(int delaySeconds, int cancelSeq)
        {
            WithPowerStateRegLock(delegate
            {
                try
                {
                    EnsurePublicStateRegistryKeyAcl();
                    long untilTicks = delaySeconds > 0 ? DateTime.UtcNow.AddSeconds(delaySeconds + 5).Ticks : 0L;
                    string val = untilTicks > 0L
                        ? (cancelSeq > 0 ? (cancelSeq.ToString() + ":" + untilTicks.ToString()) : untilTicks.ToString())
                        : "0";
                    using (Microsoft.Win32.RegistryKey baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
                    using (Microsoft.Win32.RegistryKey rk = baseKey.CreateSubKey(PowerCancelRegSubKey))
                    {
                        if (rk != null)
                        {
                            rk.SetValue("PendingSleepUntilUtcTicks", val, Microsoft.Win32.RegistryValueKind.String);
                        }
                    }
                }
                catch { }
            });
        }

        internal static bool ParsePendingSleepRegValue(string raw, out int seqOut, out long ticksOut)
        {
            seqOut = 0;
            ticksOut = 0L;
            if (string.IsNullOrWhiteSpace(raw)) return false;
            string s = raw.Trim();
            int colon = s.IndexOf(':');
            if (colon > 0)
            {
                int sq;
                long tk;
                if (int.TryParse(s.Substring(0, colon), out sq) && sq >= 0 &&
                    long.TryParse(s.Substring(colon + 1), out tk) && tk > 0L)
                {
                    seqOut = sq;
                    ticksOut = tk;
                    return true;
                }
                return false;
            }
            long legacyTicks;
            if (long.TryParse(s, out legacyTicks) && legacyTicks > 0L)
            {
                ticksOut = legacyTicks;
                return true;
            }
            return false;
        }

        public static void ClearPendingSleepDeadlineIfSeq(int expectedCancelSeq)
        {
            WithPowerStateRegLock(delegate
            {
                try
                {
                    EnsurePublicStateRegistryKeyAcl();
                    using (Microsoft.Win32.RegistryKey baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
                    using (Microsoft.Win32.RegistryKey rk = baseKey.CreateSubKey(PowerCancelRegSubKey))
                    {
                        if (rk != null)
                        {
                            object v = rk.GetValue("PendingSleepUntilUtcTicks", "0");
                            int curSeq;
                            long curTicks;
                            if (v != null && ParsePendingSleepRegValue(v.ToString(), out curSeq, out curTicks))
                            {
                                // V17-M9 / V18-M2: Never clobber a newer cross-process Sleep deadline whose cancelSeq differs!
                                if (curSeq == 0 || curSeq == expectedCancelSeq)
                                {
                                    rk.SetValue("PendingSleepUntilUtcTicks", "0", Microsoft.Win32.RegistryValueKind.String);
                                }
                            }
                        }
                    }
                }
                catch { }
            });
        }

        public static bool ClearAndCheckCrossProcessPendingSleep()
        {
            bool hadActive = false;
            WithPowerStateRegLock(delegate
            {
                try
                {
                    EnsurePublicStateRegistryKeyAcl();
                    using (Microsoft.Win32.RegistryKey baseKey = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
                    using (Microsoft.Win32.RegistryKey rk = baseKey.CreateSubKey(PowerCancelRegSubKey))
                    {
                        if (rk != null)
                        {
                            int seq;
                            long ticks;
                            object v = rk.GetValue("PendingSleepUntilUtcTicks", "0");
                            if (v != null && ParsePendingSleepRegValue(v.ToString(), out seq, out ticks) && ticks > DateTime.UtcNow.Ticks)
                            {
                                hadActive = true;
                            }
                            rk.SetValue("PendingSleepUntilUtcTicks", "0", Microsoft.Win32.RegistryValueKind.String);
                        }
                    }
                }
                catch { }
            });
            return hadActive;
        }

        private static float DetectPopupDpiScale()
        {
            try
            {
                using (Graphics g = Graphics.FromHwnd(IntPtr.Zero))
                {
                    if (g.DpiX >= 72f) return Math.Max(1.0f, Math.Min(3.0f, g.DpiX / 96f));
                }
            }
            catch { }
            return 1.0f;
        }

        private static int Sc(int px, float scale)
        {
            return (int)Math.Round(px * scale);
        }

        public static void PlayUnplugAlarmLocalSync()
        {
            try { System.Media.SystemSounds.Hand.Play(); } catch { }
            for (int r = 0; r < 2; r++)
            {
                try { NativeWin32.Beep(1480, 190); } catch { }
                Thread.Sleep(45);
                try { NativeWin32.Beep(980, 170); } catch { }
                Thread.Sleep(45);
            }
            try { NativeWin32.Beep(1560, 260); } catch { }
        }

        public static void PlayUnplugAlarmAsync()
        {
            if (Interlocked.CompareExchange(ref _alarmBusy, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    int curSid = 0;
                    try { curSid = Process.GetCurrentProcess().SessionId; } catch { }
                    if (curSid == 0)
                    {
                        string exePath = ResolveSelfExePathForSessionBridge();
                        if (!string.IsNullOrEmpty(exePath))
                        {
                            uint dummyExit;
                            string dummyErr;
                            if (NativeWin32.RunExeInActiveUserSessionAsLoggedInUser(exePath, "--session-alarm", 5000, true, out dummyExit, out dummyErr))
                            {
                                return;
                            }
                        }
                    }
                    PlayUnplugAlarmLocalSync();
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _alarmBusy, 0);
                }
            });
        }

        private const string MsgReplyPipePrefix = "Daysproject_USBLock_MsgReply_";
        private static int _activeMsgReplyPipes = 0;
        // Explicit non-generic duplex mask (0x00100083 = ReadData|WriteData|ReadAttributes|Synchronize), strict subset of SDDL 0x0012019B without FILE_CREATE_PIPE_INSTANCE
        internal const PipeAccessRights ClientDuplexRights =
            PipeAccessRights.ReadData | PipeAccessRights.WriteData |
            PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize;

        internal static string BuildReplyDuplexPipeSddl(string allowedUserSid)
        {
            if (string.IsNullOrWhiteSpace(allowedUserSid)) return string.Empty;
            try
            {
                SecurityIdentifier sid = new SecurityIdentifier(allowedUserSid.Trim());
                string val = sid.Value;
                if (!string.IsNullOrEmpty(val) && val.StartsWith("S-1-", StringComparison.Ordinal))
                {
                    // Explicit non-generic Read+Write (0x0012019B) without FILE_CREATE_PIPE_INSTANCE (0x00000004)
                    return "D:(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x0012019B;;;" + val + ")";
                }
            }
            catch { }
            return string.Empty;
        }

        private static bool IsValidMsgReplyPipeName(string pipeName)
        {
            if (string.IsNullOrEmpty(pipeName) || pipeName.Length > 64) return false;
            if (!pipeName.StartsWith(MsgReplyPipePrefix, StringComparison.Ordinal)) return false;
            for (int i = MsgReplyPipePrefix.Length; i < pipeName.Length; i++)
            {
                char ch = pipeName[i];
                bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
                if (!ok) return false;
            }
            return pipeName.Length > MsgReplyPipePrefix.Length;
        }

        private static string ReadBoundedDuplexLineAsync(NamedPipeServerStream srv, IntPtr helperProc, int timeoutMs, int maxBytes, out bool sawNewline)
        {
            sawNewline = false;
            byte[] acc = new byte[maxBytes];
            int total = 0;
            byte[] chunk = new byte[256];
            DateTime deadlineUtc = DateTime.UtcNow.AddMilliseconds(Math.Max(500, timeoutMs));
            while (total < maxBytes && DateTime.UtcNow < deadlineUtc)
            {
                int toRead = Math.Min(chunk.Length, maxBytes - total);
                IAsyncResult ar;
                try { ar = srv.BeginRead(chunk, 0, toRead, null, null); }
                catch { return string.Empty; }

                while (!ar.IsCompleted)
                {
                    if (DateTime.UtcNow >= deadlineUtc ||
                        (helperProc != IntPtr.Zero && NativeWin32.WaitForSingleObject(helperProc, 0) == 0))
                    {
                        try { NativeWin32.CancelIoEx(srv.SafePipeHandle, IntPtr.Zero); } catch { }
                        try { ar.AsyncWaitHandle.WaitOne(200); } catch { }
                        try { srv.EndRead(ar); } catch { }
                        return string.Empty;
                    }
                    try { if (ar.AsyncWaitHandle.WaitOne(150)) break; } catch { break; }
                }
                int got;
                try { got = srv.EndRead(ar); } catch { return string.Empty; }
                if (got <= 0) break;
                for (int i = 0; i < got; i++)
                {
                    byte b = chunk[i];
                    if (b == 10)
                    {
                        sawNewline = true;
                        return Encoding.UTF8.GetString(acc, 0, total);
                    }
                    if (b != 13 && total < maxBytes) acc[total++] = b;
                }
            }
            return string.Empty;
        }

        private static void WriteBoundedAckAndCloseReadAsync(NamedPipeServerStream srv, byte[] ack, int writeTimeoutMs)
        {
            if (srv == null || ack == null || ack.Length == 0) return;
            try
            {
                IAsyncResult wr = srv.BeginWrite(ack, 0, ack.Length, null, null);
                if (!wr.AsyncWaitHandle.WaitOne(Math.Max(500, writeTimeoutMs)))
                {
                    try { NativeWin32.CancelIoEx(srv.SafePipeHandle, IntPtr.Zero); } catch { }
                    try { wr.AsyncWaitHandle.WaitOne(200); } catch { }
                }
                try { srv.EndWrite(wr); } catch { return; }
                // Bounded EOF wait lets client finish reading ACK without infinite FlushFileBuffers hang
                byte[] eofBuf = new byte[1];
                IAsyncResult rr = srv.BeginRead(eofBuf, 0, 1, null, null);
                if (!rr.AsyncWaitHandle.WaitOne(450))
                {
                    try { NativeWin32.CancelIoEx(srv.SafePipeHandle, IntPtr.Zero); } catch { }
                    try { rr.AsyncWaitHandle.WaitOne(150); } catch { }
                }
                try { srv.EndRead(rr); } catch { }
            }
            catch { }
        }

        public static bool SendReplyOverOneShotPipe(string pipeName, string replyText)
        {
            if (!IsValidMsgReplyPipeName(pipeName)) return false;
            string clean = (replyText ?? string.Empty).Trim();
            if (clean.Length == 0) return false;
            if (clean.Length > 300) clean = clean.Substring(0, 300);
            try
            {
                using (NamedPipeClientStream cli = new NamedPipeClientStream(
                    ".", pipeName, ClientDuplexRights,
                    PipeOptions.None, TokenImpersonationLevel.Identification, HandleInheritability.None))
                {
                    cli.Connect(4500);
                    string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(clean));
                    byte[] payload = Encoding.UTF8.GetBytes("REPLY:" + b64 + "\n");
                    cli.Write(payload, 0, payload.Length);
                    cli.Flush();
                    using (StreamReader sr = new StreamReader(cli, Encoding.UTF8, false, 128, true))
                    {
                        string resp = sr.ReadLine();
                        return string.Equals((resp ?? string.Empty).Trim(), "OK", StringComparison.OrdinalIgnoreCase);
                    }
                }
            }
            catch { return false; }
        }

        private static void StartOneShotReplyPipeWorker(
            Microsoft.Win32.SafeHandles.SafePipeHandle pipeHandle,
            IntPtr helperProcessHandle,
            uint expectedPid,
            uint expectedSessionId,
            string expectedExePath,
            Func<string, bool> onReply)
        {
            try
            {
                Thread worker = new Thread(delegate()
                {
                    bool ownedByStream = false;
                    try
                    {
                        using (NamedPipeServerStream srv = new NamedPipeServerStream(PipeDirection.InOut, true, false, pipeHandle))
                        {
                            ownedByStream = true;
                            DateTime deadlineUtc = DateTime.UtcNow.AddMinutes(10);
                            int attempts = 0;
                            while (attempts < 3 && DateTime.UtcNow < deadlineUtc)
                            {
                                attempts++;
                                IAsyncResult ar = srv.BeginWaitForConnection(null, null);
                                bool connected = false;
                                while (!ar.IsCompleted)
                                {
                                    if (DateTime.UtcNow >= deadlineUtc) break;
                                    if (helperProcessHandle != IntPtr.Zero && NativeWin32.WaitForSingleObject(helperProcessHandle, 0) == 0) break;
                                    if (ar.AsyncWaitHandle.WaitOne(250)) break;
                                }
                                if (!ar.IsCompleted)
                                {
                                    try { NativeWin32.CancelIoEx(srv.SafePipeHandle, IntPtr.Zero); } catch { }
                                    try { if (!ar.AsyncWaitHandle.WaitOne(200)) { try { srv.Close(); } catch { } } } catch { }
                                    try { srv.EndWaitForConnection(ar); } catch { }
                                    break;
                                }
                                try { srv.EndWaitForConnection(ar); connected = true; } catch { break; }
                                if (!connected) break;

                                bool authorized = false;
                                try
                                {
                                    uint cliPid;
                                    string cliImg;
                                    uint cliSid;
                                    if (NativeWin32.GetNamedPipeClientProcessId(srv.SafePipeHandle, out cliPid) &&
                                        cliPid != 0 &&
                                        cliPid == expectedPid &&
                                        NativeWin32.TryGetProcessImagePathAndSession(cliPid, out cliImg, out cliSid) &&
                                        cliSid == expectedSessionId &&
                                        !string.IsNullOrEmpty(expectedExePath) &&
                                        string.Equals(Path.GetFullPath(expectedExePath), Path.GetFullPath(cliImg), StringComparison.OrdinalIgnoreCase))
                                    {
                                        authorized = true;
                                    }
                                }
                                catch { authorized = false; }

                                bool delivered = false;
                                if (authorized)
                                {
                                    try
                                    {
                                        bool sawNl;
                                        string line = ReadBoundedDuplexLineAsync(srv, helperProcessHandle, 4000, 2048, out sawNl);
                                        if (sawNl && line.StartsWith("REPLY:", StringComparison.Ordinal) && onReply != null)
                                        {
                                            string replyStr = Encoding.UTF8.GetString(Convert.FromBase64String(line.Substring(6))).Trim();
                                            if (replyStr.Length > 300) replyStr = replyStr.Substring(0, 300);
                                            if (replyStr.Length > 0)
                                            {
                                                delivered = onReply(replyStr);
                                            }
                                        }
                                        byte[] ack = Encoding.UTF8.GetBytes(delivered ? "OK\n" : "ERR\n");
                                        WriteBoundedAckAndCloseReadAsync(srv, ack, 2000);
                                    }
                                    catch { delivered = false; }
                                }
                                try { srv.Disconnect(); } catch { }
                                if (delivered || !authorized) break;
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        if (!ownedByStream && pipeHandle != null) { try { pipeHandle.Dispose(); } catch { } }
                        if (helperProcessHandle != IntPtr.Zero) { try { NativeWin32.CloseHandle(helperProcessHandle); } catch { } }
                        Interlocked.Decrement(ref _activeMsgReplyPipes);
                    }
                });
                worker.IsBackground = true;
                worker.Start();
            }
            catch
            {
                if (pipeHandle != null) { try { pipeHandle.Dispose(); } catch { } }
                if (helperProcessHandle != IntPtr.Zero) { try { NativeWin32.CloseHandle(helperProcessHandle); } catch { } }
                Interlocked.Decrement(ref _activeMsgReplyPipes);
            }
        }

        private static System.Drawing.Drawing2D.GraphicsPath BuildRoundedRectPath(Rectangle bounds, int radius)
        {
            int d = Math.Max(2, radius * 2);
            System.Drawing.Drawing2D.GraphicsPath path = new System.Drawing.Drawing2D.GraphicsPath();
            path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
            path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
            path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
            path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        public static void ShowAdminBroadcastAsync(string pcName, string messageText)
        {
            ShowAdminBroadcastAsync(pcName, messageText, null, null);
        }

        public static void ShowAdminBroadcastAsync(string pcName, string messageText, Func<string, bool> onReply, string badgeTag)
        {
            string msg = (messageText ?? string.Empty).Trim();
            if (msg.Length == 0) return;
            if (msg.Length > 1500) msg = msg.Substring(0, 1500);
            string cleanBadge = (badgeTag ?? string.Empty).Trim();
            if (cleanBadge.Length > 24) cleanBadge = cleanBadge.Substring(0, 24);

            int curSid = 0;
            try { curSid = Process.GetCurrentProcess().SessionId; } catch { }
            if (curSid == 0)
            {
                // Never spawn an interactive GUI popup as LocalSystem on the user desktop (prevents Session-0 shatter/UIPI surface):
                // prefer logged-in user token (with RunAsInvoker) + optional hardened one-shot reply pipe scoped to active user SID & helper PID
                string exePath = ResolveSelfExePathForSessionBridge();
                if (!string.IsNullOrEmpty(exePath))
                {
                    string safePcArg = string.IsNullOrEmpty(pcName) ? "-" : (pcName.Length > 96 ? pcName.Substring(0, 96) : pcName);
                    string b64Pc = (safePcArg == "-") ? "-" : Convert.ToBase64String(Encoding.UTF8.GetBytes(safePcArg));
                    string b64Msg = Convert.ToBase64String(Encoding.UTF8.GetBytes(msg));
                    string b64Badge = string.IsNullOrEmpty(cleanBadge) ? "-" : Convert.ToBase64String(Encoding.UTF8.GetBytes(cleanBadge));

                    string pipeName = "-";
                    uint expectedActiveSid = 0;
                    Microsoft.Win32.SafeHandles.SafePipeHandle pipeHandle = null;
                    bool acquiredSlot = false;
                    if (onReply != null)
                    {
                        if (Interlocked.Increment(ref _activeMsgReplyPipes) <= 4)
                        {
                            acquiredSlot = true;
                            try
                            {
                                expectedActiveSid = NativeWin32.FindActiveInteractiveSessionId();
                                string userSid = NativeWin32.TryGetSessionUserSidString(expectedActiveSid);
                                string sddl = BuildReplyDuplexPipeSddl(userSid);
                                if (!string.IsNullOrEmpty(sddl))
                                {
                                    string candPipe = MsgReplyPipePrefix + Guid.NewGuid().ToString("N");
                                    pipeHandle = NativeWin32.CreateHardenedDuplexPipeHandle(candPipe, sddl);
                                    if (pipeHandle != null && !pipeHandle.IsInvalid)
                                    {
                                        pipeName = candPipe;
                                    }
                                    else
                                    {
                                        if (pipeHandle != null) { try { pipeHandle.Dispose(); } catch { } pipeHandle = null; }
                                    }
                                }
                            }
                            catch
                            {
                                if (pipeHandle != null) { try { pipeHandle.Dispose(); } catch { } pipeHandle = null; }
                            }
                            if (pipeHandle == null)
                            {
                                Interlocked.Decrement(ref _activeMsgReplyPipes);
                                acquiredSlot = false;
                            }
                        }
                        else
                        {
                            Interlocked.Decrement(ref _activeMsgReplyPipes);
                        }
                    }

                    uint dummyExit, childPid, childSid;
                    IntPtr childProcHandle;
                    string dummyErr;
                    string helperArgs = "--session-msg " + b64Pc + " " + b64Msg + " " + pipeName + " " + b64Badge;
                    bool launched = NativeWin32.RunExeInActiveUserSessionAsLoggedInUser(
                        exePath, helperArgs, 0, false, pipeHandle != null,
                        out dummyExit, out childPid, out childSid, out childProcHandle, out dummyErr);
                    if (launched)
                    {
                        if (pipeHandle != null)
                        {
                            if (expectedActiveSid != 0 && childSid != expectedActiveSid)
                            {
                                // Fast user switch occurred between SDDL build and CreateProcessAsUserW: close orphaned pipe cleanly
                                try { pipeHandle.Dispose(); } catch { }
                                if (childProcHandle != IntPtr.Zero) { try { NativeWin32.CloseHandle(childProcHandle); } catch { } }
                                Interlocked.Decrement(ref _activeMsgReplyPipes);
                            }
                            else
                            {
                                StartOneShotReplyPipeWorker(pipeHandle, childProcHandle, childPid, childSid, exePath, onReply);
                            }
                        }
                        else if (childProcHandle != IntPtr.Zero)
                        {
                            try { NativeWin32.CloseHandle(childProcHandle); } catch { }
                        }
                        return;
                    }
                    if (childProcHandle != IntPtr.Zero) { try { NativeWin32.CloseHandle(childProcHandle); } catch { } }
                    if (pipeHandle != null) { try { pipeHandle.Dispose(); } catch { } }
                    if (acquiredSlot) Interlocked.Decrement(ref _activeMsgReplyPipes);
                }
                NativeWin32.ShowSessionMessageBoxSafe("Pesan Administrator - " + BuildVersion.AppTitle, msg, 30);
                return;
            }

            // If GUI is in a disconnected Fast-User-Switch / RDP session, deliver via WTSSendMessageW to the active session instead of an invisible desktop
            uint liveActiveSid = NativeWin32.FindActiveInteractiveSessionId();
            if (liveActiveSid != 0 && liveActiveSid != 0xFFFFFFFF && liveActiveSid != (uint)curSid)
            {
                NativeWin32.ShowSessionMessageBoxSafe("Pesan Administrator - " + BuildVersion.AppTitle, msg, 30);
                return;
            }

            Thread t = new Thread(delegate()
            {
                ShowAdminBroadcastSync(pcName, msg, onReply, cleanBadge, null);
            });
            t.IsBackground = true;
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
        }

        public static void ShowAdminBroadcastSync(string pcName, string messageText)
        {
            ShowAdminBroadcastSync(pcName, messageText, null, null, null);
        }

        public static void ShowAdminBroadcastSync(string pcName, string messageText, Func<string, bool> onReply, string badgeTag, string savePreviewPngPath)
        {
            string msg = (messageText ?? string.Empty).Trim();
            if (msg.Length == 0) return;
            bool isPreviewCapture = !string.IsNullOrEmpty(savePreviewPngPath);
            bool replyEnabled = (onReply != null);
            string tagText = string.IsNullOrWhiteSpace(badgeTag) ? "PENGUMUMAN" : badgeTag.Trim().ToUpperInvariant();
            if (tagText.Length > 20) tagText = tagText.Substring(0, 20).TrimEnd();
            bool isScheduledTag = tagText.IndexOf("JADWAL", StringComparison.OrdinalIgnoreCase) >= 0;

            float dpi = DetectPopupDpiScale();
            List<Font> ownedFonts = new List<Font>();
            System.Windows.Forms.Timer autoClose = null;
            System.Windows.Forms.Timer sentCloseTimer = null;
            Region formRegion = null;
            try
            {
                if (!isPreviewCapture)
                {
                    try { System.Media.SystemSounds.Exclamation.Play(); } catch { }
                }
                using (Form f = new Form())
                {
                    Color colBg       = Color.FromArgb(19, 23, 31);
                    Color colCard     = Color.FromArgb(13, 16, 23);
                    Color colInputBg  = Color.FromArgb(11, 14, 20);
                    Color colBorder   = Color.FromArgb(44, 52, 68);
                    Color colSubLine  = Color.FromArgb(32, 39, 52);
                    Color colAccent1  = Color.FromArgb(59, 130, 246);
                    Color colAccent2  = Color.FromArgb(6, 182, 212);
                    Color colTextMain = Color.FromArgb(245, 247, 250);
                    Color colTextBody = Color.FromArgb(219, 224, 232);
                    Color colTextMute = Color.FromArgb(139, 148, 158);
                    Color colTextDim  = Color.FromArgb(100, 112, 128);
                    Color colGreen    = Color.FromArgb(74, 222, 128);
                    Color colAmber    = Color.FromArgb(251, 191, 36);
                    Color colRed      = Color.FromArgb(248, 113, 113);

                    int padX = Sc(22, dpi);
                    int formW = Sc(556, dpi);
                    int innerW = formW - (padX * 2);
                    int msgPadX = Sc(16, dpi);
                    int msgTextW = innerW - (msgPadX * 2);

                    Font fTitle   = new Font("Segoe UI", 11.5f, FontStyle.Bold);
                    Font fMeta    = new Font("Segoe UI", 8.5f, FontStyle.Regular);
                    Font fTag     = new Font("Segoe UI", 7.5f, FontStyle.Bold);
                    Font fMsg     = new Font("Segoe UI", 10.5f, FontStyle.Regular);
                    Font fSubLbl  = new Font("Segoe UI", 8.5f, FontStyle.Bold);
                    Font fInput   = new Font("Segoe UI", 9.5f, FontStyle.Regular);
                    Font fStatus  = new Font("Segoe UI", 8.5f, FontStyle.Regular);
                    Font fBtn     = new Font("Segoe UI", 9.0f, FontStyle.Bold);
                    Font fClose   = new Font("Segoe UI", 10.0f, FontStyle.Bold);
                    ownedFonts.Add(fTitle); ownedFonts.Add(fMeta); ownedFonts.Add(fTag);
                    ownedFonts.Add(fMsg); ownedFonts.Add(fSubLbl); ownedFonts.Add(fInput);
                    ownedFonts.Add(fStatus); ownedFonts.Add(fBtn); ownedFonts.Add(fClose);

                    Rectangle work = Screen.PrimaryScreen != null ? Screen.PrimaryScreen.WorkingArea : new Rectangle(0, 0, 1280, 720);
                    int accentH = Sc(4, dpi);
                    int headerH = Sc(68, dpi);
                    int replySectionH = replyEnabled ? Sc(100, dpi) : 0;
                    int footerH = Sc(48, dpi);
                    int fixedChromeH = accentH + headerH + Sc(14, dpi) + Sc(24, dpi) + (replyEnabled ? (Sc(16, dpi) + replySectionH + Sc(14, dpi)) : Sc(16, dpi)) + footerH + Sc(8, dpi);
                    int maxMsgByScreen = Math.Max(Sc(56, dpi), (work.Height - Sc(28, dpi)) - fixedChromeH);
                    int maxMsgH = Math.Min(Sc(210, dpi), maxMsgByScreen);

                    int msgTextH = Sc(64, dpi);
                    bool needMsgScroll = false;
                    try
                    {
                        Size measured = TextRenderer.MeasureText(msg, fMsg, new Size(msgTextW, 2000), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix);
                        int rawH = measured.Height + Sc(10, dpi);
                        if (rawH > maxMsgH) needMsgScroll = true;
                        msgTextH = Math.Max(Sc(56, dpi), Math.Min(maxMsgH, rawH));
                    }
                    catch { }

                    int msgCardY = accentH + headerH + Sc(14, dpi);
                    int msgCardH = msgTextH + Sc(24, dpi);
                    int replySectionY = msgCardY + msgCardH + Sc(16, dpi);
                    int footerY = replyEnabled ? (replySectionY + replySectionH + Sc(14, dpi)) : (msgCardY + msgCardH + Sc(16, dpi));
                    int formH = footerY + footerH + Sc(8, dpi);

                    f.Text = "Pesan Administrator - " + BuildVersion.AppTitle;
                    f.FormBorderStyle = FormBorderStyle.None;
                    f.StartPosition = FormStartPosition.Manual;
                    f.TopMost = !isPreviewCapture;
                    f.ShowInTaskbar = !isPreviewCapture;
                    f.BackColor = colBg;
                    f.ForeColor = colTextMain;
                    f.Size = new Size(formW, formH);
                    if (isPreviewCapture)
                    {
                        f.Location = new Point(-12000, -12000);
                    }
                    else
                    {
                        f.Location = new Point(
                            work.Left + Math.Max(12, (work.Width - f.Width) / 2),
                            work.Top + Math.Max(12, (work.Height - f.Height) / 2));
                    }

                    int cornerR = Sc(12, dpi);
                    using (System.Drawing.Drawing2D.GraphicsPath rPath = BuildRoundedRectPath(new Rectangle(0, 0, f.Width, f.Height), cornerR))
                    {
                        formRegion = new Region(rPath);
                        f.Region = formRegion;
                    }

                    // Top cobalt-cyan accent bar
                    Panel accentBar = new Panel();
                    accentBar.Bounds = new Rectangle(0, 0, formW, accentH);
                    accentBar.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        using (System.Drawing.Drawing2D.LinearGradientBrush lg = new System.Drawing.Drawing2D.LinearGradientBrush(
                            new Rectangle(0, 0, accentBar.Width, accentBar.Height), colAccent1, colAccent2, 0f))
                        {
                            pe.Graphics.FillRectangle(lg, 0, 0, accentBar.Width, accentBar.Height);
                        }
                    };
                    f.Controls.Add(accentBar);

                    // Header drag support
                    bool dragging = false;
                    Point dragStartScreen = Point.Empty;
                    Point dragStartForm = Point.Empty;
                    MouseEventHandler onHdrDown = delegate(object ms, MouseEventArgs me)
                    {
                        if (me.Button == MouseButtons.Left)
                        {
                            dragging = true;
                            dragStartScreen = Control.MousePosition;
                            dragStartForm = f.Location;
                        }
                    };
                    MouseEventHandler onHdrMove = delegate(object ms, MouseEventArgs me)
                    {
                        if (dragging)
                        {
                            Point cur = Control.MousePosition;
                            f.Location = new Point(dragStartForm.X + (cur.X - dragStartScreen.X), dragStartForm.Y + (cur.Y - dragStartScreen.Y));
                        }
                    };
                    MouseEventHandler onHdrUp = delegate(object ms, MouseEventArgs me) { dragging = false; };

                    Panel header = new Panel();
                    header.Bounds = new Rectangle(1, accentH, formW - 2, headerH);
                    header.BackColor = colBg;
                    header.Cursor = Cursors.SizeAll;
                    header.MouseDown += onHdrDown;
                    header.MouseMove += onHdrMove;
                    header.MouseUp += onHdrUp;

                    // Crisp vector icon chip
                    int chipSize = Sc(38, dpi);
                    Panel iconChip = new Panel();
                    iconChip.Bounds = new Rectangle(padX - 1, Sc(14, dpi), chipSize, chipSize);
                    iconChip.BackColor = colBg;
                    iconChip.MouseDown += onHdrDown;
                    iconChip.MouseMove += onHdrMove;
                    iconChip.MouseUp += onHdrUp;
                    iconChip.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        pe.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                        Rectangle rc = new Rectangle(0, 0, iconChip.Width - 1, iconChip.Height - 1);
                        using (System.Drawing.Drawing2D.GraphicsPath cp = BuildRoundedRectPath(rc, Sc(9, dpi)))
                        using (SolidBrush br = new SolidBrush(Color.FromArgb(24, 37, 60)))
                        using (Pen pn = new Pen(Color.FromArgb(44, 70, 114), 1f))
                        {
                            pe.Graphics.FillPath(br, cp);
                            pe.Graphics.DrawPath(pn, cp);
                        }
                        // Speech/Announcement bubble icon
                        int m = Sc(10, dpi);
                        int iw = iconChip.Width - m * 2;
                        int ih = Sc(14, dpi);
                        Rectangle bub = new Rectangle(m, Sc(10, dpi), iw, ih);
                        using (System.Drawing.Drawing2D.GraphicsPath bp = BuildRoundedRectPath(bub, Sc(4, dpi)))
                        using (Pen ip = new Pen(Color.FromArgb(96, 165, 250), Math.Max(1.6f, 1.8f * dpi)))
                        {
                            pe.Graphics.DrawPath(ip, bp);
                            int lineY1 = bub.Top + Sc(5, dpi);
                            int lineY2 = bub.Top + Sc(9, dpi);
                            pe.Graphics.DrawLine(ip, bub.Left + Sc(4, dpi), lineY1, bub.Right - Sc(4, dpi), lineY1);
                            pe.Graphics.DrawLine(ip, bub.Left + Sc(4, dpi), lineY2, bub.Right - Sc(8, dpi), lineY2);
                            pe.Graphics.DrawLine(ip, bub.Left + Sc(4, dpi), bub.Bottom, bub.Left + Sc(2, dpi), bub.Bottom + Sc(4, dpi));
                            pe.Graphics.DrawLine(ip, bub.Left + Sc(2, dpi), bub.Bottom + Sc(4, dpi), bub.Left + Sc(8, dpi), bub.Bottom);
                        }
                    };
                    header.Controls.Add(iconChip);

                    int titleX = padX + chipSize + Sc(12, dpi);
                    int closeBtnSize = Sc(26, dpi);
                    int closeBtnX = header.Width - padX - closeBtnSize + 2;

                    Size tagSz = TextRenderer.MeasureText(tagText, fTag);
                    int tagW = tagSz.Width + Sc(16, dpi);
                    int tagH = Sc(22, dpi);
                    int tagX = closeBtnX - tagW - Sc(8, dpi);
                    int titleMaxW = Math.Max(Sc(160, dpi), tagX - titleX - Sc(8, dpi));

                    Label lblTitle = new Label();
                    lblTitle.Text = "Pesan dari Administrator IT";
                    lblTitle.Font = fTitle;
                    lblTitle.ForeColor = colTextMain;
                    lblTitle.BackColor = Color.Transparent;
                    lblTitle.AutoSize = false;
                    lblTitle.AutoEllipsis = true;
                    lblTitle.Bounds = new Rectangle(titleX, Sc(11, dpi), titleMaxW, Sc(26, dpi));
                    lblTitle.MouseDown += onHdrDown;
                    lblTitle.MouseMove += onHdrMove;
                    lblTitle.MouseUp += onHdrUp;
                    header.Controls.Add(lblTitle);

                    string safePc = string.IsNullOrEmpty(pcName) ? Environment.MachineName : pcName;
                    Label lblMeta = new Label();
                    lblMeta.UseMnemonic = false;
                    lblMeta.Text = string.Format("PC: {0}  ·  {1}", safePc, DateTime.Now.ToString("HH:mm"));
                    lblMeta.Font = fMeta;
                    lblMeta.ForeColor = colTextMute;
                    lblMeta.BackColor = Color.Transparent;
                    lblMeta.AutoSize = false;
                    lblMeta.AutoEllipsis = true;
                    lblMeta.Bounds = new Rectangle(titleX, Sc(36, dpi), titleMaxW, Sc(18, dpi));
                    lblMeta.MouseDown += onHdrDown;
                    lblMeta.MouseMove += onHdrMove;
                    lblMeta.MouseUp += onHdrUp;
                    header.Controls.Add(lblMeta);

                    // Tag pill (PENGUMUMAN / JADWAL OTOMATIS)
                    Panel pillTag = new Panel();
                    pillTag.Bounds = new Rectangle(tagX, Sc(22, dpi), tagW, tagH);
                    pillTag.BackColor = colBg;
                    pillTag.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        pe.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                        Color pBg = isScheduledTag ? Color.FromArgb(46, 36, 16) : Color.FromArgb(21, 36, 59);
                        Color pBd = isScheduledTag ? Color.FromArgb(113, 81, 24) : Color.FromArgb(41, 69, 114);
                        Color pFg = isScheduledTag ? Color.FromArgb(253, 211, 77) : Color.FromArgb(147, 197, 253);
                        Rectangle rc = new Rectangle(0, 0, pillTag.Width - 1, pillTag.Height - 1);
                        using (System.Drawing.Drawing2D.GraphicsPath pp = BuildRoundedRectPath(rc, Sc(10, dpi)))
                        using (SolidBrush br = new SolidBrush(pBg))
                        using (Pen pn = new Pen(pBd, 1f))
                        {
                            pe.Graphics.FillPath(br, pp);
                            pe.Graphics.DrawPath(pn, pp);
                        }
                        TextRenderer.DrawText(pe.Graphics, tagText, fTag, new Rectangle(0, 0, pillTag.Width, pillTag.Height), pFg, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
                    };
                    header.Controls.Add(pillTag);

                    bool sendingReply = false;
                    Button btnCloseX = new Button();
                    btnCloseX.Text = "×";
                    btnCloseX.Font = fClose;
                    btnCloseX.FlatStyle = FlatStyle.Flat;
                    btnCloseX.FlatAppearance.BorderSize = 0;
                    btnCloseX.FlatAppearance.MouseOverBackColor = Color.FromArgb(35, 42, 56);
                    btnCloseX.BackColor = colBg;
                    btnCloseX.ForeColor = colTextMute;
                    btnCloseX.Cursor = Cursors.Hand;
                    btnCloseX.TabStop = false;
                    btnCloseX.Bounds = new Rectangle(closeBtnX, Sc(20, dpi), closeBtnSize, closeBtnSize);
                    btnCloseX.Click += delegate { if (!sendingReply) f.Close(); };
                    header.Controls.Add(btnCloseX);

                    // Header bottom divider
                    header.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        using (Pen dp = new Pen(colSubLine, 1f))
                        {
                            pe.Graphics.DrawLine(dp, 0, header.Height - 1, header.Width, header.Height - 1);
                        }
                    };
                    f.Controls.Add(header);

                    // Recessed message card
                    Panel msgCard = new Panel();
                    msgCard.Bounds = new Rectangle(padX, msgCardY, innerW, msgCardH);
                    msgCard.BackColor = colCard;
                    msgCard.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        pe.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                        Rectangle rc = new Rectangle(0, 0, msgCard.Width - 1, msgCard.Height - 1);
                        using (System.Drawing.Drawing2D.GraphicsPath mp = BuildRoundedRectPath(rc, Sc(8, dpi)))
                        using (SolidBrush br = new SolidBrush(colCard))
                        using (Pen pn = new Pen(Color.FromArgb(34, 41, 56), 1f))
                        {
                            pe.Graphics.FillPath(br, mp);
                            pe.Graphics.DrawPath(pn, mp);
                        }
                    };

                    TextBox txtMsgView = new TextBox();
                    txtMsgView.Multiline = true;
                    txtMsgView.ReadOnly = true;
                    txtMsgView.BorderStyle = BorderStyle.None;
                    txtMsgView.BackColor = colCard;
                    txtMsgView.ForeColor = colTextBody;
                    txtMsgView.Font = fMsg;
                    txtMsgView.WordWrap = true;
                    txtMsgView.ScrollBars = needMsgScroll ? ScrollBars.Vertical : ScrollBars.None;
                    txtMsgView.TabStop = false;
                    txtMsgView.Text = msg.Replace("\r\n", "\n").Replace("\n", Environment.NewLine);
                    txtMsgView.Bounds = new Rectangle(msgPadX, Sc(12, dpi), msgTextW, msgTextH);
                    txtMsgView.KeyDown += delegate(object ks, KeyEventArgs ke) { if (ke.Control && ke.KeyCode == Keys.A) { txtMsgView.SelectAll(); ke.SuppressKeyPress = true; } };
                    msgCard.Controls.Add(txtMsgView);
                    f.Controls.Add(msgCard);

                    // Footer status + action buttons
                    int remainingSecs = 90;
                    bool countdownPaused = false;
                    bool replyDelivered = false;

                    Label lblStatus = new Label();
                    lblStatus.UseMnemonic = false;
                    lblStatus.Font = fStatus;
                    lblStatus.ForeColor = colTextDim;
                    lblStatus.BackColor = Color.Transparent;
                    lblStatus.AutoSize = false;
                    lblStatus.AutoEllipsis = true;
                    lblStatus.Text = isPreviewCapture
                        ? "Tutup otomatis dalam 90 dtk"
                        : string.Format("Tutup otomatis dalam {0} dtk", remainingSecs);

                    int btnH = Sc(34, dpi);
                    int btnSendW = replyEnabled ? Sc(126, dpi) : 0;
                    int btnOkW = Sc(96, dpi);
                    int btnGap = replyEnabled ? Sc(8, dpi) : 0;
                    int rightEdge = formW - padX;

                    int statusW = Math.Max(Sc(120, dpi), rightEdge - padX - btnSendW - btnOkW - btnGap - Sc(12, dpi));
                    lblStatus.Bounds = new Rectangle(padX, footerY + Sc(10, dpi), statusW, Sc(22, dpi));
                    f.Controls.Add(lblStatus);

                    Button btnOk = new Button();
                    btnOk.Text = "Mengerti";
                    btnOk.Font = fBtn;
                    btnOk.FlatStyle = FlatStyle.Flat;
                    btnOk.FlatAppearance.BorderSize = 1;
                    btnOk.FlatAppearance.BorderColor = replyEnabled ? Color.FromArgb(52, 62, 80) : Color.FromArgb(203, 213, 225);
                    btnOk.FlatAppearance.MouseOverBackColor = replyEnabled ? Color.FromArgb(35, 42, 56) : Color.FromArgb(241, 245, 249);
                    btnOk.BackColor = replyEnabled ? Color.FromArgb(27, 33, 45) : Color.FromArgb(228, 232, 238);
                    btnOk.ForeColor = replyEnabled ? Color.FromArgb(212, 219, 230) : Color.FromArgb(15, 18, 25);
                    btnOk.Cursor = Cursors.Hand;
                    btnOk.Size = new Size(btnOkW, btnH);
                    btnOk.Location = new Point(rightEdge - btnSendW - btnGap - btnOkW, footerY + Sc(4, dpi));
                    btnOk.Click += delegate { if (!sendingReply) f.Close(); };
                    f.Controls.Add(btnOk);

                    TextBox txtReply = null;
                    Button btnSend = null;
                    Label lblReplyCount = null;
                    bool replyFocused = false;
                    bool placeholderActive = true;
                    const string replyPlaceholder = "Tulis balasan ke Admin...";

                    if (replyEnabled)
                    {
                        Label lblReplyHdr = new Label();
                        lblReplyHdr.Text = "Balas ke Administrator";
                        lblReplyHdr.Font = fSubLbl;
                        lblReplyHdr.ForeColor = Color.FromArgb(160, 174, 192);
                        lblReplyHdr.BackColor = Color.Transparent;
                        lblReplyHdr.AutoSize = true;
                        lblReplyHdr.Location = new Point(padX, replySectionY);
                        f.Controls.Add(lblReplyHdr);

                        lblReplyCount = new Label();
                        lblReplyCount.Text = "0 / 300";
                        lblReplyCount.Font = fStatus;
                        lblReplyCount.ForeColor = colTextDim;
                        lblReplyCount.BackColor = Color.Transparent;
                        lblReplyCount.TextAlign = ContentAlignment.MiddleRight;
                        lblReplyCount.AutoSize = false;
                        lblReplyCount.Bounds = new Rectangle(rightEdge - Sc(72, dpi), replySectionY, Sc(72, dpi), Sc(18, dpi));
                        f.Controls.Add(lblReplyCount);

                        Panel replyWrap = new Panel();
                        replyWrap.Bounds = new Rectangle(padX, replySectionY + Sc(22, dpi), innerW, Sc(74, dpi));
                        replyWrap.BackColor = colInputBg;
                        replyWrap.Cursor = Cursors.IBeam;
                        replyWrap.Paint += delegate(object ps, PaintEventArgs pe)
                        {
                            pe.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                            Rectangle rc = new Rectangle(0, 0, replyWrap.Width - 1, replyWrap.Height - 1);
                            using (System.Drawing.Drawing2D.GraphicsPath rp = BuildRoundedRectPath(rc, Sc(8, dpi)))
                            using (SolidBrush br = new SolidBrush(colInputBg))
                            using (Pen pn = new Pen(replyFocused ? colAccent1 : colBorder, replyFocused ? 1.5f : 1f))
                            {
                                pe.Graphics.FillPath(br, rp);
                                pe.Graphics.DrawPath(pn, rp);
                            }
                        };

                        txtReply = new TextBox();
                        txtReply.Multiline = true;
                        txtReply.BorderStyle = BorderStyle.None;
                        txtReply.BackColor = colInputBg;
                        txtReply.ForeColor = colTextDim;
                        txtReply.Font = fInput;
                        txtReply.MaxLength = 300;
                        txtReply.WordWrap = true;
                        txtReply.ScrollBars = ScrollBars.None;
                        txtReply.Text = replyPlaceholder;
                        txtReply.Bounds = new Rectangle(Sc(12, dpi), Sc(10, dpi), innerW - Sc(24, dpi), Sc(54, dpi));
                        replyWrap.Click += delegate { if (txtReply != null && !txtReply.ReadOnly) txtReply.Focus(); };

                        Action pauseCountdown = delegate
                        {
                            if (!countdownPaused)
                            {
                                countdownPaused = true;
                                if (autoClose != null) autoClose.Stop();
                                if (!sendingReply && !replyDelivered)
                                {
                                    lblStatus.ForeColor = colTextMute;
                                    lblStatus.Text = "Tekan Enter untuk kirim";
                                }
                            }
                        };

                        txtReply.Enter += delegate
                        {
                            replyFocused = true;
                            if (placeholderActive)
                            {
                                placeholderActive = false;
                                txtReply.Text = string.Empty;
                                txtReply.ForeColor = colTextMain;
                            }
                            pauseCountdown();
                            replyWrap.Invalidate();
                        };
                        txtReply.Leave += delegate
                        {
                            replyFocused = false;
                            if (string.IsNullOrEmpty(txtReply.Text))
                            {
                                placeholderActive = true;
                                txtReply.ForeColor = colTextDim;
                                txtReply.Text = replyPlaceholder;
                            }
                            replyWrap.Invalidate();
                        };
                        txtReply.TextChanged += delegate
                        {
                            if (placeholderActive) return;
                            pauseCountdown();
                            int len = txtReply.Text.Length;
                            lblReplyCount.Text = string.Format("{0} / 300", len);
                            lblReplyCount.ForeColor = (len >= 270) ? colAmber : colTextDim;
                        };
                        replyWrap.Controls.Add(txtReply);
                        f.Controls.Add(replyWrap);

                        btnSend = new Button();
                        btnSend.Text = "Kirim Balasan";
                        btnSend.Font = fBtn;
                        btnSend.FlatStyle = FlatStyle.Flat;
                        btnSend.FlatAppearance.BorderSize = 1;
                        btnSend.FlatAppearance.BorderColor = Color.FromArgb(59, 130, 246);
                        btnSend.FlatAppearance.MouseOverBackColor = Color.FromArgb(29, 78, 216);
                        btnSend.BackColor = Color.FromArgb(37, 99, 235);
                        btnSend.ForeColor = Color.White;
                        btnSend.Cursor = Cursors.Hand;
                        btnSend.Size = new Size(btnSendW, btnH);
                        btnSend.Location = new Point(rightEdge - btnSendW, footerY + Sc(4, dpi));
                        f.Controls.Add(btnSend);

                        Action doSendReply = delegate
                        {
                            if (sendingReply || replyDelivered) return;
                            string textToSend = placeholderActive ? string.Empty : (txtReply.Text ?? string.Empty).Trim();
                            if (textToSend.Length == 0)
                            {
                                pauseCountdown();
                                lblStatus.ForeColor = colAmber;
                                lblStatus.Text = "Tulis balasan dulu.";
                                txtReply.Focus();
                                return;
                            }
                            sendingReply = true;
                            pauseCountdown();
                            txtReply.ReadOnly = true;
                            btnSend.Enabled = false;
                            btnSend.BackColor = Color.FromArgb(30, 41, 59);
                            btnSend.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
                            btnSend.ForeColor = Color.FromArgb(148, 163, 184);
                            btnSend.Text = "Mengirim...";
                            btnOk.Enabled = false;
                            lblStatus.ForeColor = Color.FromArgb(147, 197, 253);
                            lblStatus.Text = "Mengirim balasan...";

                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                bool sentOk = false;
                                try { sentOk = onReply(textToSend); } catch { sentOk = false; }
                                try
                                {
                                    if (!f.IsDisposed && f.IsHandleCreated)
                                    {
                                        f.BeginInvoke(new Action(delegate
                                        {
                                            if (f.IsDisposed) return;
                                            sendingReply = false;
                                            btnOk.Enabled = true;
                                            if (sentOk)
                                            {
                                                replyDelivered = true;
                                                btnSend.Text = "Terkirim ✓";
                                                btnSend.BackColor = Color.FromArgb(22, 68, 42);
                                                btnSend.FlatAppearance.BorderColor = Color.FromArgb(34, 130, 74);
                                                btnSend.ForeColor = colGreen;
                                                btnOk.Text = "Tutup";
                                                lblStatus.ForeColor = colGreen;
                                                lblStatus.Text = "✓ Balasan terkirim";
                                                sentCloseTimer = new System.Windows.Forms.Timer();
                                                sentCloseTimer.Interval = 1400;
                                                sentCloseTimer.Tick += delegate
                                                {
                                                    sentCloseTimer.Stop();
                                                    try { f.Close(); } catch { }
                                                };
                                                sentCloseTimer.Start();
                                            }
                                            else
                                            {
                                                txtReply.ReadOnly = false;
                                                btnSend.Enabled = true;
                                                btnSend.BackColor = Color.FromArgb(37, 99, 235);
                                                btnSend.FlatAppearance.BorderColor = Color.FromArgb(59, 130, 246);
                                                btnSend.ForeColor = Color.White;
                                                btnSend.Text = "Kirim Balasan";
                                                lblStatus.ForeColor = colRed;
                                                lblStatus.Text = "Gagal mengirim. Coba lagi.";
                                                txtReply.Focus();
                                            }
                                        }));
                                    }
                                }
                                catch { }
                            });
                        };

                        btnSend.Click += delegate { doSendReply(); };
                        txtReply.KeyDown += delegate(object ks, KeyEventArgs ke)
                        {
                            if (ke.Control && ke.KeyCode == Keys.A)
                            {
                                if (!placeholderActive) txtReply.SelectAll();
                                ke.SuppressKeyPress = true;
                                return;
                            }
                            if (ke.KeyCode == Keys.Enter && !ke.Shift)
                            {
                                ke.SuppressKeyPress = true;
                                doSendReply();
                            }
                        };
                    }

                    // Subtle outer rounded border
                    f.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        pe.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                        Rectangle rc = new Rectangle(0, 0, f.Width - 1, f.Height - 1);
                        using (System.Drawing.Drawing2D.GraphicsPath bp = BuildRoundedRectPath(rc, cornerR))
                        using (Pen p = new Pen(colBorder, 1.2f))
                        {
                            pe.Graphics.DrawPath(p, bp);
                        }
                    };

                    DateTime shownUtc = DateTime.UtcNow;
                    f.FormClosing += delegate(object cs, FormClosingEventArgs ce)
                    {
                        if (sendingReply && ce.CloseReason == CloseReason.UserClosing) ce.Cancel = true;
                    };

                    f.KeyPreview = true;
                    f.KeyDown += delegate(object ks, KeyEventArgs ke)
                    {
                        if ((DateTime.UtcNow - shownUtc).TotalMilliseconds < 900.0) return;
                        if (ke.KeyCode == Keys.Escape && !sendingReply)
                        {
                            f.Close();
                        }
                        else if (!replyEnabled && ke.KeyCode == Keys.Enter)
                        {
                            f.Close();
                        }
                    };

                    if (isPreviewCapture)
                    {
                        f.Show();
                        f.PerformLayout();
                        f.ActiveControl = null;
                        f.Refresh();
                        using (Bitmap bmp = new Bitmap(f.Width, f.Height))
                        {
                            f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                            bmp.Save(savePreviewPngPath, System.Drawing.Imaging.ImageFormat.Png);
                        }
                        f.Close();
                        return;
                    }

                    f.Shown += delegate
                    {
                        shownUtc = DateTime.UtcNow;
                        f.ActiveControl = null;
                    };

                    autoClose = new System.Windows.Forms.Timer();
                    autoClose.Interval = 1000;
                    autoClose.Tick += delegate
                    {
                        if (countdownPaused || sendingReply || replyDelivered)
                        {
                            autoClose.Stop();
                            return;
                        }
                        remainingSecs--;
                        if (remainingSecs <= 0)
                        {
                            autoClose.Stop();
                            try { f.Close(); } catch { }
                            return;
                        }
                        lblStatus.Text = string.Format("Tutup otomatis dalam {0} dtk", remainingSecs);
                    };
                    autoClose.Start();

                    Application.Run(f);
                }
            }
            catch { }
            finally
            {
                if (autoClose != null) { try { autoClose.Stop(); autoClose.Dispose(); } catch { } }
                if (sentCloseTimer != null) { try { sentCloseTimer.Stop(); sentCloseTimer.Dispose(); } catch { } }
                if (formRegion != null) { try { formRegion.Dispose(); } catch { } }
                for (int i = 0; i < ownedFonts.Count; i++) { try { ownedFonts[i].Dispose(); } catch { } }
            }
        }

        private const string PwrCancelPipePrefix = "Daysproject_USBLock_PwrCancel_";
        private static int _activePwrCancelPipes = 0;

        private static bool IsValidPwrCancelPipeName(string pipeName)
        {
            if (string.IsNullOrEmpty(pipeName) || pipeName.Length > 68) return false;
            if (!pipeName.StartsWith(PwrCancelPipePrefix, StringComparison.Ordinal)) return false;
            for (int i = PwrCancelPipePrefix.Length; i < pipeName.Length; i++)
            {
                char ch = pipeName[i];
                bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
                if (!ok) return false;
            }
            return pipeName.Length > PwrCancelPipePrefix.Length;
        }

        public static bool SendPowerCancelOverOneShotPipe(string pipeName, string reasonText)
        {
            if (!IsValidPwrCancelPipeName(pipeName)) return false;
            string clean, vErr;
            if (!UsbEngine.TryValidatePowerCancelReason(reasonText, out clean, out vErr)) return false;
            try
            {
                using (NamedPipeClientStream cli = new NamedPipeClientStream(
                    ".", pipeName, ClientDuplexRights,
                    PipeOptions.None, TokenImpersonationLevel.Identification, HandleInheritability.None))
                {
                    cli.Connect(4500);
                    string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(clean));
                    byte[] payload = Encoding.UTF8.GetBytes("CANCEL:" + b64 + "\n");
                    cli.Write(payload, 0, payload.Length);
                    cli.Flush();
                    using (StreamReader sr = new StreamReader(cli, Encoding.UTF8, false, 128, true))
                    {
                        string resp = sr.ReadLine();
                        return string.Equals((resp ?? string.Empty).Trim(), "OK", StringComparison.OrdinalIgnoreCase);
                    }
                }
            }
            catch { return false; }
        }

        private static void StartOneShotPowerCancelPipeWorker(
            SafePipeHandle pipeHandle,
            IntPtr helperProcessHandle,
            uint expectedPid,
            uint expectedSessionId,
            string expectedExePath,
            int lifetimeSecs,
            int expectedLaunchSeq,
            Func<string, bool> onUserCancel)
        {
            try
            {
                Thread worker = new Thread(delegate()
                {
                    bool ownedByStream = false;
                    try
                    {
                        using (NamedPipeServerStream srv = new NamedPipeServerStream(PipeDirection.InOut, true, false, pipeHandle))
                        {
                            ownedByStream = true;
                            DateTime deadlineUtc = DateTime.UtcNow.AddSeconds(Math.Max(60, lifetimeSecs + 45));
                            int attempts = 0;
                            while (attempts < 3 && DateTime.UtcNow < deadlineUtc && ReadPowerPopupCancelSeq() == expectedLaunchSeq)
                            {
                                attempts++;
                                IAsyncResult ar = srv.BeginWaitForConnection(null, null);
                                bool connected = false;
                                while (!ar.IsCompleted)
                                {
                                    if (DateTime.UtcNow >= deadlineUtc || ReadPowerPopupCancelSeq() != expectedLaunchSeq) break;
                                    if (helperProcessHandle != IntPtr.Zero && NativeWin32.WaitForSingleObject(helperProcessHandle, 0) == 0) break;
                                    if (ar.AsyncWaitHandle.WaitOne(250)) break;
                                }
                                if (!ar.IsCompleted)
                                {
                                    try { NativeWin32.CancelIoEx(srv.SafePipeHandle, IntPtr.Zero); } catch { }
                                    try { if (!ar.AsyncWaitHandle.WaitOne(200)) { try { srv.Close(); } catch { } } } catch { }
                                    try { srv.EndWaitForConnection(ar); } catch { }
                                    break;
                                }
                                try { srv.EndWaitForConnection(ar); connected = true; } catch { break; }
                                if (!connected) break;

                                bool authorized = false;
                                try
                                {
                                    uint cliPid;
                                    string cliImg;
                                    uint cliSid;
                                    if (ReadPowerPopupCancelSeq() == expectedLaunchSeq &&
                                        NativeWin32.GetNamedPipeClientProcessId(srv.SafePipeHandle, out cliPid) &&
                                        cliPid != 0 &&
                                        cliPid == expectedPid &&
                                        NativeWin32.TryGetProcessImagePathAndSession(cliPid, out cliImg, out cliSid) &&
                                        cliSid == expectedSessionId &&
                                        !string.IsNullOrEmpty(expectedExePath) &&
                                        string.Equals(Path.GetFullPath(expectedExePath), Path.GetFullPath(cliImg), StringComparison.OrdinalIgnoreCase))
                                    {
                                        authorized = true;
                                    }
                                }
                                catch { authorized = false; }

                                bool cancelled = false;
                                if (authorized)
                                {
                                    try
                                    {
                                        bool sawNl;
                                        string line = ReadBoundedDuplexLineAsync(srv, helperProcessHandle, 4000, 2048, out sawNl);
                                        if (sawNl && line.StartsWith("CANCEL:", StringComparison.Ordinal) && onUserCancel != null &&
                                            ReadPowerPopupCancelSeq() == expectedLaunchSeq)
                                        {
                                            string reasonStr = Encoding.UTF8.GetString(Convert.FromBase64String(line.Substring(7))).Trim();
                                            string cleanReason, vErr;
                                            if (UsbEngine.TryValidatePowerCancelReason(reasonStr, out cleanReason, out vErr))
                                            {
                                                cancelled = onUserCancel(cleanReason);
                                            }
                                        }
                                        byte[] ack = Encoding.UTF8.GetBytes(cancelled ? "OK\n" : "ERR\n");
                                        WriteBoundedAckAndCloseReadAsync(srv, ack, 2000);
                                    }
                                    catch { cancelled = false; }
                                }
                                try { srv.Disconnect(); } catch { }
                                if (cancelled || !authorized) break;
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        if (!ownedByStream && pipeHandle != null) { try { pipeHandle.Dispose(); } catch { } }
                        if (helperProcessHandle != IntPtr.Zero) { try { NativeWin32.CloseHandle(helperProcessHandle); } catch { } }
                        Interlocked.Decrement(ref _activePwrCancelPipes);
                    }
                });
                worker.IsBackground = true;
                worker.Start();
            }
            catch
            {
                if (pipeHandle != null) { try { pipeHandle.Dispose(); } catch { } }
                if (helperProcessHandle != IntPtr.Zero) { try { NativeWin32.CloseHandle(helperProcessHandle); } catch { } }
                Interlocked.Decrement(ref _activePwrCancelPipes);
            }
        }

        public static void ShowPowerWarningAsync(string pcName, string action, int delaySeconds, string messageText)
        {
            ShowPowerWarningAsync(pcName, action, delaySeconds, messageText, ReadPowerPopupCancelSeq(), null);
        }

        public static void ShowPowerWarningAsync(string pcName, string action, int delaySeconds, string messageText, int launchSeq)
        {
            ShowPowerWarningAsync(pcName, action, delaySeconds, messageText, launchSeq, null);
        }

        public static void ShowPowerWarningAsync(string pcName, string action, int delaySeconds, string messageText, int launchSeq, Func<string, bool> onUserCancel)
        {
            string normAct = string.Equals(action, "Restart", StringComparison.OrdinalIgnoreCase)
                ? "Restart"
                : (string.Equals(action, "Sleep", StringComparison.OrdinalIgnoreCase) ? "Sleep" : "Shutdown");
            int secs = delaySeconds < 1 ? 1 : (delaySeconds > 300 ? 300 : delaySeconds);
            string msg = (messageText ?? string.Empty).Trim();

            if (ReadPowerPopupCancelSeq() != launchSeq) return;
            int curSid = 0;
            try { curSid = Process.GetCurrentProcess().SessionId; } catch { }
            if (curSid == 0)
            {
                string exePath = ResolveSelfExePathForSessionBridge();
                if (!string.IsNullOrEmpty(exePath))
                {
                    string b64Pc = string.IsNullOrEmpty(pcName) ? "-" : Convert.ToBase64String(Encoding.UTF8.GetBytes(pcName));
                    string b64Msg = string.IsNullOrEmpty(msg) ? "-" : Convert.ToBase64String(Encoding.UTF8.GetBytes(msg));
                    string cancelPipeName = "-";
                    uint expectedActiveSid = 0;
                    SafePipeHandle cancelPipeHandle = null;
                    bool acquiredSlot = false;
                    if (onUserCancel != null)
                    {
                        if (Interlocked.Increment(ref _activePwrCancelPipes) <= 4)
                        {
                            acquiredSlot = true;
                            try
                            {
                                expectedActiveSid = NativeWin32.FindActiveInteractiveSessionId();
                                string userSid = NativeWin32.TryGetSessionUserSidString(expectedActiveSid);
                                string sddl = BuildReplyDuplexPipeSddl(userSid);
                                if (!string.IsNullOrEmpty(sddl))
                                {
                                    string candPipe = PwrCancelPipePrefix + Guid.NewGuid().ToString("N");
                                    cancelPipeHandle = NativeWin32.CreateHardenedDuplexPipeHandle(candPipe, sddl);
                                    if (cancelPipeHandle != null && !cancelPipeHandle.IsInvalid)
                                    {
                                        cancelPipeName = candPipe;
                                    }
                                    else
                                    {
                                        if (cancelPipeHandle != null) { try { cancelPipeHandle.Dispose(); } catch { } cancelPipeHandle = null; }
                                    }
                                }
                            }
                            catch
                            {
                                if (cancelPipeHandle != null) { try { cancelPipeHandle.Dispose(); } catch { } cancelPipeHandle = null; }
                            }
                            if (cancelPipeHandle == null)
                            {
                                Interlocked.Decrement(ref _activePwrCancelPipes);
                                acquiredSlot = false;
                            }
                        }
                        else
                        {
                            Interlocked.Decrement(ref _activePwrCancelPipes);
                        }
                    }

                    uint dummyExit, childPid, childSid;
                    IntPtr childProcHandle;
                    string dummyErr;
                    string helperArgs = string.Format("--session-power {0} {1} {2} {3} {4} {5}", b64Pc, normAct, secs, b64Msg, launchSeq, cancelPipeName);
                    bool launched = NativeWin32.RunExeInActiveUserSessionAsLoggedInUser(
                        exePath, helperArgs, 0, false, cancelPipeHandle != null,
                        out dummyExit, out childPid, out childSid, out childProcHandle, out dummyErr);
                    if (launched)
                    {
                        if (cancelPipeHandle != null)
                        {
                            if (expectedActiveSid != 0 && childSid != expectedActiveSid)
                            {
                                try { cancelPipeHandle.Dispose(); } catch { }
                                if (childProcHandle != IntPtr.Zero) { try { NativeWin32.CloseHandle(childProcHandle); } catch { } }
                                Interlocked.Decrement(ref _activePwrCancelPipes);
                            }
                            else
                            {
                                StartOneShotPowerCancelPipeWorker(cancelPipeHandle, childProcHandle, childPid, childSid, exePath, secs, launchSeq, onUserCancel);
                            }
                        }
                        else if (childProcHandle != IntPtr.Zero)
                        {
                            try { NativeWin32.CloseHandle(childProcHandle); } catch { }
                        }
                        return;
                    }
                    if (childProcHandle != IntPtr.Zero) { try { NativeWin32.CloseHandle(childProcHandle); } catch { } }
                    if (cancelPipeHandle != null) { try { cancelPipeHandle.Dispose(); } catch { } }
                    if (acquiredSlot) Interlocked.Decrement(ref _activePwrCancelPipes);
                }
                string actLbl = normAct == "Restart" ? "di-restart" : (normAct == "Sleep" ? "masuk mode Tidur (Sleep)" : "dimatikan");
                string fallbackBody = string.IsNullOrEmpty(msg)
                    ? string.Format("PC akan {0} dalam {1} detik. Segera simpan pekerjaan Anda.", actLbl, secs)
                    : string.Format("{0}\n\nPC akan {1} dalam {2} detik.", msg, actLbl, secs);
                NativeWin32.ShowSessionMessageBoxSafe("Peringatan Daya PC - " + BuildVersion.AppTitle, fallbackBody, Math.Max(5, secs));
                return;
            }

            // Disconnected Fast-User-Switch / RDP GUI fallback: alert active interactive session
            uint liveActiveSidPwr = NativeWin32.FindActiveInteractiveSessionId();
            if (liveActiveSidPwr != 0 && liveActiveSidPwr != 0xFFFFFFFF && liveActiveSidPwr != (uint)curSid)
            {
                string actLbl2 = normAct == "Restart" ? "di-restart" : (normAct == "Sleep" ? "masuk mode Tidur (Sleep)" : "dimatikan");
                string fbBody2 = string.IsNullOrEmpty(msg)
                    ? string.Format("PC akan {0} dalam {1} detik. Segera simpan pekerjaan Anda.", actLbl2, secs)
                    : string.Format("{0}\n\nPC akan {1} dalam {2} detik.", msg, actLbl2, secs);
                NativeWin32.ShowSessionMessageBoxSafe("Peringatan Daya PC - " + BuildVersion.AppTitle, fbBody2, Math.Max(5, secs));
                return;
            }

            Thread t = new Thread(delegate()
            {
                ShowPowerWarningSync(pcName, normAct, secs, msg, launchSeq, onUserCancel, null);
            });
            t.IsBackground = true;
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
        }

        public static void ShowPowerWarningSync(string pcName, string action, int delaySeconds, string messageText)
        {
            ShowPowerWarningSync(pcName, action, delaySeconds, messageText, ReadPowerPopupCancelSeq(), null, null);
        }

        public static void ShowPowerWarningSync(string pcName, string action, int delaySeconds, string messageText, int launchCancelSeq)
        {
            ShowPowerWarningSync(pcName, action, delaySeconds, messageText, launchCancelSeq, null, null);
        }

        public static void ShowPowerWarningSync(
            string pcName,
            string action,
            int delaySeconds,
            string messageText,
            int launchCancelSeq,
            Func<string, bool> onUserCancel,
            string savePreviewPngPath)
        {
            bool isRestart = string.Equals(action, "Restart", StringComparison.OrdinalIgnoreCase);
            bool isSleep = string.Equals(action, "Sleep", StringComparison.OrdinalIgnoreCase);
            bool isPreviewCapture = !string.IsNullOrEmpty(savePreviewPngPath);
            bool allowUserCancel = (onUserCancel != null);
            int remaining = delaySeconds < 1 ? 1 : (delaySeconds > 300 ? 300 : delaySeconds);
            string displayMsg = (messageText ?? string.Empty).Trim();
            if (displayMsg.Length == 0)
            {
                displayMsg = isRestart
                    ? "Segera simpan semua pekerjaan Anda sebelum PC di-restart otomatis."
                    : (isSleep
                        ? "Segera simpan semua pekerjaan Anda sebelum PC masuk mode Tidur (Sleep)."
                        : "Segera simpan semua pekerjaan Anda sebelum PC dimatikan otomatis.");
            }

            int startCancelGen = _powerPopupCancelGen;
            if (!isPreviewCapture && ReadPowerPopupCancelSeq() != launchCancelSeq) return;
            float dpi = DetectPopupDpiScale();
            List<Font> ownedFonts = new List<Font>();
            System.Windows.Forms.Timer tick = null;
            System.Windows.Forms.Timer cancelCloseTimer = null;
            Region formRegion = null;
            try
            {
                if (!isPreviewCapture)
                {
                    try { System.Media.SystemSounds.Exclamation.Play(); } catch { }
                }
                using (Form f = new Form())
                {
                    Color colBg       = Color.FromArgb(19, 23, 31);
                    Color colCard     = Color.FromArgb(13, 16, 23);
                    Color colInputBg  = Color.FromArgb(11, 14, 20);
                    Color colBorder   = Color.FromArgb(44, 52, 68);
                    Color colSubLine  = Color.FromArgb(32, 39, 52);
                    Color colTextMain = Color.FromArgb(245, 247, 250);
                    Color colTextBody = Color.FromArgb(219, 224, 232);
                    Color colTextMute = Color.FromArgb(139, 148, 158);
                    Color colTextDim  = Color.FromArgb(100, 112, 128);
                    Color colGreen    = Color.FromArgb(74, 222, 128);
                    Color colAmber    = Color.FromArgb(251, 191, 36);
                    Color colRed      = Color.FromArgb(248, 113, 113);

                    Color accent1 = isRestart ? Color.FromArgb(245, 158, 11) : (isSleep ? Color.FromArgb(59, 130, 246) : Color.FromArgb(239, 68, 68));
                    Color accent2 = isRestart ? Color.FromArgb(251, 191, 36) : (isSleep ? Color.FromArgb(6, 182, 212) : Color.FromArgb(249, 115, 22));
                    Color chipBg  = isRestart ? Color.FromArgb(46, 34, 15)   : (isSleep ? Color.FromArgb(24, 37, 60) : Color.FromArgb(48, 20, 24));
                    Color chipBd  = isRestart ? Color.FromArgb(115, 82, 24)  : (isSleep ? Color.FromArgb(44, 70, 114) : Color.FromArgb(124, 41, 48));
                    Color chipFg  = isRestart ? Color.FromArgb(251, 191, 36) : (isSleep ? Color.FromArgb(96, 165, 250) : Color.FromArgb(248, 113, 113));

                    Rectangle work = Screen.PrimaryScreen != null ? Screen.PrimaryScreen.WorkingArea : new Rectangle(0, 0, 1280, 720);
                    int padX = Sc(22, dpi);
                    int formW = Sc(588, dpi);
                    int innerW = formW - (padX * 2);
                    int msgPadX = Sc(16, dpi);
                    int msgTextW = innerW - (msgPadX * 2);

                    Font fTitle  = new Font("Segoe UI", 11.5f, FontStyle.Bold);
                    Font fMeta   = new Font("Segoe UI", 8.5f, FontStyle.Regular);
                    Font fTimer  = new Font("Consolas", 11.5f, FontStyle.Bold);
                    Font fMsg    = new Font("Segoe UI", 10.5f, FontStyle.Regular);
                    Font fSubLbl = new Font("Segoe UI", 8.5f, FontStyle.Bold);
                    Font fInput  = new Font("Segoe UI", 9.5f, FontStyle.Regular);
                    Font fStatus = new Font("Segoe UI", 8.5f, FontStyle.Regular);
                    Font fBtn    = new Font("Segoe UI", 9.0f, FontStyle.Bold);
                    ownedFonts.Add(fTitle); ownedFonts.Add(fMeta); ownedFonts.Add(fTimer);
                    ownedFonts.Add(fMsg); ownedFonts.Add(fSubLbl); ownedFonts.Add(fInput);
                    ownedFonts.Add(fStatus); ownedFonts.Add(fBtn);

                    int accentH = Sc(4, dpi);
                    int headerH = Sc(68, dpi);
                    int cancelSectionH = allowUserCancel ? Sc(100, dpi) : 0;
                    int footerH = Sc(48, dpi);
                    int fixedChromeH = accentH + headerH + Sc(14, dpi) + Sc(24, dpi) + (allowUserCancel ? (Sc(16, dpi) + cancelSectionH + Sc(14, dpi)) : Sc(16, dpi)) + footerH + Sc(8, dpi);
                    int maxMsgByScreen = Math.Max(Sc(48, dpi), (work.Height - Sc(28, dpi)) - fixedChromeH);
                    int maxMsgH = Math.Min(Sc(176, dpi), maxMsgByScreen);

                    int msgTextH = Sc(54, dpi);
                    bool needMsgScroll = false;
                    try
                    {
                        Size measured = TextRenderer.MeasureText(displayMsg, fMsg, new Size(msgTextW, 1200), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix);
                        int rawH = measured.Height + Sc(10, dpi);
                        if (rawH > maxMsgH) needMsgScroll = true;
                        msgTextH = Math.Max(Sc(48, dpi), Math.Min(maxMsgH, rawH));
                    }
                    catch { }

                    int msgCardY = accentH + headerH + Sc(14, dpi);
                    int msgCardH = msgTextH + Sc(24, dpi);
                    int cancelSectionY = msgCardY + msgCardH + Sc(16, dpi);
                    int footerY = allowUserCancel ? (cancelSectionY + cancelSectionH + Sc(14, dpi)) : (msgCardY + msgCardH + Sc(16, dpi));
                    int formH = footerY + footerH + Sc(8, dpi);

                    f.Text = "Peringatan Daya PC - " + BuildVersion.AppTitle;
                    f.FormBorderStyle = FormBorderStyle.None;
                    f.StartPosition = FormStartPosition.Manual;
                    f.TopMost = !isPreviewCapture;
                    f.ShowInTaskbar = !isPreviewCapture;
                    f.BackColor = colBg;
                    f.ForeColor = colTextMain;
                    f.Size = new Size(formW, formH);
                    if (isPreviewCapture)
                    {
                        f.Location = new Point(-12000, -12000);
                    }
                    else
                    {
                        f.Location = new Point(
                            work.Left + Math.Max(12, (work.Width - f.Width) / 2),
                            work.Top + Math.Max(12, (work.Height - f.Height) / 2));
                    }

                    int cornerR = Sc(12, dpi);
                    using (GraphicsPath rPath = BuildRoundedRectPath(new Rectangle(0, 0, f.Width, f.Height), cornerR))
                    {
                        formRegion = new Region(rPath);
                        f.Region = formRegion;
                    }

                    // Top gradient accent bar
                    Panel accentBar = new Panel();
                    accentBar.Bounds = new Rectangle(0, 0, formW, accentH);
                    accentBar.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        using (LinearGradientBrush lg = new LinearGradientBrush(
                            new Rectangle(0, 0, accentBar.Width, accentBar.Height), accent1, accent2, 0f))
                        {
                            pe.Graphics.FillRectangle(lg, 0, 0, accentBar.Width, accentBar.Height);
                        }
                    };
                    f.Controls.Add(accentBar);

                    // Header drag support
                    bool dragging = false;
                    Point dragStartScreen = Point.Empty;
                    Point dragStartForm = Point.Empty;
                    MouseEventHandler onHdrDown = delegate(object ms, MouseEventArgs me)
                    {
                        if (me.Button == MouseButtons.Left)
                        {
                            dragging = true;
                            dragStartScreen = Control.MousePosition;
                            dragStartForm = f.Location;
                        }
                    };
                    MouseEventHandler onHdrMove = delegate(object ms, MouseEventArgs me)
                    {
                        if (dragging)
                        {
                            Point cur = Control.MousePosition;
                            f.Location = new Point(dragStartForm.X + (cur.X - dragStartScreen.X), dragStartForm.Y + (cur.Y - dragStartScreen.Y));
                        }
                    };
                    MouseEventHandler onHdrUp = delegate(object ms, MouseEventArgs me) { dragging = false; };

                    Panel header = new Panel();
                    header.Bounds = new Rectangle(1, accentH, formW - 2, headerH);
                    header.BackColor = colBg;
                    header.Cursor = Cursors.SizeAll;
                    header.MouseDown += onHdrDown;
                    header.MouseMove += onHdrMove;
                    header.MouseUp += onHdrUp;

                    // Power icon chip
                    int chipSize = Sc(38, dpi);
                    Panel iconChip = new Panel();
                    iconChip.Bounds = new Rectangle(padX - 1, Sc(14, dpi), chipSize, chipSize);
                    iconChip.BackColor = colBg;
                    iconChip.MouseDown += onHdrDown;
                    iconChip.MouseMove += onHdrMove;
                    iconChip.MouseUp += onHdrUp;
                    iconChip.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        pe.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                        Rectangle rc = new Rectangle(0, 0, iconChip.Width - 1, iconChip.Height - 1);
                        using (GraphicsPath cp = BuildRoundedRectPath(rc, Sc(9, dpi)))
                        using (SolidBrush br = new SolidBrush(chipBg))
                        using (Pen pn = new Pen(chipBd, 1f))
                        {
                            pe.Graphics.FillPath(br, cp);
                            pe.Graphics.DrawPath(pn, cp);
                        }
                        int m = Sc(11, dpi);
                        int sz = iconChip.Width - m * 2;
                        using (Pen ip = new Pen(chipFg, Math.Max(2.0f, 2.0f * dpi)))
                        {
                            ip.StartCap = LineCap.Round;
                            ip.EndCap = LineCap.Round;
                            pe.Graphics.DrawArc(ip, m, m + Sc(1, dpi), sz, sz, -52, 284);
                            int cx = iconChip.Width / 2;
                            pe.Graphics.DrawLine(ip, cx, Sc(9, dpi), cx, Sc(18, dpi));
                        }
                    };
                    header.Controls.Add(iconChip);

                    bool cancellingNow = false;
                    bool cancelSucceeded = false;
                    string timerPillText = string.Format("{0:00}:{1:00}", remaining / 60, remaining % 60);

                    int pillW = Sc(88, dpi);
                    int pillH = Sc(30, dpi);
                    int pillX = header.Width - padX - pillW + 2;
                    Panel pillTimer = new Panel();
                    pillTimer.Bounds = new Rectangle(pillX, Sc(18, dpi), pillW, pillH);
                    pillTimer.BackColor = colBg;
                    pillTimer.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        pe.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                        Color pBg = cancelSucceeded ? Color.FromArgb(20, 56, 36) : chipBg;
                        Color pBd = cancelSucceeded ? Color.FromArgb(34, 130, 74) : chipBd;
                        Color pFg = cancelSucceeded ? colGreen : chipFg;
                        Rectangle rc = new Rectangle(0, 0, pillTimer.Width - 1, pillTimer.Height - 1);
                        using (GraphicsPath pp = BuildRoundedRectPath(rc, Sc(8, dpi)))
                        using (SolidBrush br = new SolidBrush(pBg))
                        using (Pen pn = new Pen(pBd, 1f))
                        {
                            pe.Graphics.FillPath(br, pp);
                            pe.Graphics.DrawPath(pn, pp);
                        }
                        TextRenderer.DrawText(pe.Graphics, timerPillText, fTimer, new Rectangle(0, 0, pillTimer.Width, pillTimer.Height), pFg, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
                    };
                    header.Controls.Add(pillTimer);

                    int titleX = padX + chipSize + Sc(12, dpi);
                    int titleMaxW = Math.Max(Sc(160, dpi), pillX - titleX - Sc(10, dpi));

                    Label lblTitle = new Label();
                    lblTitle.Text = isRestart
                        ? "PC Akan Di-restart"
                        : (isSleep ? "PC Akan Masuk Mode Tidur" : "PC Akan Dimatikan");
                    lblTitle.Font = fTitle;
                    lblTitle.ForeColor = colTextMain;
                    lblTitle.BackColor = Color.Transparent;
                    lblTitle.AutoSize = false;
                    lblTitle.AutoEllipsis = true;
                    lblTitle.Bounds = new Rectangle(titleX, Sc(11, dpi), titleMaxW, Sc(26, dpi));
                    lblTitle.MouseDown += onHdrDown;
                    lblTitle.MouseMove += onHdrMove;
                    lblTitle.MouseUp += onHdrUp;
                    header.Controls.Add(lblTitle);

                    string safePc = string.IsNullOrEmpty(pcName) ? Environment.MachineName : pcName;
                    Label lblMeta = new Label();
                    lblMeta.UseMnemonic = false;
                    lblMeta.Text = string.Format("PC: {0}  ·  {1}  ·  {2}",
                        safePc,
                        allowUserCancel ? "Jadwal Otomatis" : "Perintah Administrator IT",
                        DateTime.Now.ToString("HH:mm"));
                    lblMeta.Font = fMeta;
                    lblMeta.ForeColor = colTextMute;
                    lblMeta.BackColor = Color.Transparent;
                    lblMeta.AutoSize = false;
                    lblMeta.AutoEllipsis = true;
                    lblMeta.Bounds = new Rectangle(titleX, Sc(36, dpi), titleMaxW, Sc(18, dpi));
                    lblMeta.MouseDown += onHdrDown;
                    lblMeta.MouseMove += onHdrMove;
                    lblMeta.MouseUp += onHdrUp;
                    header.Controls.Add(lblMeta);

                    header.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        using (Pen dp = new Pen(colSubLine, 1f))
                        {
                            pe.Graphics.DrawLine(dp, 0, header.Height - 1, header.Width, header.Height - 1);
                        }
                    };
                    f.Controls.Add(header);

                    // Recessed message card
                    Panel msgCard = new Panel();
                    msgCard.Bounds = new Rectangle(padX, msgCardY, innerW, msgCardH);
                    msgCard.BackColor = colCard;
                    msgCard.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        pe.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                        Rectangle rc = new Rectangle(0, 0, msgCard.Width - 1, msgCard.Height - 1);
                        using (GraphicsPath mp = BuildRoundedRectPath(rc, Sc(8, dpi)))
                        using (SolidBrush br = new SolidBrush(colCard))
                        using (Pen pn = new Pen(Color.FromArgb(34, 41, 56), 1f))
                        {
                            pe.Graphics.FillPath(br, mp);
                            pe.Graphics.DrawPath(pn, mp);
                        }
                    };

                    TextBox txtMsgView = new TextBox();
                    txtMsgView.Multiline = true;
                    txtMsgView.ReadOnly = true;
                    txtMsgView.BorderStyle = BorderStyle.None;
                    txtMsgView.BackColor = colCard;
                    txtMsgView.ForeColor = colTextBody;
                    txtMsgView.Font = fMsg;
                    txtMsgView.WordWrap = true;
                    txtMsgView.ScrollBars = needMsgScroll ? ScrollBars.Vertical : ScrollBars.None;
                    txtMsgView.TabStop = false;
                    txtMsgView.Text = displayMsg.Replace("\r\n", "\n").Replace("\n", Environment.NewLine);
                    txtMsgView.Bounds = new Rectangle(msgPadX, Sc(12, dpi), msgTextW, msgTextH);
                    txtMsgView.KeyDown += delegate(object ks, KeyEventArgs ke) { if (ke.Control && ke.KeyCode == Keys.A) { txtMsgView.SelectAll(); ke.SuppressKeyPress = true; } };
                    msgCard.Controls.Add(txtMsgView);
                    f.Controls.Add(msgCard);

                    // Footer status + action buttons
                    int btnH = Sc(34, dpi);
                    int btnCancelW = allowUserCancel ? Sc(142, dpi) : 0;
                    int btnOkW = Sc(96, dpi);
                    int btnGap = allowUserCancel ? Sc(8, dpi) : 0;
                    int rightEdge = formW - padX;
                    int statusW = Math.Max(Sc(120, dpi), rightEdge - padX - btnCancelW - btnOkW - btnGap - Sc(12, dpi));

                    string defaultStatus = isRestart
                        ? "PC akan di-restart sesuai jadwal"
                        : (isSleep ? "PC akan masuk mode Tidur sesuai jadwal" : "PC akan dimatikan sesuai jadwal");

                    Label lblStatus = new Label();
                    lblStatus.UseMnemonic = false;
                    lblStatus.Font = fStatus;
                    lblStatus.ForeColor = colTextDim;
                    lblStatus.BackColor = Color.Transparent;
                    lblStatus.AutoSize = false;
                    lblStatus.AutoEllipsis = true;
                    lblStatus.Text = defaultStatus;
                    lblStatus.Bounds = new Rectangle(padX, footerY + Sc(10, dpi), statusW, Sc(22, dpi));
                    f.Controls.Add(lblStatus);

                    Button btnOk = new Button();
                    btnOk.Text = "Mengerti";
                    btnOk.Font = fBtn;
                    btnOk.FlatStyle = FlatStyle.Flat;
                    btnOk.FlatAppearance.BorderSize = 1;
                    btnOk.FlatAppearance.BorderColor = allowUserCancel ? Color.FromArgb(52, 62, 80) : Color.FromArgb(203, 213, 225);
                    btnOk.FlatAppearance.MouseOverBackColor = allowUserCancel ? Color.FromArgb(35, 42, 56) : Color.FromArgb(241, 245, 249);
                    btnOk.BackColor = allowUserCancel ? Color.FromArgb(27, 33, 45) : Color.FromArgb(228, 232, 238);
                    btnOk.ForeColor = allowUserCancel ? Color.FromArgb(212, 219, 230) : Color.FromArgb(15, 18, 25);
                    btnOk.Cursor = Cursors.Hand;
                    btnOk.Size = new Size(btnOkW, btnH);
                    btnOk.Location = new Point(rightEdge - btnCancelW - btnGap - btnOkW, footerY + Sc(4, dpi));
                    btnOk.Click += delegate { if (!cancellingNow) f.Close(); };
                    f.Controls.Add(btnOk);

                    TextBox txtReason = null;
                    Button btnCancelSched = null;
                    bool reasonFocused = false;
                    bool placeholderActive = true;
                    const string reasonPlaceholder = "Misal: Masih mengerjakan laporan (min. 5 karakter)";

                    if (allowUserCancel)
                    {
                        Label lblReasonHdr = new Label();
                        lblReasonHdr.Text = "Alasan pembatalan (wajib)";
                        lblReasonHdr.Font = fSubLbl;
                        lblReasonHdr.ForeColor = Color.FromArgb(160, 174, 192);
                        lblReasonHdr.BackColor = Color.Transparent;
                        lblReasonHdr.AutoSize = true;
                        lblReasonHdr.Location = new Point(padX, cancelSectionY);
                        f.Controls.Add(lblReasonHdr);

                        Label lblReasonCount = new Label();
                        lblReasonCount.Text = "0 / 200";
                        lblReasonCount.Font = fStatus;
                        lblReasonCount.ForeColor = colTextDim;
                        lblReasonCount.BackColor = Color.Transparent;
                        lblReasonCount.TextAlign = ContentAlignment.MiddleRight;
                        lblReasonCount.AutoSize = false;
                        lblReasonCount.Bounds = new Rectangle(rightEdge - Sc(72, dpi), cancelSectionY, Sc(72, dpi), Sc(18, dpi));
                        f.Controls.Add(lblReasonCount);

                        Panel reasonWrap = new Panel();
                        reasonWrap.Bounds = new Rectangle(padX, cancelSectionY + Sc(22, dpi), innerW, Sc(74, dpi));
                        reasonWrap.BackColor = colInputBg;
                        reasonWrap.Cursor = Cursors.IBeam;
                        reasonWrap.Paint += delegate(object ps, PaintEventArgs pe)
                        {
                            pe.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                            Rectangle rc = new Rectangle(0, 0, reasonWrap.Width - 1, reasonWrap.Height - 1);
                            using (GraphicsPath rp = BuildRoundedRectPath(rc, Sc(8, dpi)))
                            using (SolidBrush br = new SolidBrush(colInputBg))
                            using (Pen pn = new Pen(reasonFocused ? Color.FromArgb(59, 130, 246) : colBorder, reasonFocused ? 1.5f : 1f))
                            {
                                pe.Graphics.FillPath(br, rp);
                                pe.Graphics.DrawPath(pn, rp);
                            }
                        };

                        txtReason = new TextBox();
                        txtReason.Multiline = true;
                        txtReason.BorderStyle = BorderStyle.None;
                        txtReason.BackColor = colInputBg;
                        txtReason.ForeColor = colTextDim;
                        txtReason.Font = fInput;
                        txtReason.MaxLength = 200;
                        txtReason.WordWrap = true;
                        txtReason.ScrollBars = ScrollBars.None;
                        txtReason.Text = reasonPlaceholder;
                        txtReason.Bounds = new Rectangle(Sc(12, dpi), Sc(10, dpi), innerW - Sc(24, dpi), Sc(54, dpi));
                        reasonWrap.Click += delegate { if (txtReason != null && !txtReason.ReadOnly) txtReason.Focus(); };

                        txtReason.Enter += delegate
                        {
                            reasonFocused = true;
                            if (placeholderActive)
                            {
                                placeholderActive = false;
                                txtReason.Text = string.Empty;
                                txtReason.ForeColor = colTextMain;
                            }
                            reasonWrap.Invalidate();
                        };
                        txtReason.Leave += delegate
                        {
                            reasonFocused = false;
                            if (string.IsNullOrEmpty(txtReason.Text))
                            {
                                placeholderActive = true;
                                txtReason.ForeColor = colTextDim;
                                txtReason.Text = reasonPlaceholder;
                            }
                            reasonWrap.Invalidate();
                        };
                        txtReason.TextChanged += delegate
                        {
                            if (placeholderActive) return;
                            int len = txtReason.Text.Length;
                            lblReasonCount.Text = string.Format("{0} / 200", len);
                            lblReasonCount.ForeColor = (len >= 175) ? colAmber : colTextDim;
                            if (!cancellingNow && !cancelSucceeded && lblStatus.ForeColor == colAmber)
                            {
                                lblStatus.ForeColor = colTextDim;
                                lblStatus.Text = defaultStatus;
                            }
                        };
                        reasonWrap.Controls.Add(txtReason);
                        f.Controls.Add(reasonWrap);

                        btnCancelSched = new Button();
                        btnCancelSched.Text = "Batalkan Jadwal";
                        btnCancelSched.Font = fBtn;
                        btnCancelSched.FlatStyle = FlatStyle.Flat;
                        btnCancelSched.FlatAppearance.BorderSize = 1;
                        btnCancelSched.FlatAppearance.BorderColor = Color.FromArgb(59, 130, 246);
                        btnCancelSched.FlatAppearance.MouseOverBackColor = Color.FromArgb(29, 78, 216);
                        btnCancelSched.BackColor = Color.FromArgb(37, 99, 235);
                        btnCancelSched.ForeColor = Color.White;
                        btnCancelSched.Cursor = Cursors.Hand;
                        btnCancelSched.Size = new Size(btnCancelW, btnH);
                        btnCancelSched.Location = new Point(rightEdge - btnCancelW, footerY + Sc(4, dpi));
                        f.Controls.Add(btnCancelSched);

                        Action doCancelSchedule = delegate
                        {
                            if (cancellingNow || cancelSucceeded) return;
                            string rawReason = placeholderActive ? string.Empty : (txtReason.Text ?? string.Empty);
                            string cleanReason, vErr;
                            if (!UsbEngine.TryValidatePowerCancelReason(rawReason, out cleanReason, out vErr))
                            {
                                lblStatus.ForeColor = colAmber;
                                lblStatus.Text = vErr;
                                txtReason.Focus();
                                return;
                            }
                            cancellingNow = true;
                            txtReason.ReadOnly = true;
                            btnCancelSched.Enabled = false;
                            btnCancelSched.BackColor = Color.FromArgb(30, 41, 59);
                            btnCancelSched.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
                            btnCancelSched.ForeColor = Color.FromArgb(148, 163, 184);
                            btnCancelSched.Text = "Membatalkan...";
                            btnOk.Enabled = false;
                            lblStatus.ForeColor = Color.FromArgb(147, 197, 253);
                            lblStatus.Text = "Membatalkan jadwal...";

                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                bool okCancel = false;
                                try { okCancel = onUserCancel(cleanReason); } catch { okCancel = false; }
                                try
                                {
                                    if (!f.IsDisposed && f.IsHandleCreated)
                                    {
                                        f.BeginInvoke(new Action(delegate
                                        {
                                            if (f.IsDisposed) return;
                                            cancellingNow = false;
                                            btnOk.Enabled = true;
                                            if (okCancel)
                                            {
                                                cancelSucceeded = true;
                                                if (tick != null) tick.Stop();
                                                timerPillText = "BATAL";
                                                pillTimer.Invalidate();
                                                btnCancelSched.Text = "Dibatalkan ✓";
                                                btnCancelSched.BackColor = Color.FromArgb(22, 68, 42);
                                                btnCancelSched.FlatAppearance.BorderColor = Color.FromArgb(34, 130, 74);
                                                btnCancelSched.ForeColor = colGreen;
                                                btnOk.Text = "Tutup";
                                                lblStatus.ForeColor = colGreen;
                                                lblStatus.Text = "✓ Jadwal dibatalkan · Alasan dikirim ke Admin";
                                                cancelCloseTimer = new System.Windows.Forms.Timer();
                                                cancelCloseTimer.Interval = 1600;
                                                cancelCloseTimer.Tick += delegate
                                                {
                                                    cancelCloseTimer.Stop();
                                                    try { f.Close(); } catch { }
                                                };
                                                cancelCloseTimer.Start();
                                            }
                                            else
                                            {
                                                txtReason.ReadOnly = false;
                                                btnCancelSched.Enabled = true;
                                                btnCancelSched.BackColor = Color.FromArgb(37, 99, 235);
                                                btnCancelSched.FlatAppearance.BorderColor = Color.FromArgb(59, 130, 246);
                                                btnCancelSched.ForeColor = Color.White;
                                                btnCancelSched.Text = "Batalkan Jadwal";
                                                lblStatus.ForeColor = colRed;
                                                lblStatus.Text = "Gagal membatalkan jadwal. Coba lagi.";
                                                txtReason.Focus();
                                            }
                                        }));
                                    }
                                }
                                catch { }
                            });
                        };

                        btnCancelSched.Click += delegate { doCancelSchedule(); };
                        txtReason.KeyDown += delegate(object ks, KeyEventArgs ke)
                        {
                            if (ke.Control && ke.KeyCode == Keys.A)
                            {
                                if (!placeholderActive) txtReason.SelectAll();
                                ke.SuppressKeyPress = true;
                                return;
                            }
                            if (ke.KeyCode == Keys.Enter && !ke.Shift)
                            {
                                ke.SuppressKeyPress = true;
                                doCancelSchedule();
                            }
                        };
                    }

                    f.Paint += delegate(object ps, PaintEventArgs pe)
                    {
                        pe.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                        Rectangle rc = new Rectangle(0, 0, f.Width - 1, f.Height - 1);
                        using (GraphicsPath bp = BuildRoundedRectPath(rc, cornerR))
                        using (Pen p = new Pen(colBorder, 1.2f))
                        {
                            pe.Graphics.DrawPath(p, bp);
                        }
                    };

                    DateTime shownUtc = DateTime.UtcNow;
                    f.FormClosing += delegate(object cs, FormClosingEventArgs ce)
                    {
                        if (cancellingNow && ce.CloseReason == CloseReason.UserClosing) ce.Cancel = true;
                    };

                    if (isPreviewCapture)
                    {
                        f.Show();
                        f.PerformLayout();
                        f.ActiveControl = null;
                        f.Refresh();
                        using (Bitmap bmp = new Bitmap(f.Width, f.Height))
                        {
                            f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                            bmp.Save(savePreviewPngPath, ImageFormat.Png);
                        }
                        f.Close();
                        return;
                    }

                    f.Shown += delegate
                    {
                        shownUtc = DateTime.UtcNow;
                        f.ActiveControl = null;
                    };

                    int halfTick = 0;
                    int ticksAfterZero = 0;
                    tick = new System.Windows.Forms.Timer();
                    tick.Interval = 500;
                    tick.Tick += delegate
                    {
                        if (cancellingNow || cancelSucceeded) return;
                        if (_powerPopupCancelGen != startCancelGen || ReadPowerPopupCancelSeq() != launchCancelSeq)
                        {
                            tick.Stop();
                            try { f.Close(); } catch { }
                            return;
                        }
                        halfTick++;
                        if ((halfTick % 2) != 0) return;

                        if (remaining > 0)
                        {
                            remaining--;
                            timerPillText = string.Format("{0:00}:{1:00}", remaining / 60, remaining % 60);
                            pillTimer.Invalidate();
                        }
                        else
                        {
                            ticksAfterZero++;
                            if (ticksAfterZero >= 2)
                            {
                                tick.Stop();
                                try { f.Close(); } catch { }
                            }
                        }
                    };
                    tick.Start();

                    f.KeyPreview = true;
                    f.KeyDown += delegate(object ks, KeyEventArgs ke)
                    {
                        if ((DateTime.UtcNow - shownUtc).TotalMilliseconds < 900.0) return;
                        if (ke.KeyCode == Keys.Escape && !cancellingNow) f.Close();
                        else if (!allowUserCancel && ke.KeyCode == Keys.Enter) f.Close();
                    };

                    Application.Run(f);
                }
            }
            catch { }
            finally
            {
                if (tick != null) { try { tick.Stop(); tick.Dispose(); } catch { } }
                if (cancelCloseTimer != null) { try { cancelCloseTimer.Stop(); cancelCloseTimer.Dispose(); } catch { } }
                if (formRegion != null) { try { formRegion.Dispose(); } catch { } }
                for (int i = 0; i < ownedFonts.Count; i++) { try { ownedFonts[i].Dispose(); } catch { } }
            }
        }
    }
}
