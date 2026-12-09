// Guard/SessionBridge.cs - Session-0 <-> Interactive Desktop Telemetry Pipe Server & Session Helper Runner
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
    // ========================================================================
    // 5B. SESSION-0 <-> INTERACTIVE USER TELEMETRY BRIDGE (IDLE + BADUSB)
    // ========================================================================

    internal sealed class SessionTelemetryPipeServer : IDisposable
    {
        public const string PipeName = "DaysprojectUSBLockSessionPipe";
        public const string PipeNamePrefix = "DaysprojectUSBLockSessionPipe_";
        public const PipeAccessRights ClientWriteRights = PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize;

        private string _pipeName;
        private readonly string _expectedExePath;
        private readonly bool _requireActiveSession;
        private readonly Action _onBadUsbDetected;
        private readonly Action<bool> _onBadUsbDetectedWithRule;
        private readonly Action<string> _onPipeRotated;
        private readonly Func<uint> _expectedPidProvider;
        private readonly Func<string> _allowedUserSidProvider;
        private readonly object _stateLock = new object();
        private readonly ManualResetEvent _stopEvt = new ManualResetEvent(false);
        private readonly AutoResetEvent _primaryRotateEvt = new AutoResetEvent(false);
        private readonly AutoResetEvent _secondaryRotateEvt = new AutoResetEvent(false);
        private readonly ManualResetEvent _primaryReadyEvt = new ManualResetEvent(false);
        private readonly ManualResetEvent _rotationDoneEvt = new ManualResetEvent(true);
        private volatile bool _stopping;
        private int _pipeGen;
        private Thread _acceptThread;
        private Thread _acceptThread2;
        private uint _lastIdleSeconds;
        private uint _lastHelperSessionId;
        private bool _lastHelperBadUsbHookMonitored;
        private DateTime _lastReportUtc = DateTime.MinValue;

        public static string CreateRandomPipeName()
        {
            return PipeNamePrefix + NativeWin32.GenerateSecureHexToken(16);
        }

        public string ActivePipeName
        {
            get { lock (_stateLock) { return _pipeName; } }
        }

        public SessionTelemetryPipeServer(Action onBadUsbDetected)
            : this(CreateRandomPipeName(), IntrusionCaptureHelper.ResolveSelfExePathForSessionBridge(), true, onBadUsbDetected, null, null, null)
        {
        }

        public SessionTelemetryPipeServer(string customPipeName, string expectedExePath, bool requireActiveSession, Action onBadUsbDetected)
            : this(customPipeName, expectedExePath, requireActiveSession, onBadUsbDetected, null, null, null)
        {
        }

        public SessionTelemetryPipeServer(string customPipeName, string expectedExePath, bool requireActiveSession, Action onBadUsbDetected, Action<string> onPipeRotated)
            : this(customPipeName, expectedExePath, requireActiveSession, onBadUsbDetected, onPipeRotated, null, null)
        {
        }

        public SessionTelemetryPipeServer(string customPipeName, string expectedExePath, bool requireActiveSession, Action onBadUsbDetected, Action<string> onPipeRotated, Func<uint> expectedPidProvider)
            : this(customPipeName, expectedExePath, requireActiveSession, onBadUsbDetected, onPipeRotated, expectedPidProvider, null)
        {
        }

        public SessionTelemetryPipeServer(string customPipeName, string expectedExePath, bool requireActiveSession, Action onBadUsbDetected, Action<string> onPipeRotated, Func<uint> expectedPidProvider, Func<string> allowedUserSidProvider)
            : this(customPipeName, expectedExePath, requireActiveSession, onBadUsbDetected, null, onPipeRotated, expectedPidProvider, allowedUserSidProvider)
        {
        }

        public SessionTelemetryPipeServer(string customPipeName, string expectedExePath, bool requireActiveSession, Action onBadUsbDetected, Action<bool> onBadUsbDetectedWithRule, Action<string> onPipeRotated, Func<uint> expectedPidProvider, Func<string> allowedUserSidProvider)
        {
            _pipeName = string.IsNullOrEmpty(customPipeName) ? CreateRandomPipeName() : customPipeName;
            _expectedExePath = expectedExePath ?? string.Empty;
            _requireActiveSession = requireActiveSession;
            _onBadUsbDetected = onBadUsbDetected;
            _onBadUsbDetectedWithRule = onBadUsbDetectedWithRule;
            _onPipeRotated = onPipeRotated;
            _expectedPidProvider = expectedPidProvider;
            _allowedUserSidProvider = allowedUserSidProvider;
            _acceptThread = new Thread(new ThreadStart(delegate { AcceptLoop(true); }));
            _acceptThread.IsBackground = true;
            _acceptThread.Start();
            _acceptThread2 = new Thread(new ThreadStart(delegate { AcceptLoop(false); }));
            _acceptThread2.IsBackground = true;
            _acceptThread2.Start();
        }

        public void RequestPipeRotation()
        {
            if (_stopping) return;
            try { _rotationDoneEvt.Reset(); } catch { }
            try { _primaryRotateEvt.Set(); } catch { }
        }

        // V13-M2 / V14-M1: Wait for primary AcceptLoop to advance _pipeGen, rotate pipe, & post BeginWaitForConnection (never returns true on stale gen or Dispose!)
        public bool RequestPipeRotationAndWait(int timeoutMs)
        {
            if (_stopping) return false;
            int waitTotal = timeoutMs > 0 ? timeoutMs : 600;
            int startGen = Thread.VolatileRead(ref _pipeGen);
            try { _rotationDoneEvt.Reset(); } catch { }
            try { _primaryRotateEvt.Set(); } catch { }
            Stopwatch sw = Stopwatch.StartNew();
            while (!_stopping)
            {
                if (Thread.VolatileRead(ref _pipeGen) > startGen) return !_stopping;
                int rem = waitTotal - (int)sw.ElapsedMilliseconds;
                if (rem <= 0) break;
                try { _rotationDoneEvt.WaitOne(Math.Min(rem, 80)); } catch { break; }
                try { _rotationDoneEvt.Reset(); } catch { }
            }
            return !_stopping && Thread.VolatileRead(ref _pipeGen) > startGen;
        }

        public bool WaitUntilReady(int timeoutMs)
        {
            if (_stopping) return false;
            try { return _primaryReadyEvt.WaitOne(timeoutMs > 0 ? timeoutMs : 1000); } catch { return false; }
        }

        public bool TryGetRecentUserIdleSeconds(out uint idleSecondsOut)
        {
            return TryGetRecentUserIdleSeconds(NativeWin32.FindActiveInteractiveSessionId(), out idleSecondsOut);
        }

        public bool TryGetRecentUserIdleSeconds(uint activeSessionId, out uint idleSecondsOut)
        {
            lock (_stateLock)
            {
                bool sidMatch = !_requireActiveSession || activeSessionId == 0 || activeSessionId == 0xFFFFFFFF || _lastHelperSessionId == activeSessionId;
                if (sidMatch && _lastReportUtc != DateTime.MinValue && (DateTime.UtcNow - _lastReportUtc).TotalSeconds <= 12.0)
                {
                    idleSecondsOut = _lastIdleSeconds;
                    return true;
                }
            }
            idleSecondsOut = 0;
            return false;
        }

        public bool HasRecentHelperHeartbeat()
        {
            return HasRecentHelperHeartbeat(NativeWin32.FindActiveInteractiveSessionId());
        }

        public bool HasRecentHelperHeartbeat(uint activeSessionId)
        {
            lock (_stateLock)
            {
                bool sidMatch = !_requireActiveSession || activeSessionId == 0 || activeSessionId == 0xFFFFFFFF || _lastHelperSessionId == activeSessionId;
                return sidMatch && _lastReportUtc != DateTime.MinValue && (DateTime.UtcNow - _lastReportUtc).TotalSeconds <= 12.0;
            }
        }

        // V18-H7: True ONLY when helper reports BOTH an active WH_KEYBOARD_LL hook AND unlocked Default desktop
        public bool HasActiveBadUsbHookMonitor(uint activeSessionId)
        {
            lock (_stateLock)
            {
                bool sidMatch = !_requireActiveSession || activeSessionId == 0 || activeSessionId == 0xFFFFFFFF || _lastHelperSessionId == activeSessionId;
                return sidMatch && _lastHelperBadUsbHookMonitored && _lastReportUtc != DateTime.MinValue && (DateTime.UtcNow - _lastReportUtc).TotalSeconds <= 12.0;
            }
        }

        public void ResetTelemetryState()
        {
            lock (_stateLock)
            {
                _lastIdleSeconds = 0;
                _lastHelperSessionId = 0;
                _lastHelperBadUsbHookMonitored = false;
                _lastReportUtc = DateTime.MinValue;
            }
        }

        public const string PipeSddl = "D:(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x00100082;;;AU)";
        public const string PipeSddlSystemOnly = "D:(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)";

        // V12-M2 / V13-M2 / V14-H8: Scope pipe connect/write ACL strictly to the active interactive session user SID when available
        // ("SYSTEM_ONLY" or fallbackToSystemOnly=true strips non-admin AU access; 1-arg null fallback keeps AU for standalone unit tests)
        public static string BuildPipeSddl(string allowedUserSid)
        {
            return BuildPipeSddl(allowedUserSid, false);
        }

        public static string BuildPipeSddl(string allowedUserSid, bool fallbackToSystemOnly)
        {
            if (!string.IsNullOrWhiteSpace(allowedUserSid))
            {
                string trimmed = allowedUserSid.Trim();
                if (string.Equals(trimmed, "SYSTEM_ONLY", StringComparison.OrdinalIgnoreCase))
                {
                    return PipeSddlSystemOnly;
                }
                try
                {
                    SecurityIdentifier sid = new SecurityIdentifier(trimmed);
                    string val = sid.Value;
                    if (!string.IsNullOrEmpty(val) && val.StartsWith("S-1-", StringComparison.Ordinal))
                    {
                        return "D:(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x00100082;;;" + val + ")";
                    }
                }
                catch { }
            }
            return fallbackToSystemOnly ? PipeSddlSystemOnly : PipeSddl;
        }

        public static PipeSecurity BuildPipeSecurity()
        {
            PipeSecurity ps = new PipeSecurity();
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Deny));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            // Explicit non-generic write rights avoid GENERIC_WRITE -> FILE_CREATE_PIPE_INSTANCE mismatch for standard/UAC-filtered users
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                ClientWriteRights,
                AccessControlType.Allow));
            return ps;
        }

        private bool IsAuthorizedPipeClient(NamedPipeServerStream server, out uint clientSidOut)
        {
            clientSidOut = 0;
            try
            {
                uint pid;
                if (!NativeWin32.GetNamedPipeClientProcessId(server.SafePipeHandle, out pid) || pid == 0)
                {
                    return false;
                }
                // V11-H3: Strictly verify pipe client PID matches Service's tracked _activeHelperPid (prevents standard-user --badusb stripping!)
                if (_expectedPidProvider != null)
                {
                    uint expectedPid = _expectedPidProvider();
                    if (expectedPid == 0 || pid != expectedPid)
                    {
                        return false;
                    }
                }
                string imgPath;
                if (!NativeWin32.TryGetProcessImagePathAndSession(pid, out imgPath, out clientSidOut))
                {
                    return false;
                }
                if (string.IsNullOrEmpty(_expectedExePath))
                {
                    if (_requireActiveSession) return false;
                }
                else
                {
                    string normExp = Path.GetFullPath(_expectedExePath);
                    string normCli = Path.GetFullPath(imgPath);
                    if (!string.Equals(normExp, normCli, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                }
                if (_requireActiveSession)
                {
                    uint activeSid = NativeWin32.FindActiveInteractiveSessionId();
                    if (activeSid == 0 || activeSid == 0xFFFFFFFF || clientSidOut != activeSid)
                    {
                        return false;
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static string ReadBoundedLineAsync(NamedPipeServerStream server, WaitHandle stopEvt, int timeoutMs, out bool pipeClosedOut)
        {
            pipeClosedOut = false;
            byte[] buf = new byte[64];
            int total = 0;
            Stopwatch sw = Stopwatch.StartNew();
            while (total < buf.Length)
            {
                int rem = timeoutMs - (int)sw.ElapsedMilliseconds;
                if (rem <= 0)
                {
                    // Timeout without newline: reject truncated line, keep persistent handle intact for Disconnect()
                    return null;
                }
                IAsyncResult ar = server.BeginRead(buf, total, buf.Length - total, null, null);
                int idx = WaitHandle.WaitAny(new WaitHandle[] { ar.AsyncWaitHandle, stopEvt }, rem);
                if (idx != 0)
                {
                    // Cancel pending overlapped I/O in-place so the persistent first-instance pipe handle stays intact
                    bool cancelledInPlace = false;
                    try
                    {
                        if (idx == WaitHandle.WaitTimeout && server.SafePipeHandle != null && !server.SafePipeHandle.IsInvalid && !server.SafePipeHandle.IsClosed)
                        {
                            NativeWin32.CancelIoEx(server.SafePipeHandle, IntPtr.Zero);
                            if (ar.AsyncWaitHandle.WaitOne(150))
                            {
                                try { server.EndRead(ar); } catch { }
                                cancelledInPlace = true;
                            }
                        }
                    }
                    catch { }
                    if (!cancelledInPlace)
                    {
                        try { server.Close(); } catch { }
                        try { server.EndRead(ar); } catch { }
                        pipeClosedOut = true;
                    }
                    return null;
                }
                int n = server.EndRead(ar);
                if (n <= 0)
                {
                    return total > 0 ? Encoding.ASCII.GetString(buf, 0, total).Trim() : null;
                }
                total += n;
                for (int i = 0; i < total; i++)
                {
                    if (buf[i] == (byte)'\n')
                    {
                        return Encoding.ASCII.GetString(buf, 0, i).Trim();
                    }
                }
            }
            // Buffer filled without newline: reject oversized/malformed line
            return null;
        }

        private NamedPipeServerStream CreatePersistentPipeServer(string pipeName, string sddl, bool firstInstance)
        {
            SafePipeHandle hPipe = NativeWin32.CreateHardenedInboundPipeHandle(pipeName, sddl, 4U, firstInstance);
            if (hPipe != null && !hPipe.IsInvalid)
            {
                try
                {
                    return new NamedPipeServerStream(PipeDirection.In, true, false, hPipe);
                }
                catch
                {
                    try { hPipe.Dispose(); } catch { }
                }
            }
            throw new IOException("CreateHardenedInboundPipeHandle failed for pipe " + pipeName);
        }

        private void AcceptLoop(bool isPrimary)
        {
            NamedPipeServerStream server = null;
            bool createdOnce = false;
            int myGen = 0;
            try
            {
                while (!_stopping)
                {
                    try
                    {
                        if (!isPrimary)
                        {
                            int readyIdx = WaitHandle.WaitAny(new WaitHandle[] { _primaryReadyEvt, _stopEvt });
                            if (readyIdx != 0 || _stopping) break;
                        }

                        bool justCreatedPrimary = false;
                        bool justRotatedPrimary = false;
                        string justCreatedPipe = null;
                        if (server == null)
                        {
                            string targetPipe;
                            string sddl;
                            bool rotated = false;
                            if (isPrimary)
                            {
                                bool forceRot = false;
                                try { forceRot = _primaryRotateEvt.WaitOne(0); } catch { }
                                lock (_stateLock)
                                {
                                    if (createdOnce || forceRot)
                                    {
                                        // V9-M1 / V12-M2: Rotate to a fresh unpredictable pipe name before recreating so a standard user can never squat or keep old ACL!
                                        _pipeName = CreateRandomPipeName();
                                        rotated = true;
                                    }
                                    targetPipe = _pipeName;
                                    sddl = BuildPipeSddl(_allowedUserSidProvider != null ? _allowedUserSidProvider() : null, _allowedUserSidProvider != null);
                                }
                                try { _primaryReadyEvt.Reset(); } catch { }
                                server = CreatePersistentPipeServer(targetPipe, sddl, true);
                                createdOnce = true;
                                myGen = Interlocked.Increment(ref _pipeGen);
                                justCreatedPrimary = true;
                                justRotatedPrimary = rotated;
                                justCreatedPipe = targetPipe;
                            }
                            else
                            {
                                // V13-M2: Consume any stale rotation signal before creating the new generation's secondary pipe so it is not torn down immediately
                                try { _secondaryRotateEvt.WaitOne(0); } catch { }
                                lock (_stateLock)
                                {
                                    targetPipe = _pipeName;
                                    myGen = Thread.VolatileRead(ref _pipeGen);
                                    sddl = BuildPipeSddl(_allowedUserSidProvider != null ? _allowedUserSidProvider() : null, _allowedUserSidProvider != null);
                                }
                                if (myGen <= 0)
                                {
                                    if (_stopEvt.WaitOne(40)) break;
                                    continue;
                                }
                                server = CreatePersistentPipeServer(targetPipe, sddl, false);
                            }
                        }

                        // V22-H4: Poll pending rotation BEFORE BeginWaitForConnection so a reconnect-looping client on a previous user session can NEVER starve pipe ACL rotation!
                        if (!justCreatedPrimary)
                        {
                            bool needPreRotate = false;
                            if (isPrimary)
                            {
                                try { needPreRotate = _primaryRotateEvt.WaitOne(0); } catch { }
                            }
                            else
                            {
                                needPreRotate = (Thread.VolatileRead(ref _pipeGen) != myGen);
                            }
                            if (needPreRotate)
                            {
                                try { server.Close(); } catch { }
                                try { server.Dispose(); } catch { }
                                server = null;
                                continue;
                            }
                        }

                        // Post BeginWaitForConnection BEFORE signaling ready/rotated so clients never hit the CreateNamedPipe->ConnectNamedPipe window
                        IAsyncResult connAr = server.BeginWaitForConnection(null, null);
                        if (justCreatedPrimary)
                        {
                            // V14-M1: Signal _secondaryRotateEvt BEFORE _primaryReadyEvt so secondary does not wake up, create gen N+1, and immediately tear it down
                            if (justRotatedPrimary)
                            {
                                try { _secondaryRotateEvt.Set(); } catch { }
                            }
                            try { _primaryReadyEvt.Set(); } catch { }
                            try { _rotationDoneEvt.Set(); } catch { }
                            if (justRotatedPrimary && _onPipeRotated != null)
                            {
                                string notifyPipe = justCreatedPipe;
                                ThreadPool.QueueUserWorkItem(delegate { try { _onPipeRotated(notifyPipe); } catch { } });
                            }
                        }
                        WaitHandle rotHandle = isPrimary ? (WaitHandle)_primaryRotateEvt : (WaitHandle)_secondaryRotateEvt;
                        // V22-H4: Place _stopEvt (0) and rotHandle (1) BEFORE connAr (2) so WaitForMultipleObjects lowest-index semantics strictly prioritize stop/rotate over client connects!
                        int waitIdx = WaitHandle.WaitAny(new WaitHandle[] { _stopEvt, rotHandle, connAr.AsyncWaitHandle });
                        // V14-M1: If secondary received a stale rotate signal for the SAME generation, keep waiting on current pipe instead of tearing it down
                        while (!isPrimary && waitIdx == 1 && !_stopping && Thread.VolatileRead(ref _pipeGen) == myGen)
                        {
                            waitIdx = WaitHandle.WaitAny(new WaitHandle[] { _stopEvt, rotHandle, connAr.AsyncWaitHandle });
                        }
                        if (waitIdx != 2 || _stopping)
                        {
                            try { server.Close(); } catch { }
                            try { server.EndWaitForConnection(connAr); } catch { }
                            try { server.Dispose(); } catch { }
                            server = null;
                            if (waitIdx == 0 || _stopping) break;
                            continue;
                        }
                        server.EndWaitForConnection(connAr);
                        if (_stopping) break;

                        bool pipeClosed = false;
                        try
                        {
                            uint clientSid;
                            if (IsAuthorizedPipeClient(server, out clientSid))
                            {
                                string trimmed = ReadBoundedLineAsync(server, _stopEvt, 500, out pipeClosed);
                                if (!string.IsNullOrWhiteSpace(trimmed))
                                {
                                    if (trimmed.StartsWith("IDLE:", StringComparison.Ordinal))
                                    {
                                        string rest = trimmed.Substring(5);
                                        string secPart = rest;
                                        bool hookMon = false;
                                        int sep = rest.IndexOf(':');
                                        if (sep > 0)
                                        {
                                            secPart = rest.Substring(0, sep);
                                            string flagPart = rest.Substring(sep + 1);
                                            hookMon = string.Equals(flagPart, "MON", StringComparison.Ordinal);
                                        }
                                        uint sec;
                                        if (uint.TryParse(secPart, out sec))
                                        {
                                            lock (_stateLock)
                                            {
                                                _lastIdleSeconds = sec;
                                                _lastHelperSessionId = clientSid;
                                                _lastHelperBadUsbHookMonitored = hookMon;
                                                _lastReportUtc = DateTime.UtcNow;
                                            }
                                        }
                                    }
                                    else if (string.Equals(trimmed, "BADUSB", StringComparison.Ordinal) ||
                                             string.Equals(trimmed, "BADUSB:R12", StringComparison.Ordinal) ||
                                             string.Equals(trimmed, "BADUSB:R3", StringComparison.Ordinal))
                                    {
                                        bool isRule3Msg = string.Equals(trimmed, "BADUSB:R3", StringComparison.Ordinal);
                                        lock (_stateLock)
                                        {
                                            _lastHelperSessionId = clientSid;
                                            _lastReportUtc = DateTime.UtcNow;
                                        }
                                        if (_onBadUsbDetectedWithRule != null)
                                        {
                                            bool r3Copy = isRule3Msg;
                                            ThreadPool.QueueUserWorkItem(delegate
                                            {
                                                try { _onBadUsbDetectedWithRule(r3Copy); } catch { }
                                            });
                                        }
                                        else if (_onBadUsbDetected != null)
                                        {
                                            ThreadPool.QueueUserWorkItem(delegate
                                            {
                                                try { _onBadUsbDetected(); } catch { }
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        finally
                        {
                            if (pipeClosed || (!isPrimary && Thread.VolatileRead(ref _pipeGen) != myGen))
                            {
                                try { server.Dispose(); } catch { }
                                server = null;
                            }
                            else if (server != null)
                            {
                                // Reuse the exact same persistent pipe handle (eliminates inter-connection pipe squatting window!)
                                try
                                {
                                    server.Disconnect();
                                }
                                catch
                                {
                                    try { server.Dispose(); } catch { }
                                    server = null;
                                }
                            }
                        }
                    }
                    catch
                    {
                        if (server != null)
                        {
                            try { server.Dispose(); } catch { }
                            server = null;
                        }
                        if (_stopping) break;
                        try { if (_stopEvt.WaitOne(200)) break; } catch { }
                    }
                }
            }
            finally
            {
                if (server != null)
                {
                    try { server.Dispose(); } catch { }
                }
            }
        }

        public void Dispose()
        {
            _stopping = true;
            try { _stopEvt.Set(); } catch { }
            try { _primaryReadyEvt.Set(); } catch { }
            try { _rotationDoneEvt.Set(); } catch { }
            bool joined = true;
            try
            {
                if (_acceptThread != null && _acceptThread.IsAlive) joined = _acceptThread.Join(600);
                if (_acceptThread2 != null && _acceptThread2.IsAlive) joined = _acceptThread2.Join(600) && joined;
            }
            catch { joined = false; }
            if (joined)
            {
                try { _stopEvt.Dispose(); } catch { }
                try { _primaryRotateEvt.Dispose(); } catch { }
                try { _secondaryRotateEvt.Dispose(); } catch { }
                try { _rotationDoneEvt.Dispose(); } catch { }
                try { _primaryReadyEvt.Dispose(); } catch { }
            }
        }
    }

    internal static class SessionHelperRunner
    {
        public const string HelperStopEventName = @"Global\DaysprojectUSBLockHelperStop_v3";
        public const string HelperStopEventPrefix = @"Global\DaysprojectUSBLockHelperStop_";

        public static string CreateRandomHelperStopEventName()
        {
            return HelperStopEventPrefix + NativeWin32.GenerateSecureHexToken(16);
        }

        public static EventWaitHandleSecurity BuildHelperStopEventSecurity()
        {
            EventWaitHandleSecurity sec = new EventWaitHandleSecurity();
            sec.AddAccessRule(new EventWaitHandleAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                EventWaitHandleRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new EventWaitHandleAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                EventWaitHandleRights.FullControl,
                AccessControlType.Allow));
            // Standard/UAC-filtered user helpers ONLY get Synchronize (wait-only; cannot Set/Reset the event!)
            sec.AddAccessRule(new EventWaitHandleAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                EventWaitHandleRights.Synchronize,
                AccessControlType.Allow));
            return sec;
        }

        public static EventWaitHandle CreatePersistentHelperStopEvent()
        {
            return CreatePersistentHelperStopEvent(CreateRandomHelperStopEventName());
        }

        public static EventWaitHandle CreatePersistentHelperStopEvent(string stopEventName)
        {
            if (string.IsNullOrEmpty(stopEventName)) return null;
            bool createdNew;
            try
            {
                EventWaitHandleSecurity sec = BuildHelperStopEventSecurity();
                try { sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)); } catch { }
                EventWaitHandle ev = new EventWaitHandle(false, EventResetMode.ManualReset, stopEventName, out createdNew, sec);
                if (!createdNew && !GuiPresenceBeacon.IsEventOwnedByAdminOrSystem(ev))
                {
                    try { ev.Dispose(); } catch { }
                    return null;
                }
                ev.Reset();
                return ev;
            }
            catch
            {
                try
                {
                    EventWaitHandle ev = new EventWaitHandle(false, EventResetMode.ManualReset, stopEventName, out createdNew, BuildHelperStopEventSecurity());
                    if (!GuiPresenceBeacon.IsEventOwnedByAdminOrSystem(ev))
                    {
                        try { ev.Dispose(); } catch { }
                        return null;
                    }
                    ev.Reset();
                    return ev;
                }
                catch
                {
                    return null;
                }
            }
        }

        public static void SignalStopAllHelpers()
        {
            // V10-H2: Signal BOTH the Service's active random-token stop event (from Admin/SYSTEM-only VolatileIpc) and legacy v3 event
            string dynStop = NativeWin32.GetActiveHelperStopEventName();
            if (IsValidHelperStopEventName(dynStop))
            {
                SignalStopAllHelpers(dynStop);
            }
            SignalStopAllHelpers(HelperStopEventName);
        }

        public static void SignalStopAllHelpers(string stopEventName)
        {
            if (string.IsNullOrEmpty(stopEventName)) return;
            try
            {
                using (EventWaitHandle ev = EventWaitHandle.OpenExisting(stopEventName, EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize | EventWaitHandleRights.ReadPermissions))
                {
                    if (GuiPresenceBeacon.IsEventOwnedByAdminOrSystem(ev))
                    {
                        ev.Set();
                    }
                }
            }
            catch { }
        }

        public static void ResetStopSignalBeforeSpawn()
        {
            ResetStopSignalBeforeSpawn(HelperStopEventName);
        }

        public static void ResetStopSignalBeforeSpawn(string stopEventName)
        {
            if (string.IsNullOrEmpty(stopEventName)) return;
            try
            {
                using (EventWaitHandle ev = EventWaitHandle.OpenExisting(stopEventName, EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize | EventWaitHandleRights.ReadPermissions))
                {
                    if (GuiPresenceBeacon.IsEventOwnedByAdminOrSystem(ev))
                    {
                        ev.Reset();
                    }
                }
            }
            catch { }
        }

        public static bool SendLineToNamedPipe(string pipeName, string line)
        {
            try
            {
                // Explicit PipeAccessRights constructor avoids GENERIC_WRITE (0x40000000) so non-elevated/standard users connect cleanly
                using (NamedPipeClientStream cli = new NamedPipeClientStream(
                    ".",
                    pipeName,
                    SessionTelemetryPipeServer.ClientWriteRights,
                    PipeOptions.None,
                    TokenImpersonationLevel.Identification,
                    HandleInheritability.None))
                {
                    cli.Connect(500);
                    byte[] data = Encoding.ASCII.GetBytes(line + "\n");
                    cli.Write(data, 0, data.Length);
                    cli.Flush();
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool IsValidHelperPipeName(string pipeName)
        {
            if (string.IsNullOrEmpty(pipeName) || !pipeName.StartsWith(SessionTelemetryPipeServer.PipeNamePrefix, StringComparison.Ordinal)) return false;
            return NativeWin32.IsValidHexToken(pipeName.Substring(SessionTelemetryPipeServer.PipeNamePrefix.Length), 16, 64);
        }

        private static bool IsValidHelperStopEventName(string stopEventName)
        {
            if (string.IsNullOrEmpty(stopEventName) || !stopEventName.StartsWith(HelperStopEventPrefix, StringComparison.Ordinal)) return false;
            return NativeWin32.IsValidHexToken(stopEventName.Substring(HelperStopEventPrefix.Length), 16, 64);
        }

        public static int Run(bool enableBadUsb)
        {
            return Run(enableBadUsb, null, null, false);
        }

        public static int Run(bool enableBadUsb, string pipeName, string stopEventName)
        {
            return Run(enableBadUsb, pipeName, stopEventName, false);
        }

        public static int Run(bool enableBadUsb, string pipeName, string stopEventName, bool hasHotNewHid)
        {
            // V9-M1: Require Service-provisioned random per-instance pipe & stop event names (reject legacy/injected names)
            if (!IsValidHelperPipeName(pipeName) || !IsValidHelperStopEventName(stopEventName))
            {
                return 0;
            }
            if (!NativeWin32.IsCurrentSessionActive()) return 0;

            // V11-H2: Do NOT gate helper startup on any user-session Local\ mutex (pipe name is enumerable via \\.\pipe\);
            // Service enforces single-helper lifecycle authoritatively via _activeHelperPid/_activeHelperProcessHandle & pipe PID validation!

            EventWaitHandle stopEvt = null;
            BadUsbGuard badUsb = null;
            HiddenDeviceNotifyWindow devSink = null;
            System.Windows.Forms.Timer pollTimer = null;
            string activePipe = pipeName;
            try
            {
                try { stopEvt = EventWaitHandle.OpenExisting(stopEventName, EventWaitHandleRights.Synchronize); }
                catch { stopEvt = null; }
                // Fail-closed: if the Service-owned stop event does not exist yet, exit immediately
                if (stopEvt == null || stopEvt.WaitOne(0))
                {
                    return 0;
                }

                if (enableBadUsb)
                {
                    badUsb = new BadUsbGuard(null, null, delegate(bool isRule3Hit) { SendLineToNamedPipe(activePipe, isRule3Hit ? "BADUSB:R3" : "BADUSB:R12"); });
                    badUsb.SyncProtectionState(true);
                    // V15-H6: If Service saw a newly plugged USB HID before login/helper spawn, keep Rules #1/#2 armed!
                    if (hasHotNewHid) badUsb.MarkRecentNewHidWindow();
                    devSink = new HiddenDeviceNotifyWindow(
                        delegate { if (badUsb != null) badUsb.NotifyUsbTopologyChanged(); },
                        null,
                        delegate(int wtsCode, int sid)
                        {
                            // V20-H1 / V21-H3: Track both Lock and Unlock transitions so Win+L duration never drains or promotes pending/--badusb-hot HIDs
                            if (badUsb != null)
                            {
                                if (wtsCode == NativeWin32.WTS_SESSION_LOCK)
                                {
                                    badUsb.NotifySessionLockState(true);
                                }
                                else if (wtsCode == NativeWin32.WTS_SESSION_UNLOCK)
                                {
                                    badUsb.NotifySessionLockState(false);
                                    badUsb.NotifyUsbTopologyChanged();
                                }
                            }
                        },
                        false);
                }

                // Instant stop waiter so Windows Service stop / Uninstall / session switch kills helper within ~50ms
                int stopRequested = 0;
                {
                    EventWaitHandle stopRef = stopEvt;
                    Thread stopWaiter = new Thread(delegate()
                    {
                        try
                        {
                            if (stopRef.WaitOne())
                            {
                                Interlocked.Exchange(ref stopRequested, 1);
                                try { Application.Exit(); } catch { }
                            }
                        }
                        catch { }
                    });
                    stopWaiter.IsBackground = true;
                    stopWaiter.Start();
                }

                int consecutivePipeFails = 0;
                int pipeSendBusy = 0;
                pollTimer = new System.Windows.Forms.Timer();
                pollTimer.Interval = 2000;
                pollTimer.Tick += delegate
                {
                    // V9-M4: Use WTSQuerySessionInformationW(WTS_CURRENT_SESSION, WTSConnectState) instead of WTSEnumerateSessionsW (works on hardened RDP!)
                    bool switchedOut = !NativeWin32.IsCurrentSessionActive();
                    if (Thread.VolatileRead(ref stopRequested) != 0 ||
                        Thread.VolatileRead(ref consecutivePipeFails) >= 8 ||
                        switchedOut ||
                        (stopEvt != null && stopEvt.WaitOne(0)))
                    {
                        pollTimer.Stop();
                        Application.ExitThread();
                        return;
                    }
                    // Offload pipe connect/write to ThreadPool so the STA thread hosting WH_KEYBOARD_LL NEVER blocks (avoids LowLevelHooksTimeout silent hook removal!)
                    if (Interlocked.CompareExchange(ref pipeSendBusy, 1, 0) == 0)
                    {
                        uint idleSec = NativeWin32.GetUserIdleSeconds();
                        string deskNm;
                        bool deskLocked = NativeWin32.IsInputDesktopLockedOrNonDefault(out deskNm);
                        bool hookMon = enableBadUsb && badUsb != null && badUsb.IsHookActive && !deskLocked;
                        string payload = "IDLE:" + idleSec + (hookMon ? ":MON" : ":NOLOCK");
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            try
                            {
                                if (SendLineToNamedPipe(activePipe, payload))
                                {
                                    Interlocked.Exchange(ref consecutivePipeFails, 0);
                                }
                                else
                                {
                                    if (Interlocked.Increment(ref consecutivePipeFails) >= 8)
                                    {
                                        Interlocked.Exchange(ref stopRequested, 1);
                                        try { Application.Exit(); } catch { }
                                    }
                                }
                            }
                            finally
                            {
                                Interlocked.Exchange(ref pipeSendBusy, 0);
                            }
                        });
                    }
                };
                // Report immediately once on startup asynchronously (keeps STA hook pump responsive)
                if (Interlocked.CompareExchange(ref pipeSendBusy, 1, 0) == 0)
                {
                    string initDesk;
                    bool initLocked = NativeWin32.IsInputDesktopLockedOrNonDefault(out initDesk);
                    bool initMon = enableBadUsb && badUsb != null && badUsb.IsHookActive && !initLocked;
                    string initPayload = "IDLE:" + NativeWin32.GetUserIdleSeconds() + (initMon ? ":MON" : ":NOLOCK");
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            if (SendLineToNamedPipe(activePipe, initPayload))
                            {
                                Interlocked.Exchange(ref consecutivePipeFails, 0);
                            }
                            else
                            {
                                Interlocked.Increment(ref consecutivePipeFails);
                            }
                        }
                        finally
                        {
                            Interlocked.Exchange(ref pipeSendBusy, 0);
                        }
                    });
                }
                if (Thread.VolatileRead(ref stopRequested) != 0 || (stopEvt != null && stopEvt.WaitOne(0)))
                {
                    return 0;
                }
                pollTimer.Start();
                Application.Run();
                return 0;
            }
            catch
            {
                return 0;
            }
            finally
            {
                if (pollTimer != null) { try { pollTimer.Stop(); pollTimer.Dispose(); } catch { } }
                if (badUsb != null) { try { badUsb.Dispose(); } catch { } }
                if (devSink != null) { try { devSink.Dispose(); } catch { } }
                if (stopEvt != null) { try { stopEvt.Dispose(); } catch { } }
            }
        }
    }
}
