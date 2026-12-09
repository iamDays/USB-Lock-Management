// Guard/GuardAndService.cs - Headless Background Auto-Guard Daemon & LocalSystem Windows Service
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
    internal static class GuardDaemon
    {
        public static int Run(UsbEngine engine)
        {
            bool createdNew;
            Mutex instanceMutex = UsbEngine.CreateWorldAccessibleMutex(UsbEngine.GuardInstanceMutexName, out createdNew);
            if (!createdNew || instanceMutex == null)
            {
                if (instanceMutex != null) { try { instanceMutex.Dispose(); } catch { } }
                return 0; // Another --guard instance is already active
            }

            EventWaitHandle stopEvent = null;
            HiddenDeviceNotifyWindow sink = null;
            UsbFileAuditor auditor = null;
            System.Windows.Forms.Timer periodicTimer = null;
            System.Windows.Forms.Timer debounceTimer = null;
            bool cleanExit = false;
            Microsoft.Win32.SessionEndingEventHandler onSessionEnding = delegate(object ss, Microsoft.Win32.SessionEndingEventArgs se)
            {
                int mySid = 0;
                try { mySid = Process.GetCurrentProcess().SessionId; } catch { }
                // In Session 0 (NT AUTHORITY\SYSTEM), ignore user Logoff so Auto-Guard stays alive 24/7 across user logouts!
                if (mySid == 0 && se != null && se.Reason == Microsoft.Win32.SessionEndReasons.Logoff)
                {
                    return;
                }
                cleanExit = true;
                try { engine.RecordCleanShutdownAndClearGuardHeartbeat(); } catch { }
                try { engine.NotifyServerGoingOffline("shutdown"); } catch { }
            };
            Microsoft.Win32.PowerModeChangedEventHandler onPowerModeChanged = delegate(object ps, Microsoft.Win32.PowerModeChangedEventArgs pe)
            {
                if (pe == null) return;
                if (pe.Mode == Microsoft.Win32.PowerModes.Suspend)
                {
                    try { engine.NoteCoordinatorPowerResumedOrSuspended(); } catch { }
                    if (!GuiPresenceBeacon.IsGuiActive())
                    {
                        ThreadPool.QueueUserWorkItem(delegate { try { engine.NotifyServerGoingOffline("sleep"); } catch { } });
                    }
                }
                else if (pe.Mode == Microsoft.Win32.PowerModes.Resume)
                {
                    try { engine.NoteCoordinatorPowerResumedOrSuspended(); } catch { }
                    try { engine.WakeAgentHeartbeatImmediately(); } catch { }
                }
            };

            try
            {
                try { Microsoft.Win32.SystemEvents.SessionEnding += onSessionEnding; } catch { }
                try { Microsoft.Win32.SystemEvents.PowerModeChanged += onPowerModeChanged; } catch { }
                // V9-H3: Never fall back to an un-ACL'd Global\ event or throw on squatted stop event
                stopEvent = GuiPresenceBeacon.CreateNamedEvent(UsbEngine.GuardStopEventName, false, EventResetMode.ManualReset);
                if (stopEvent != null)
                {
                    try { stopEvent.Reset(); } catch { }
                }

                // Cek status boot baru, Windows Safe Mode, atau pemulihan paksa Watchdog secara atomik sebelum menandai Guard aktif
                try { engine.CheckBootAndMarkGuardHeartbeatRunning(true); } catch { }

                auditor = new UsbFileAuditor(engine, true, null);

                // Initial enforcement check on boot (V16-M10: always sync system tool locks for logged-in users even when all locks are OFF)
                try { engine.SyncSystemToolLocksForCurrentUsersPass(); } catch { }
                if (!GuiPresenceBeacon.IsGuiActive())
                {
                    try { engine.EnforceActiveLocksPass(); } catch { }
                    try { auditor.SyncMountedUsbDrives(); } catch { }
                }

                debounceTimer = new System.Windows.Forms.Timer();
                debounceTimer.Interval = 350;
                debounceTimer.Tick += delegate
                {
                    debounceTimer.Stop();
                    if (!GuiPresenceBeacon.IsGuiActive())
                    {
                        try { engine.EnforceActiveLocksPass(); } catch { }
                        try { auditor.SyncMountedUsbDrives(); } catch { }
                    }
                    else
                    {
                        auditor.ReleaseAllWatchers();
                    }
                };

                int guardSid = 0;
                try { guardSid = Process.GetCurrentProcess().SessionId; } catch { }
                sink = new HiddenDeviceNotifyWindow(
                    delegate
                    {
                        debounceTimer.Stop();
                        debounceTimer.Start();
                    },
                    delegate
                    {
                        auditor.ReleaseAllWatchers(true);
                    },
                    delegate(int wtsCode, int sessionId)
                    {
                        if (wtsCode == NativeWin32.WTS_SESSION_LOGON ||
                            wtsCode == NativeWin32.WTS_CONSOLE_CONNECT ||
                            wtsCode == NativeWin32.WTS_REMOTE_CONNECT)
                        {
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try { Thread.Sleep(450); engine.SyncSystemToolLocksForCurrentUsersPass(); } catch { }
                            });
                            return;
                        }
                        if (wtsCode == NativeWin32.WTS_SESSION_LOCK ||
                            wtsCode == NativeWin32.WTS_CONSOLE_DISCONNECT ||
                            wtsCode == NativeWin32.WTS_REMOTE_DISCONNECT ||
                            wtsCode == NativeWin32.WTS_SESSION_LOGOFF)
                        {
                            if (guardSid == 0 && wtsCode != NativeWin32.WTS_CONSOLE_DISCONNECT)
                            {
                                if (NativeWin32.HasOtherActiveInteractiveSession((uint)sessionId))
                                {
                                    return;
                                }
                            }
                            if (!GuiPresenceBeacon.IsGuiActiveInSession((uint)sessionId))
                            {
                                string reason = wtsCode == NativeWin32.WTS_SESSION_LOCK
                                    ? "Layar Windows terkunci (Win+L)"
                                    : (wtsCode == NativeWin32.WTS_REMOTE_DISCONNECT
                                        ? "Sesi Remote Desktop terputus"
                                        : (wtsCode == NativeWin32.WTS_CONSOLE_DISCONNECT
                                            ? "Sesi konsol pengguna terputus (Switch User)"
                                            : "Pengguna logout dari Windows"));
                                ThreadPool.QueueUserWorkItem(delegate { try { engine.TriggerAutoIdleOrSessionLock(reason); } catch { } });
                            }
                        }
                    },
                    guardSid == 0);
                try { auditor.SetNotificationWindowHandle(sink.Handle); } catch { }

                int tickCounter = 0;
                int tgTickCounter = 0;
                int hubBusy = 0;
                periodicTimer = new System.Windows.Forms.Timer();
                periodicTimer.Interval = 1000;
                periodicTimer.Tick += delegate
                {
                    if (stopEvent != null && stopEvent.WaitOne(0))
                    {
                        cleanExit = true;
                        periodicTimer.Stop();
                        Application.ExitThread();
                        return;
                    }

                    bool guiOpen = GuiPresenceBeacon.IsGuiActive();
                    if (guiOpen)
                    {
                        try { engine.StopFleetHubServer(); } catch { }
                    }
                    else if (Interlocked.CompareExchange(ref hubBusy, 1, 0) == 0)
                    {
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            try
                            {
                                if (!cleanExit && !GuiPresenceBeacon.IsGuiActive())
                                {
                                    engine.EnsureFleetHubState();
                                }
                            }
                            catch { }
                            finally { Interlocked.Exchange(ref hubBusy, 0); }
                        });
                    }

                    tgTickCounter++;
                    if (tgTickCounter >= 2)
                    {
                        tgTickCounter = 0;
                        if (!guiOpen)
                        {
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try { engine.CheckCoordinatorOfflineAlertsPass(); } catch { }
                                try { engine.PollTelegramRemoteCommandsPass(); } catch { }
                                try { engine.PollFleetAgentPass(); } catch { }
                            });
                        }
                    }

                    tickCounter++;
                    if (tickCounter >= 3)
                    {
                        tickCounter = 0;
                        if (!guiOpen)
                        {
                            try { engine.EnforceActiveLocksPass(); } catch { }
                            try { auditor.SyncMountedUsbDrives(); } catch { }
                        }
                        else
                        {
                            auditor.ReleaseAllWatchers();
                        }
                    }
                };
                // Fast kernel-level stop waiter so InstallToSystem / upgrade does not wait up to 1000ms for timer tick
                EventWaitHandle stopRef = stopEvent;
                Thread stopWatcher = new Thread(delegate()
                {
                    try
                    {
                        if (stopRef != null && stopRef.WaitOne())
                        {
                            cleanExit = true;
                            try { engine.StopFleetHubServer(); } catch { }
                            try { Application.Exit(); } catch { }
                        }
                    }
                    catch { }
                });
                stopWatcher.IsBackground = true;
                stopWatcher.Start();

                periodicTimer.Start();

                Application.Run();
                return 0;
            }
            finally
            {
                try { engine.StopFleetHubServer(); } catch { }
                try { Microsoft.Win32.SystemEvents.SessionEnding -= onSessionEnding; } catch { }
                try { Microsoft.Win32.SystemEvents.PowerModeChanged -= onPowerModeChanged; } catch { }
                if (cleanExit && UsbEngine.IsSystemInstallationIntact())
                {
                    try { engine.SetGuardHeartbeatState(false); } catch { }
                }
                if (periodicTimer != null) periodicTimer.Dispose();
                if (debounceTimer != null) debounceTimer.Dispose();
                if (auditor != null) auditor.Dispose();
                if (sink != null) sink.Dispose();
                if (stopEvent != null) stopEvent.Dispose();
                try { instanceMutex.ReleaseMutex(); } catch { }
                try { instanceMutex.Dispose(); } catch { }
            }
        }
    }

    // ========================================================================
    // 6. NATIVE WINDOWS SERVICE (LocalSystem / Session 0 — RUNS BEFORE LOGIN)
    // ========================================================================

    internal sealed class UsbLockWindowsService : ServiceBase
    {
        private volatile ManualResetEvent _stopSignal;
        private Thread _workerThread;
        private volatile bool _cleanExit;
        private volatile bool _isSystemShutdown;
        private volatile UsbEngine _activeEngine;
        private readonly object _helperLock = new object();
        private bool _serviceStopping;
        private long _helperGeneration;
        private string _helperStopEventName;
        private string _activePipeName;
        private EventWaitHandle _helperStopEvent;
        private IntPtr _activeHelperProcessHandle = IntPtr.Zero;
        private uint _activeHelperPid;
        private uint _activeHelperSessionId;
        private bool _activeHelperBadUsb;
        private volatile bool _helperRestartRequested;
        private bool _lastHelperDiedUnexpectedly;
        // V14-H8: Default initial pipe SDDL to SYSTEM_ONLY (never wide AU at boot or while GUI owns the active session)
        private string _activeSessionUserSid = "SYSTEM_ONLY";
        private string _syncedPipeUserSid = "SYSTEM_ONLY";
        // V18-H7 / V19-M7 / V20-M8: Per-session lock tracking so multi-user Lock/Unlock/Switch User never races or sticks across sessions
        private readonly HashSet<uint> _lockedSessionIds = new HashSet<uint>();
        private bool _resetPendingHidsOnUnlock;

        private bool IsSessionLocked(uint sessionId)
        {
            lock (_helperLock)
            {
                return _lockedSessionIds.Contains(sessionId);
            }
        }

        internal void ApplySessionLockStateChangeForTest(SessionChangeReason reason, uint sessionId)
        {
            lock (_helperLock)
            {
                if (reason == SessionChangeReason.SessionLock)
                {
                    _lockedSessionIds.Add(sessionId);
                }
                else if (reason == SessionChangeReason.SessionUnlock ||
                         reason == SessionChangeReason.SessionLogoff ||
                         reason == SessionChangeReason.SessionLogon)
                {
                    _lockedSessionIds.Remove(sessionId);
                }
            }
        }

        internal bool IsSessionLockedForTest(uint sessionId)
        {
            return IsSessionLocked(sessionId);
        }
        // V18-M1 / V19-L4: Separate R12 vs R3 cooldowns + single-flight guard so R12 cannot silence R3 escalation
        private long _lastBadUsbPipeAlertR12TickMs;
        private long _lastBadUsbPipeAlertR3TickMs;
        private int _badUsbPipeAlertInFlight;

        private bool HasTrackedHelper()
        {
            lock (_helperLock)
            {
                return _activeHelperPid > 0 || _activeHelperProcessHandle != IntPtr.Zero;
            }
        }

        private bool IsServiceStopping()
        {
            lock (_helperLock)
            {
                return _serviceStopping;
            }
        }

        private void TerminateTrackedHelper()
        {
            TerminateTrackedHelper(-1L);
        }

        // V9-M3: Signal _helperStopEvent INSIDE _helperLock and honor expectedGeneration so an async OnSessionChange
        // callback can never set _helperStopEvent after the worker loop already spawned a newer helper!
        private void TerminateTrackedHelper(long expectedGeneration)
        {
            IntPtr hProcToStop = IntPtr.Zero;
            string stopNameFallback = null;
            lock (_helperLock)
            {
                if (expectedGeneration >= 0L && _helperGeneration != expectedGeneration)
                {
                    return;
                }
                hProcToStop = _activeHelperProcessHandle;
                _activeHelperProcessHandle = IntPtr.Zero;
                _activeHelperPid = 0;
                _activeHelperSessionId = 0;
                _activeHelperBadUsb = false;
                if (_helperStopEvent != null)
                {
                    try { _helperStopEvent.Set(); } catch { }
                }
                else
                {
                    stopNameFallback = _helperStopEventName;
                }
            }
            if (!string.IsNullOrEmpty(stopNameFallback))
            {
                SessionHelperRunner.SignalStopAllHelpers(stopNameFallback);
            }
            if (hProcToStop != IntPtr.Zero)
            {
                try
                {
                    // Live OS process handle prevents PID-reuse from ever killing another process!
                    if (NativeWin32.WaitForSingleObject(hProcToStop, 250) != 0)
                    {
                        try { NativeWin32.TerminateProcess(hProcToStop, 0U); } catch { }
                        try { NativeWin32.WaitForSingleObject(hProcToStop, 500); } catch { }
                    }
                }
                catch { }
                finally
                {
                    try { NativeWin32.CloseHandle(hProcToStop); } catch { }
                }
            }
        }

        public UsbLockWindowsService()
        {
            ServiceName = UsbEngine.WindowsServiceName;
            CanStop = true;
            CanShutdown = true;
            CanHandleSessionChangeEvent = true;
            CanHandlePowerEvent = true;
            AutoLog = false;
        }

        protected override bool OnPowerEvent(PowerBroadcastStatus powerStatus)
        {
            try
            {
                UsbEngine eng = _activeEngine;
                if (eng != null)
                {
                    if (powerStatus == PowerBroadcastStatus.Suspend)
                    {
                        eng.NoteCoordinatorPowerResumedOrSuspended();
                        if (!GuiPresenceBeacon.IsGuiActive())
                        {
                            // Fire offline notice on a background thread and bound SCM OnPowerEvent wait to <= 400ms
                            using (ManualResetEvent sent = new ManualResetEvent(false))
                            {
                                ThreadPool.QueueUserWorkItem(delegate
                                {
                                    try { eng.NotifyServerGoingOffline("sleep"); } catch { }
                                    finally { try { sent.Set(); } catch { } }
                                });
                                sent.WaitOne(400);
                            }
                        }
                    }
                    else if (powerStatus == PowerBroadcastStatus.ResumeSuspend ||
                             powerStatus == PowerBroadcastStatus.ResumeAutomatic ||
                             powerStatus == PowerBroadcastStatus.ResumeCritical)
                    {
                        eng.NoteCoordinatorPowerResumedOrSuspended();
                        eng.WakeAgentHeartbeatImmediately();
                        if (!GuiPresenceBeacon.IsGuiActive())
                        {
                            ThreadPool.QueueUserWorkItem(delegate { try { eng.PollFleetAgentPass(); } catch { } });
                        }
                    }
                }
            }
            catch { }
            return base.OnPowerEvent(powerStatus);
        }

        protected override void OnStart(string[] args)
        {
            _cleanExit = false;
            _isSystemShutdown = false;
            lock (_helperLock) { _serviceStopping = false; }
            _stopSignal = new ManualResetEvent(false);
            _workerThread = new Thread(RunServiceLoop);
            _workerThread.IsBackground = false;
            _workerThread.Start();
        }

        protected override void OnStop()
        {
            RequestWorkerStop(false);
        }

        protected override void OnShutdown()
        {
            RequestWorkerStop(true);
        }

        protected override void OnSessionChange(SessionChangeDescription changeDescription)
        {
            try
            {
                if (changeDescription.Reason == SessionChangeReason.SessionLock ||
                    changeDescription.Reason == SessionChangeReason.SessionLogoff ||
                    changeDescription.Reason == SessionChangeReason.ConsoleDisconnect ||
                    changeDescription.Reason == SessionChangeReason.RemoteDisconnect)
                {
                    bool allowTrigger = true;
                    if (changeDescription.Reason != SessionChangeReason.ConsoleDisconnect)
                    {
                        if (NativeWin32.HasOtherActiveInteractiveSession((uint)changeDescription.SessionId))
                        {
                            allowTrigger = false;
                        }
                    }
                    UsbEngine eng = _activeEngine;
                    // The GUI only receives WTS events for its OWN session; the Service must handle every other session
                    if (allowTrigger && eng != null && !GuiPresenceBeacon.IsGuiActiveInSession((uint)changeDescription.SessionId))
                    {
                        string reason = changeDescription.Reason == SessionChangeReason.SessionLock
                            ? "Layar Windows terkunci (Win+L)"
                            : (changeDescription.Reason == SessionChangeReason.RemoteDisconnect
                                ? "Sesi Remote Desktop terputus"
                                : (changeDescription.Reason == SessionChangeReason.ConsoleDisconnect
                                    ? "Sesi konsol pengguna terputus (Switch User)"
                                    : "Pengguna logout dari Windows"));
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            try { eng.TriggerAutoIdleOrSessionLock(reason); } catch { }
                        });
                    }
                }
                if (changeDescription.Reason == SessionChangeReason.SessionLogon ||
                    changeDescription.Reason == SessionChangeReason.ConsoleConnect ||
                    changeDescription.Reason == SessionChangeReason.RemoteConnect)
                {
                    // V15-H9: Re-sync Windows tool locks (including clearing all-OFF locks) whenever another user logs on so previously logged-out hives are never stranded locked!
                    UsbEngine engLogon = _activeEngine;
                    if (engLogon != null)
                    {
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            try { Thread.Sleep(400); engLogon.SyncSystemToolLocksForCurrentUsersPass(); } catch { }
                        });
                    }
                }
                if (changeDescription.Reason == SessionChangeReason.SessionLock)
                {
                    lock (_helperLock) { _lockedSessionIds.Add((uint)changeDescription.SessionId); }
                }
                else if (changeDescription.Reason == SessionChangeReason.SessionUnlock)
                {
                    // V19-M7 / V20-H1 / V20-M8: Reset pending HID timestamps WITHOUT killing a verified-live BadUSB helper in this session,
                    // while checking WaitForSingleObject(0) so a crashed helper triggers immediate respawn on unlock!
                    bool needSpawn = false;
                    long unlGen = 0L;
                    bool badUsbWanted = false;
                    try
                    {
                        UsbEngine engRefU = _activeEngine;
                        if (engRefU != null) badUsbWanted = engRefU.IsAntiBadUsbEnabled();
                    }
                    catch { }
                    lock (_helperLock)
                    {
                        _lockedSessionIds.Remove((uint)changeDescription.SessionId);
                        _resetPendingHidsOnUnlock = true;
                        // V21-L4: Only WAIT_TIMEOUT (0x102) confirms a live handle (WAIT_FAILED must respawn); keep healthy Idle-only helpers alive when BadUSB is off!
                        bool procAlive = _activeHelperProcessHandle != IntPtr.Zero &&
                                         NativeWin32.WaitForSingleObject(_activeHelperProcessHandle, 0U) == 0x00000102U;
                        bool aliveForSession = procAlive &&
                                               _activeHelperSessionId == (uint)changeDescription.SessionId &&
                                               (_activeHelperBadUsb || !badUsbWanted);
                        if (!aliveForSession)
                        {
                            unlGen = ++_helperGeneration;
                            _helperRestartRequested = true;
                            needSpawn = true;
                        }
                    }
                    if (needSpawn) ThreadPool.QueueUserWorkItem(delegate { TerminateTrackedHelper(unlGen); });
                }
                if (changeDescription.Reason == SessionChangeReason.SessionLogon ||
                    changeDescription.Reason == SessionChangeReason.SessionLogoff ||
                    changeDescription.Reason == SessionChangeReason.ConsoleConnect ||
                    changeDescription.Reason == SessionChangeReason.RemoteConnect ||
                    changeDescription.Reason == SessionChangeReason.ConsoleDisconnect ||
                    changeDescription.Reason == SessionChangeReason.RemoteDisconnect)
                {
                    // V20-M8: Clear per-session lock entry only for that session on fresh Logon/Logoff (never clobber other sessions on Switch User)
                    if (changeDescription.Reason == SessionChangeReason.SessionLogon ||
                        changeDescription.Reason == SessionChangeReason.SessionLogoff)
                    {
                        lock (_helperLock) { _lockedSessionIds.Remove((uint)changeDescription.SessionId); }
                    }
                    long changeGen;
                    lock (_helperLock)
                    {
                        changeGen = ++_helperGeneration;
                        _helperRestartRequested = true;
                    }
                    ThreadPool.QueueUserWorkItem(delegate { TerminateTrackedHelper(changeGen); });
                }
            }
            catch { }
        }

        private void RequestWorkerStop(bool isSystemShutdown)
        {
            _isSystemShutdown = isSystemShutdown;
            _cleanExit = true;
            lock (_helperLock)
            {
                _serviceStopping = true;
            }
            // Signal worker loop so teardown, shutdown persistence, and offline notice execute deterministically inside using (engine) BEFORE engine.Dispose()
            ManualResetEvent sig = _stopSignal;
            try { if (sig != null) sig.Set(); } catch { }
            try { TerminateTrackedHelper(); } catch { }
            try
            {
                if (_workerThread != null && _workerThread != Thread.CurrentThread && _workerThread.IsAlive)
                {
                    _workerThread.Join(5000);
                }
            }
            catch { }
        }

        private void RunServiceLoop()
        {
            bool createdNew = false;
            Mutex instanceMutex = null;
            UsbFileAuditor auditor = null;
            SessionTelemetryPipeServer pipeServer = null;
            IntPtr hCmDiskNotify = IntPtr.Zero;
            NativeWin32.CM_NOTIFY_CALLBACK cmDiskCallback = null;
            IntPtr hCmVolNotify = IntPtr.Zero;
            NativeWin32.CM_NOTIFY_CALLBACK cmVolCallback = null;
            IntPtr hCmUsbNotify = IntPtr.Zero;
            NativeWin32.CM_NOTIFY_CALLBACK cmUsbCallback = null;
            IntPtr hCmKbNotify = IntPtr.Zero;
            NativeWin32.CM_NOTIFY_CALLBACK cmKbCallback = null;
            string exeDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            int netPollBusy = 0;
            int helperPollBusy = 0;
            int enfBusy = 0;
            int hubBusy = 0;
            int diskArrivalBusy = 0;
            int diskArrivalPending = 0;
            int volCbInFlight = 0;
            int volUsbPending = 0;
            int kbCbInFlight = 0;
            bool idleTriggered = false;
            DateTime lastHelperSpawnUtc = DateTime.MinValue;
            object baselineLock = new object();
            HashSet<string> serviceInitialBaseline = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> serviceBadUsbBaseline = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, long> servicePendingHidFirstSeenMs = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> serviceBlockedBadUsbIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            long lastBaselineScanMs = 0L;

            try
            {
                // V10-M3: Proactively yield any legacy v4.0.6 --guard daemon before acquiring tokenized Service mutex
                UsbEngine.SignalGuardDaemonStop();

                string svcMutexName = UsbEngine.GuardInstanceMutexName;
                for (int tryTake = 0; tryTake < 10; tryTake++)
                {
                    instanceMutex = UsbEngine.CreateWorldAccessibleMutex(svcMutexName, out createdNew);
                    if (createdNew && instanceMutex != null) break;
                    if (instanceMutex != null) { try { instanceMutex.Dispose(); } catch { } }
                    instanceMutex = null;
                    // Yield any legacy --guard instance so Windows Service takes primary control
                    UsbEngine.SignalGuardDaemonStop();
                    ManualResetEvent s0 = _stopSignal;
                    if (s0 != null && s0.WaitOne(250))
                    {
                        _cleanExit = true;
                        return;
                    }
                }
                if (!createdNew || instanceMutex == null)
                {
                    // Leave _cleanExit = false so finally exits with ExitCode=1 for SCM auto-recovery (zero zombie Service)
                    return;
                }

                // V22-L8: Publish ActiveHelperStop in HKLM ONLY AFTER owning GuardInstanceMutexName so a losing contender never clobbers the live Service's stop event!
                string svcStopName = SessionHelperRunner.CreateRandomHelperStopEventName();
                string svcPipeName = SessionTelemetryPipeServer.CreateRandomPipeName();
                lock (_helperLock)
                {
                    _helperStopEventName = svcStopName;
                    _activePipeName = svcPipeName;
                    _helperStopEvent = SessionHelperRunner.CreatePersistentHelperStopEvent(svcStopName);
                }
                NativeWin32.SetActiveHelperStopEventName(svcStopName);

                using (UsbEngine engine = new UsbEngine(exeDir, false))
                {
                    try
                    {
                    _activeEngine = engine;
                    // Atomic boot/Safe-Mode/Watchdog check BEFORE setting Guard heartbeat active
                    try { engine.CheckBootAndMarkGuardHeartbeatRunning(true); } catch { }
                    try
                    {
                        HashSet<string> snap0 = engine.GetPresentUsbHidRootIds();
                        lock (baselineLock)
                        {
                            serviceInitialBaseline = new HashSet<string>(snap0, StringComparer.OrdinalIgnoreCase);
                            serviceBadUsbBaseline = snap0;
                            servicePendingHidFirstSeenMs.Clear();
                            serviceBlockedBadUsbIds.Clear();
                        }
                    }
                    catch { }

                    auditor = new UsbFileAuditor(engine, true, null);

                    // Session-0 native PnP volume notification via CM_Register_Notification (no HWND/WinForms pump needed!)
                    UsbFileAuditor audRef = auditor;
                    UsbEngine engRef = engine;
                    // V19-H11 / V20-C2: Pre-mount GUID_DEVINTERFACE_DISK callback applies per-disk ReadOnly IOCTL via coalescing single-flight worker (bounded threads + clean shutdown drain)
                    Action scheduleDiskArrivalPass = null;
                    scheduleDiskArrivalPass = delegate
                    {
                        Interlocked.Exchange(ref diskArrivalPending, 1);
                        if (Interlocked.CompareExchange(ref diskArrivalBusy, 1, 0) != 0) return;
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            try
                            {
                                while (!IsServiceStopping() && Interlocked.Exchange(ref diskArrivalPending, 0) != 0)
                                {
                                    try { engRef.ApplyFastReadOnlyOnDiskArrival(); } catch { }
                                }
                            }
                            finally
                            {
                                Interlocked.Exchange(ref diskArrivalBusy, 0);
                                if (!IsServiceStopping() && Interlocked.CompareExchange(ref diskArrivalPending, 0, 0) != 0)
                                {
                                    scheduleDiskArrivalPass();
                                }
                            }
                        });
                    };
                    cmDiskCallback = delegate(IntPtr hNot, IntPtr ctx, uint act, IntPtr ed, uint sz)
                    {
                        if (!IsServiceStopping() && act == NativeWin32.CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL)
                        {
                            scheduleDiskArrivalPass();
                        }
                        return 0;
                    };
                    Action scheduleVolOrUsbPass = null;
                    scheduleVolOrUsbPass = delegate
                    {
                        Interlocked.Exchange(ref volUsbPending, 1);
                        if (Interlocked.CompareExchange(ref volCbInFlight, 1, 0) != 0) return;
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            try
                            {
                                while (!IsServiceStopping() && Interlocked.Exchange(ref volUsbPending, 0) != 0)
                                {
                                    if (!GuiPresenceBeacon.IsGuiActive())
                                    {
                                        try { engRef.EnforceActiveLocksPass(); } catch { }
                                        try { audRef.SyncMountedUsbDrives(); } catch { }
                                    }
                                }
                            }
                            finally
                            {
                                Interlocked.Exchange(ref volCbInFlight, 0);
                                if (!IsServiceStopping() && Interlocked.CompareExchange(ref volUsbPending, 0, 0) != 0)
                                {
                                    scheduleVolOrUsbPass();
                                }
                            }
                        });
                    };
                    cmVolCallback = delegate(IntPtr hNot, IntPtr ctx, uint act, IntPtr ed, uint sz)
                    {
                        if (!IsServiceStopping() &&
                            (act == NativeWin32.CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL ||
                             act == NativeWin32.CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL))
                        {
                            if (!GuiPresenceBeacon.IsGuiActive()) scheduleVolOrUsbPass();
                        }
                        return 0;
                    };
                    cmUsbCallback = delegate(IntPtr hNot, IntPtr ctx, uint act, IntPtr ed, uint sz)
                    {
                        if (!IsServiceStopping() &&
                            (act == NativeWin32.CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL ||
                             act == NativeWin32.CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL))
                        {
                            if (!GuiPresenceBeacon.IsGuiActive()) scheduleVolOrUsbPass();
                        }
                        return 0;
                    };
                    Action<bool> refreshServiceHidBaselineNow = delegate(bool allowPromote)
                    {
                        try
                        {
                            if (!engRef.IsAntiBadUsbEnabled()) return;
                            HashSet<string> curHids = engRef.GetPresentUsbHidRootIds();
                            long nowMs = (long)NativeWin32.GetTickCount64();
                            lock (baselineLock)
                            {
                                List<string> dropList = null;
                                List<string> promList = null;
                                foreach (KeyValuePair<string, long> kv in servicePendingHidFirstSeenMs)
                                {
                                    if (!curHids.Contains(kv.Key))
                                    {
                                        if (dropList == null) dropList = new List<string>();
                                        dropList.Add(kv.Key);
                                    }
                                    else if (allowPromote && (nowMs - kv.Value) > 45000L && !serviceBlockedBadUsbIds.Contains(kv.Key))
                                    {
                                        if (promList == null) promList = new List<string>();
                                        promList.Add(kv.Key);
                                    }
                                }
                                if (dropList != null)
                                {
                                    for (int di = 0; di < dropList.Count; di++) servicePendingHidFirstSeenMs.Remove(dropList[di]);
                                }
                                if (promList != null)
                                {
                                    for (int pi = 0; pi < promList.Count; pi++)
                                    {
                                        servicePendingHidFirstSeenMs.Remove(promList[pi]);
                                        serviceBadUsbBaseline.Add(promList[pi]);
                                    }
                                }
                                foreach (string id in curHids)
                                {
                                    if (!serviceBadUsbBaseline.Contains(id) && !servicePendingHidFirstSeenMs.ContainsKey(id))
                                    {
                                        servicePendingHidFirstSeenMs[id] = nowMs;
                                    }
                                }
                            }
                        }
                        catch { }
                    };

                    cmKbCallback = delegate(IntPtr hNotify, IntPtr ctx, uint action, IntPtr eventData, uint eventDataSize)
                    {
                        if (!IsServiceStopping() && action == NativeWin32.CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL)
                        {
                            Interlocked.Increment(ref kbCbInFlight);
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try
                                {
                                    if (!IsServiceStopping()) refreshServiceHidBaselineNow(false);
                                }
                                finally { Interlocked.Decrement(ref kbCbInFlight); }
                            });
                        }
                        return 0;
                    };

                    try
                    {
                        NativeWin32.CM_NOTIFY_FILTER_INTERFACE diskFilter = new NativeWin32.CM_NOTIFY_FILTER_INTERFACE();
                        diskFilter.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.CM_NOTIFY_FILTER_INTERFACE));
                        diskFilter.Flags = 0;
                        diskFilter.FilterType = NativeWin32.CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
                        diskFilter.Reserved = 0;
                        diskFilter.ClassGuid = NativeWin32.GUID_DEVINTERFACE_DISK;
                        IntPtr hDiskReg;
                        if (NativeWin32.CM_Register_Notification(ref diskFilter, IntPtr.Zero, cmDiskCallback, out hDiskReg) == 0)
                        {
                            hCmDiskNotify = hDiskReg;
                        }
                        NativeWin32.CM_NOTIFY_FILTER_INTERFACE volFilter = new NativeWin32.CM_NOTIFY_FILTER_INTERFACE();
                        volFilter.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.CM_NOTIFY_FILTER_INTERFACE));
                        volFilter.Flags = 0;
                        volFilter.FilterType = NativeWin32.CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
                        volFilter.Reserved = 0;
                        volFilter.ClassGuid = NativeWin32.GUID_DEVINTERFACE_VOLUME;
                        IntPtr hReg;
                        if (NativeWin32.CM_Register_Notification(ref volFilter, IntPtr.Zero, cmVolCallback, out hReg) == 0)
                        {
                            hCmVolNotify = hReg;
                        }
                        NativeWin32.CM_NOTIFY_FILTER_INTERFACE usbFilter = new NativeWin32.CM_NOTIFY_FILTER_INTERFACE();
                        usbFilter.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.CM_NOTIFY_FILTER_INTERFACE));
                        usbFilter.Flags = 0;
                        usbFilter.FilterType = NativeWin32.CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
                        usbFilter.Reserved = 0;
                        usbFilter.ClassGuid = NativeWin32.GUID_DEVINTERFACE_USB_DEVICE;
                        IntPtr hUsbReg;
                        if (NativeWin32.CM_Register_Notification(ref usbFilter, IntPtr.Zero, cmUsbCallback, out hUsbReg) == 0)
                        {
                            hCmUsbNotify = hUsbReg;
                        }
                        NativeWin32.CM_NOTIFY_FILTER_INTERFACE kbFilter = new NativeWin32.CM_NOTIFY_FILTER_INTERFACE();
                        kbFilter.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.CM_NOTIFY_FILTER_INTERFACE));
                        kbFilter.Flags = 0;
                        kbFilter.FilterType = NativeWin32.CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
                        kbFilter.Reserved = 0;
                        kbFilter.ClassGuid = NativeWin32.GUID_DEVINTERFACE_KEYBOARD;
                        IntPtr hKbReg;
                        if (NativeWin32.CM_Register_Notification(ref kbFilter, IntPtr.Zero, cmKbCallback, out hKbReg) == 0)
                        {
                            hCmKbNotify = hKbReg;
                        }
                    }
                    catch { }

                    pipeServer = new SessionTelemetryPipeServer(
                        svcPipeName,
                        IntrusionCaptureHelper.ResolveSelfExePathForSessionBridge(),
                        true,
                        null,
                        delegate(bool isRule3Hit)
                        {
                            // V18-M1 / V19-L4: Separate 12s cooldowns for R12 vs R3 escalation + single-flight guard against pipe flooding
                            long nowMs = (long)NativeWin32.GetTickCount64();
                            long prevMs = isRule3Hit ? Interlocked.Read(ref _lastBadUsbPipeAlertR3TickMs) : Interlocked.Read(ref _lastBadUsbPipeAlertR12TickMs);
                            if (prevMs > 0L && (nowMs - prevMs) < 12000L) return;
                            if (Interlocked.CompareExchange(ref _badUsbPipeAlertInFlight, 1, 0) != 0) return;
                            try
                            {
                                // Accept helper BADUSB reports unless the GUI itself protects the active session
                                if (!GuiPresenceBeacon.GuiOwnsActiveSession() && engRef.IsAntiBadUsbEnabled())
                                {
                                    if (isRule3Hit) Interlocked.Exchange(ref _lastBadUsbPipeAlertR3TickMs, nowMs);
                                    else Interlocked.Exchange(ref _lastBadUsbPipeAlertR12TickMs, nowMs);
                                    HashSet<string> baseCopy;
                                    lock (baselineLock)
                                    {
                                        foreach (string pid in servicePendingHidFirstSeenMs.Keys)
                                        {
                                            serviceBlockedBadUsbIds.Add(pid);
                                        }
                                        // V15-H6 / V16-H5: Select serviceInitialBaseline strictly for Rule #3 (>200 keys/sec delayed payload) and serviceBadUsbBaseline strictly for Rules #1/#2!
                                        HashSet<string> srcBase = isRule3Hit ? serviceInitialBaseline : serviceBadUsbBaseline;
                                        baseCopy = new HashSet<string>(srcBase, StringComparer.OrdinalIgnoreCase);
                                    }
                                    try
                                    {
                                        HashSet<string> curAtAttack = engRef.GetPresentUsbHidRootIds();
                                        lock (baselineLock)
                                        {
                                            foreach (string cid in curAtAttack)
                                            {
                                                if (!baseCopy.Contains(cid))
                                                {
                                                    serviceBlockedBadUsbIds.Add(cid);
                                                }
                                            }
                                        }
                                    }
                                    catch { }
                                    engRef.HandleBadUsbAttackDetected(baseCopy);
                                }
                            }
                            catch { }
                            finally { Interlocked.Exchange(ref _badUsbPipeAlertInFlight, 0); }
                        },
                        delegate(string rotatedPipeName)
                        {
                            lock (_helperLock)
                            {
                                // V14-H9: Ignore already-adopted pipe name from synchronous RequestPipeRotationAndWait so the newly spawned helper is NOT killed/double-spawned!
                                if (string.Equals(_activePipeName, rotatedPipeName, StringComparison.OrdinalIgnoreCase)) return;
                                _activePipeName = rotatedPipeName;
                                _helperGeneration++;
                                _helperRestartRequested = true;
                            }
                        },
                        delegate
                        {
                            lock (_helperLock) { return _activeHelperPid; }
                        },
                        delegate
                        {
                            lock (_helperLock) { return _activeSessionUserSid; }
                        });

                    // Enforce immediately at OS boot before any user logs in! (V16-M10: always sync mounted user tool locks on Service start)
                    try { engine.SyncSystemToolLocksForCurrentUsersPass(); } catch { }
                    if (!GuiPresenceBeacon.IsGuiActive())
                    {
                        try { engine.EnforceActiveLocksPass(); } catch { }
                        try { auditor.SyncMountedUsbDrives(); } catch { }
                        try { engine.EnsureFleetHubState(); } catch { }
                    }

                    int tick = 0;
                    while (true)
                    {
                        // Windows Service exits ONLY via official SCM OnStop/OnShutdown (_stopSignal), never via external user events
                        ManualResetEvent sigLoop = _stopSignal;
                        if (sigLoop != null && sigLoop.WaitOne(1000))
                        {
                            _cleanExit = true;
                            break;
                        }

                        tick++;
                        bool guiOpen = GuiPresenceBeacon.IsGuiActive();
                        if (guiOpen)
                        {
                            try { engine.StopFleetHubServer(); } catch { }
                            try { auditor.ReleaseAllWatchers(false); } catch { }
                        }
                        // GUI left running in ANOTHER (disconnected) session must not switch off BadUSB helper / idle-lock for the active session
                        if (guiOpen && GuiPresenceBeacon.GuiOwnsActiveSession())
                        {
                            if (HasTrackedHelper()) TerminateTrackedHelper();
                            // V14-H8 / V22-H4: Drop pipe ACL back to SYSTEM_ONLY while GUI owns the active session; only commit _syncedPipeUserSid after rotation succeeds!
                            bool needSysOnlyRot = false;
                            lock (_helperLock)
                            {
                                if (!string.Equals(_activeSessionUserSid, "SYSTEM_ONLY", StringComparison.OrdinalIgnoreCase) ||
                                    !string.Equals(_syncedPipeUserSid, "SYSTEM_ONLY", StringComparison.OrdinalIgnoreCase))
                                {
                                    _activeSessionUserSid = "SYSTEM_ONLY";
                                    needSysOnlyRot = true;
                                }
                                lastHelperSpawnUtc = DateTime.MinValue;
                                idleTriggered = false;
                            }
                            if (needSysOnlyRot && pipeServer != null)
                            {
                                if (pipeServer.RequestPipeRotationAndWait(400))
                                {
                                    string pSys = pipeServer.ActivePipeName;
                                    lock (_helperLock)
                                    {
                                        _syncedPipeUserSid = "SYSTEM_ONLY";
                                        _activePipeName = pSys;
                                        _helperRestartRequested = false;
                                    }
                                }
                            }
                            // Clear stale pre-GUI telemetry & spawn cooldown so closing GUI cannot cause false immediate idle lock or 10-12s BadUSB blind spot
                            if (pipeServer != null) pipeServer.ResetTelemetryState();
                            continue;
                        }

                        if (!guiOpen && Interlocked.CompareExchange(ref hubBusy, 1, 0) == 0)
                        {
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try
                                {
                                    if (!IsServiceStopping() && !GuiPresenceBeacon.IsGuiActive())
                                    {
                                        engine.EnsureFleetHubState();
                                    }
                                }
                                catch { }
                                finally { Interlocked.Exchange(ref hubBusy, 0); }
                            });
                        }

                        // V21-H5: Decouple network/Telegram/Fleet polling (netPollBusy) from local BadUSB helper / pipe ACL / Idle Auto-Lock (helperPollBusy)
                        if (!guiOpen && (tick % 2) == 0 && Interlocked.CompareExchange(ref netPollBusy, 1, 0) == 0)
                        {
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try
                                {
                                    if (!IsServiceStopping() && !GuiPresenceBeacon.IsGuiActive())
                                    {
                                        try { engine.CheckCoordinatorOfflineAlertsPass(); } catch { }
                                        try { engine.PollTelegramRemoteCommandsPass(); } catch { }
                                        try { engine.PollFleetAgentPass(); } catch { }
                                    }
                                }
                                catch { }
                                finally { Interlocked.Exchange(ref netPollBusy, 0); }
                            });
                        }

                        if ((tick % 2) == 0 && Interlocked.CompareExchange(ref helperPollBusy, 1, 0) == 0)
                        {
                            SessionTelemetryPipeServer pipeRef = pipeServer;
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try
                                {
                                    if (!IsServiceStopping() && !GuiPresenceBeacon.GuiOwnsActiveSession())
                                    {
                                        // Service-mode Idle Auto-Lock & BadUSB helper management
                                        bool idleOn;
                                        int idleMins;
                                        engine.GetIdleLockConfigFast(out idleOn, out idleMins);
                                        bool badUsbOn = engine.IsAntiBadUsbEnabled();
                                        bool needUserHelper = (idleOn && idleMins > 0) || badUsbOn;
                                        uint activeSid = NativeWin32.FindActiveInteractiveSessionId();
                                        bool hasActiveDesktop = (activeSid != 0 && activeSid != 0xFFFFFFFF);

                                        // Keep serviceBadUsbBaseline fresh via monotonic 6s interval (never modulo tick which skips after HTTP calls):
                                        // promote ONLY started, non-blocked USB HIDs that survive > 45s without attack
                                        long nowScanMs = (long)NativeWin32.GetTickCount64();
                                        bool resetOnUnlockNow = false;
                                        bool helperHasBadUsbNow = false;
                                        lock (_helperLock)
                                        {
                                            helperHasBadUsbNow = _activeHelperBadUsb;
                                            if (_resetPendingHidsOnUnlock)
                                            {
                                                _resetPendingHidsOnUnlock = false;
                                                resetOnUnlockNow = true;
                                            }
                                        }
                                        if (resetOnUnlockNow)
                                        {
                                            lock (baselineLock)
                                            {
                                                List<string> pk = new List<string>(servicePendingHidFirstSeenMs.Keys);
                                                for (int pi = 0; pi < pk.Count; pi++) servicePendingHidFirstSeenMs[pk[pi]] = nowScanMs;
                                            }
                                        }
                                        if (badUsbOn && (nowScanMs - lastBaselineScanMs) >= 6000L)
                                        {
                                            lastBaselineScanMs = nowScanMs;
                                            // V17-H5 / V18-H7 / V20-M8: Promote pending HIDs ONLY while activeSid is unlocked and Default desktop has a live BadUSB WH_KEYBOARD_LL hook
                                            bool activelyMonitored = !IsSessionLocked(activeSid) && hasActiveDesktop && helperHasBadUsbNow &&
                                                HasTrackedHelper() && pipeRef != null && pipeRef.HasActiveBadUsbHookMonitor(activeSid);
                                            refreshServiceHidBaselineNow(activelyMonitored);
                                        }

                                        if (idleOn && idleMins > 0)
                                        {
                                            uint idleSec;
                                            bool gotIdle = NativeWin32.TryGetRdpSessionIdleSeconds(out idleSec);
                                            if (!gotIdle && pipeRef != null)
                                            {
                                                gotIdle = pipeRef.TryGetRecentUserIdleSeconds(activeSid, out idleSec);
                                            }
                                            if (gotIdle)
                                            {
                                                uint threshSec = (uint)(idleMins * 60);
                                                if (idleSec >= threshSec)
                                                {
                                                    bool shouldTriggerIdle = false;
                                                    lock (_helperLock)
                                                    {
                                                        if (!idleTriggered && !_serviceStopping)
                                                        {
                                                            idleTriggered = true;
                                                            shouldTriggerIdle = true;
                                                        }
                                                    }
                                                    if (shouldTriggerIdle)
                                                    {
                                                        engine.TriggerAutoIdleOrSessionLock(string.Format("PC diam selama {0} menit", idleMins));
                                                    }
                                                }
                                                else
                                                {
                                                    lock (_helperLock) { idleTriggered = false; }
                                                }
                                            }
                                        }
                                        else
                                        {
                                            lock (_helperLock) { idleTriggered = false; }
                                        }

                                        // V12-M2 / V13-M2: Track active interactive user SID (clearing to SYSTEM_ONLY on logoff/Winlogon)
                                        // and synchronously await pipe rotation before spawning any replacement helper to avoid double-spawn/kill!
                                        string curUserSid = hasActiveDesktop ? NativeWin32.TryGetSessionUserSidString(activeSid) : string.Empty;
                                        bool hasLoggedInDesktopUser = hasActiveDesktop && !string.IsNullOrEmpty(curUserSid);
                                        bool rotatedForUserSwitch = false;
                                        bool pipeRotationPending = false;
                                        if (pipeRef != null)
                                        {
                                            string targetSid = hasLoggedInDesktopUser ? curUserSid : "SYSTEM_ONLY";
                                            bool needSidRotate = false;
                                            lock (_helperLock)
                                            {
                                                if (!string.Equals(_activeSessionUserSid, targetSid, StringComparison.OrdinalIgnoreCase) ||
                                                    !string.Equals(_syncedPipeUserSid, targetSid, StringComparison.OrdinalIgnoreCase))
                                                {
                                                    _activeSessionUserSid = targetSid;
                                                    needSidRotate = true;
                                                }
                                            }
                                            if (needSidRotate)
                                            {
                                                if (pipeRef.RequestPipeRotationAndWait(600))
                                                {
                                                    string newPipe = pipeRef.ActivePipeName;
                                                    lock (_helperLock)
                                                    {
                                                        _syncedPipeUserSid = targetSid;
                                                        _activePipeName = newPipe;
                                                        _helperRestartRequested = false;
                                                    }
                                                }
                                                else
                                                {
                                                    // V14-M1 / V22-H4: Rotation timed out — keep _syncedPipeUserSid unchanged so next tick retries rotation & never spawns helper on stale pipe ACL!
                                                    pipeRotationPending = true;
                                                }
                                                rotatedForUserSwitch = true;
                                            }
                                        }

                                        bool needTerminateHelper = rotatedForUserSwitch;
                                        bool restartReq = false;
                                        bool helperDied = false;
                                        bool useFastRespawn = false;
                                        IntPtr deadHelperHandle = IntPtr.Zero;
                                        lock (_helperLock)
                                        {
                                            if (_helperRestartRequested)
                                            {
                                                restartReq = true;
                                                _helperRestartRequested = false;
                                            }
                                            // V11-H3 / V12-M1: Actively poll _activeHelperProcessHandle liveness and persist _lastHelperDiedUnexpectedly
                                            // across poll iterations so death within <3s still gets 3s fast-respawn instead of reverting to 10s!
                                            if (_activeHelperProcessHandle != IntPtr.Zero)
                                            {
                                                try
                                                {
                                                    if (NativeWin32.WaitForSingleObject(_activeHelperProcessHandle, 0) == 0U)
                                                    {
                                                        deadHelperHandle = _activeHelperProcessHandle;
                                                        _activeHelperProcessHandle = IntPtr.Zero;
                                                        _activeHelperPid = 0;
                                                        _activeHelperSessionId = 0;
                                                        _activeHelperBadUsb = false;
                                                        helperDied = true;
                                                        _lastHelperDiedUnexpectedly = true;
                                                    }
                                                }
                                                catch { }
                                            }
                                            useFastRespawn = _lastHelperDiedUnexpectedly;
                                            if (_activeHelperPid > 0 || _activeHelperProcessHandle != IntPtr.Zero)
                                            {
                                                if (!needUserHelper || !hasLoggedInDesktopUser || _activeHelperSessionId != activeSid || _activeHelperBadUsb != badUsbOn)
                                                {
                                                    needTerminateHelper = true;
                                                }
                                            }
                                        }
                                        if (deadHelperHandle != IntPtr.Zero)
                                        {
                                            try { NativeWin32.CloseHandle(deadHelperHandle); } catch { }
                                        }
                                        if (helperDied)
                                        {
                                            if (pipeRef != null) pipeRef.ResetTelemetryState();
                                        }
                                        if (restartReq || needTerminateHelper)
                                        {
                                            TerminateTrackedHelper();
                                            if (pipeRef != null) pipeRef.ResetTelemetryState();
                                            lock (_helperLock) { lastHelperSpawnUtc = DateTime.MinValue; _lastHelperDiedUnexpectedly = false; }
                                        }

                                        DateTime prevSpawnUtc;
                                        lock (_helperLock) { prevSpawnUtc = lastHelperSpawnUtc; }
                                        double minRespawnSec = useFastRespawn ? 3.0 : 10.0;
                                        if (needUserHelper && hasLoggedInDesktopUser && !pipeRotationPending && pipeRef != null &&
                                            !pipeRef.HasRecentHelperHeartbeat(activeSid) &&
                                            (DateTime.UtcNow - prevSpawnUtc).TotalSeconds >= minRespawnSec)
                                        {
                                            // Always terminate any prior stale tracked helper BEFORE spawning a replacement (zero orphan race)
                                            if (HasTrackedHelper())
                                            {
                                                TerminateTrackedHelper();
                                            }
                                            lock (_helperLock) { lastHelperSpawnUtc = DateTime.UtcNow; _lastHelperDiedUnexpectedly = false; }
                                            string selfExe = IntrusionCaptureHelper.ResolveSelfExePathForSessionBridge();
                                            if (!string.IsNullOrEmpty(selfExe))
                                            {
                                                // Never overwrite serviceBadUsbBaseline on helper respawn so a freshly plugged BadUSB cannot sneak into baseline!
                                                bool stoppingBeforeSpawn = false;
                                                long spawnGen = 0L;
                                                string spawnPipe = null;
                                                string spawnStop = null;
                                                lock (_helperLock)
                                                {
                                                    stoppingBeforeSpawn = _serviceStopping;
                                                    if (!stoppingBeforeSpawn)
                                                    {
                                                        spawnGen = ++_helperGeneration;
                                                        spawnPipe = _activePipeName;
                                                        spawnStop = _helperStopEventName;
                                                        if (_helperStopEvent != null)
                                                        {
                                                            try { _helperStopEvent.Reset(); } catch { }
                                                        }
                                                    }
                                                }
                                                if (!stoppingBeforeSpawn && !string.IsNullOrEmpty(spawnPipe) && !string.IsNullOrEmpty(spawnStop))
                                                {
                                                    // V16-H5 / V17-H5: Scan USB HID topology without promoting pre-login HIDs, and reset pending timestamps to match --badusb-hot 45s window!
                                                    if (badUsbOn) refreshServiceHidBaselineNow(false);
                                                    bool hotHid = false;
                                                    lock (baselineLock)
                                                    {
                                                        hotHid = servicePendingHidFirstSeenMs.Count > 0;
                                                        if (hotHid)
                                                        {
                                                            long resetMs = (long)NativeWin32.GetTickCount64();
                                                            List<string> pKeys = new List<string>(servicePendingHidFirstSeenMs.Keys);
                                                            for (int pki = 0; pki < pKeys.Count; pki++) servicePendingHidFirstSeenMs[pKeys[pki]] = resetMs;
                                                        }
                                                    }
                                                    string hArgs = (badUsbOn
                                                        ? (hotHid ? "--session-helper --badusb --badusb-hot" : "--session-helper --badusb")
                                                        : "--session-helper")
                                                        + " --pipe \"" + spawnPipe + "\" --stop \"" + spawnStop + "\"";
                                                    uint hExit, hPid, hSid;
                                                    IntPtr hProc;
                                                    string hErr;
                                                    if (NativeWin32.RunExeInActiveUserSessionAsLoggedInUser(selfExe, hArgs, 0, true, true, out hExit, out hPid, out hSid, out hProc, out hErr))
                                                    {
                                                        IntPtr oldHandle = IntPtr.Zero;
                                                        bool discardSpawned = false;
                                                        lock (_helperLock)
                                                        {
                                                            if (_serviceStopping || _helperGeneration != spawnGen)
                                                            {
                                                                discardSpawned = true;
                                                            }
                                                            else
                                                            {
                                                                oldHandle = _activeHelperProcessHandle;
                                                                _activeHelperProcessHandle = hProc;
                                                                _activeHelperPid = hPid;
                                                                _activeHelperSessionId = hSid;
                                                                _activeHelperBadUsb = badUsbOn;
                                                            }
                                                        }
                                                        if (discardSpawned)
                                                        {
                                                            if (hProc != IntPtr.Zero)
                                                            {
                                                                try { NativeWin32.TerminateProcess(hProc, 0U); } catch { }
                                                                try { NativeWin32.CloseHandle(hProc); } catch { }
                                                            }
                                                        }
                                                        else if (oldHandle != IntPtr.Zero)
                                                        {
                                                            try { NativeWin32.CloseHandle(oldHandle); } catch { }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                catch { }
                                finally { Interlocked.Exchange(ref helperPollBusy, 0); }
                            });
                        }

                        if ((tick % 2) == 1 && Interlocked.CompareExchange(ref enfBusy, 1, 0) == 0)
                        {
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try
                                {
                                    if (!IsServiceStopping() && !GuiPresenceBeacon.IsGuiActive())
                                    {
                                        try { engine.EnforceActiveLocksPass(); } catch { }
                                        try { auditor.SyncMountedUsbDrives(); } catch { }
                                    }
                                }
                                catch { }
                                finally { Interlocked.Exchange(ref enfBusy, 0); }
                            });
                        }
                    }
                    }
                    finally
                    {
                        lock (_helperLock) { _serviceStopping = true; }
                        try { TerminateTrackedHelper(); } catch { }
                        // Unregister PnP notification and stop pipe/auditor BEFORE engine.Dispose() so zero callbacks touch disposed engine
                        if (hCmDiskNotify != IntPtr.Zero)
                        {
                            try { NativeWin32.CM_Unregister_Notification(hCmDiskNotify); } catch { }
                            hCmDiskNotify = IntPtr.Zero;
                            GC.KeepAlive(cmDiskCallback);
                        }
                        if (hCmVolNotify != IntPtr.Zero)
                        {
                            try { NativeWin32.CM_Unregister_Notification(hCmVolNotify); } catch { }
                            hCmVolNotify = IntPtr.Zero;
                        }
                        if (hCmUsbNotify != IntPtr.Zero)
                        {
                            try { NativeWin32.CM_Unregister_Notification(hCmUsbNotify); } catch { }
                            hCmUsbNotify = IntPtr.Zero;
                        }
                        if (hCmKbNotify != IntPtr.Zero)
                        {
                            try { NativeWin32.CM_Unregister_Notification(hCmKbNotify); } catch { }
                            hCmKbNotify = IntPtr.Zero;
                        }
                        GC.KeepAlive(cmVolCallback);
                        GC.KeepAlive(cmUsbCallback);
                        GC.KeepAlive(cmKbCallback);
                        if (pipeServer != null) { try { pipeServer.Dispose(); } catch { } pipeServer = null; }
                        if (auditor != null) { try { auditor.Dispose(); } catch { } auditor = null; }
                        try { engine.StopFleetHubServer(); } catch { }
                        // V13-M5 / V14-M3: If UninstallFromSystem removed/marked Service for deletion (DeleteFlag=1) or removed Uninstall entry,
                        // do NOT call SetGuardHeartbeatState, NotifyServerGoingOffline, or SetActiveHelperStopEventName (prevents HKLM/security.json.bak resurrection)!
                        bool stillInstalled = UsbEngine.IsSystemInstallationIntact();
                        if (_cleanExit && stillInstalled)
                        {
                            if (_isSystemShutdown)
                            {
                                try { engine.RecordCleanShutdownAndClearGuardHeartbeat(); } catch { }
                            }
                            else
                            {
                                try { engine.SetGuardHeartbeatState(false); } catch { }
                            }
                            if (!GuiPresenceBeacon.IsGuiActive())
                            {
                                try { engine.NotifyServerGoingOffline(_isSystemShutdown ? "shutdown" : "stop"); } catch { }
                            }
                        }
                        // Drain in-flight ThreadPool passes (including diskArrivalBusy, volCbInFlight, kbCbInFlight) briefly before exiting using(engine) so engine._gate is not disposed underneath them
                        for (int dw = 0; dw < 40 && (Thread.VolatileRead(ref hubBusy) != 0 || Thread.VolatileRead(ref enfBusy) != 0 || Thread.VolatileRead(ref netPollBusy) != 0 || Thread.VolatileRead(ref helperPollBusy) != 0 || Thread.VolatileRead(ref diskArrivalBusy) != 0 || Thread.VolatileRead(ref volCbInFlight) != 0 || Thread.VolatileRead(ref kbCbInFlight) != 0); dw++)
                        {
                            try { Thread.Sleep(20); } catch { break; }
                        }
                        try { engine.StopFleetHubServer(); } catch { }
                        if (stillInstalled && UsbEngine.IsSystemInstallationIntact())
                        {
                            NativeWin32.SetActiveHelperStopEventName(null);
                        }
                        _activeEngine = null;
                    }
                }
            }
            catch
            {
                if (!_cleanExit)
                {
                    try { this.ExitCode = 1; } catch { }
                }
            }
            finally
            {
                _activeEngine = null;
                lock (_helperLock) { _serviceStopping = true; }
                try { TerminateTrackedHelper(); } catch { }
                if (hCmDiskNotify != IntPtr.Zero)
                {
                    try { NativeWin32.CM_Unregister_Notification(hCmDiskNotify); } catch { }
                    hCmDiskNotify = IntPtr.Zero;
                }
                GC.KeepAlive(cmDiskCallback);
                if (hCmVolNotify != IntPtr.Zero)
                {
                    try { NativeWin32.CM_Unregister_Notification(hCmVolNotify); } catch { }
                    hCmVolNotify = IntPtr.Zero;
                }
                GC.KeepAlive(cmVolCallback);
                if (hCmUsbNotify != IntPtr.Zero)
                {
                    try { NativeWin32.CM_Unregister_Notification(hCmUsbNotify); } catch { }
                    hCmUsbNotify = IntPtr.Zero;
                }
                GC.KeepAlive(cmUsbCallback);
                if (hCmKbNotify != IntPtr.Zero)
                {
                    try { NativeWin32.CM_Unregister_Notification(hCmKbNotify); } catch { }
                    hCmKbNotify = IntPtr.Zero;
                }
                GC.KeepAlive(cmKbCallback);
                if (pipeServer != null) { try { pipeServer.Dispose(); } catch { } pipeServer = null; }
                if (auditor != null) { try { auditor.Dispose(); } catch { } auditor = null; }
                EventWaitHandle stopEvDispose = null;
                lock (_helperLock)
                {
                    stopEvDispose = _helperStopEvent;
                    _helperStopEvent = null;
                }
                if (stopEvDispose != null) { try { stopEvDispose.Dispose(); } catch { } }
                if (instanceMutex != null)
                {
                    if (createdNew) { try { instanceMutex.ReleaseMutex(); } catch { } }
                    try { instanceMutex.Dispose(); } catch { }
                }
                ManualResetEvent sigDispose = _stopSignal;
                _stopSignal = null;
                try { if (sigDispose != null) sigDispose.Dispose(); } catch { }
                // If worker loop exited unexpectedly without SCM stop, trigger async non-zero service stop so SCM recovery restarts us in 5s without self-joining _workerThread
                if (!_cleanExit)
                {
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            this.ExitCode = 1;
                            this.Stop();
                        }
                        catch { }
                    });
                }
            }
        }
    }
}
