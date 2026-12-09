// Guard/UsbFileAuditor.cs - Real-Time USB File Audit Watcher & Malware Quarantine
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
    // 4. REAL-TIME REMOVABLE USB FILE AUDITOR (NON-LOCKING, SAFE-EJECT FRIENDLY)
    // ========================================================================

    internal sealed class UsbFileAuditor : IDisposable
    {
        private readonly UsbEngine _engine;
        private readonly bool _onlyWhenGuiInactive;
        private readonly object _sync = new object();
        private readonly Dictionary<string, FileSystemWatcher> _watchers = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _scannedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, IntPtr> _dirHandles = new Dictionary<string, IntPtr>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, IntPtr> _devNotifyHandles = new Dictionary<string, IntPtr>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<IntPtr, string> _cmNotifyToRoot = new Dictionary<IntPtr, string>();
        private sealed class DeferredQuarantineItem
        {
            public string FullPath;
            public string DriveTag;
            public int Attempts;
            public DateTime NextRetryUtc;
            public bool InFlight;
        }
        private readonly Dictionary<string, DateTime> _ejectCooldownUntilUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, uint> _ejectCooldownVolSerial = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, uint> _mountedVolSerial = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _cancelledScanRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private void PruneDeferredForRootNoLock(string root)
        {
            if (string.IsNullOrEmpty(root) || _deferredQuarantineQueue.Count == 0) return;
            string pfx = root.EndsWith("\\", StringComparison.Ordinal) ? root : (root + "\\");
            List<string> drop = null;
            foreach (string k in _deferredQuarantineQueue.Keys)
            {
                if (k != null && k.StartsWith(pfx, StringComparison.OrdinalIgnoreCase))
                {
                    if (drop == null) drop = new List<string>();
                    drop.Add(k);
                }
            }
            if (drop != null)
            {
                for (int i = 0; i < drop.Count; i++) _deferredQuarantineQueue.Remove(drop[i]);
            }
        }
        private readonly Dictionary<string, DeferredQuarantineItem> _deferredQuarantineQueue = new Dictionary<string, DeferredQuarantineItem>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DateTime> _dedup = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        private bool IsScanCancelledForRoot(string root)
        {
            if (_disposed) return true;
            lock (_sync) { return _cancelledScanRoots.Contains(root); }
        }
        private readonly NativeWin32.CM_NOTIFY_CALLBACK _cmHandleCallback;
        private volatile bool _cachedAuditEnabled;
        private volatile bool _cachedShieldEnabled;
        private volatile bool _disposed;
        private int _pendingAsyncUnregs;
        private Action _onEventLogged;

        internal int ActiveWatcherCountForTest
        {
            get
            {
                lock (_sync)
                {
                    return _watchers.Count + _dirHandles.Count + _devNotifyHandles.Count;
                }
            }
        }

        internal void SeedReleaseCooldownTestState(string root, uint volSerial, string deferredFile)
        {
            lock (_sync)
            {
                _watchers[root] = null;
                if (volSerial != 0U) _mountedVolSerial[root] = volSerial;
                if (!string.IsNullOrEmpty(deferredFile))
                {
                    _deferredQuarantineQueue[deferredFile] = new DeferredQuarantineItem
                    {
                        FullPath = deferredFile,
                        DriveTag = root,
                        Attempts = 1,
                        NextRetryUtc = DateTime.UtcNow.AddSeconds(5)
                    };
                }
            }
        }

        internal void InspectReleaseCooldownTestState(string root, out bool isCancelledOut, out int deferredCountOut, out uint cooldownVolSerialOut)
        {
            lock (_sync)
            {
                isCancelledOut = _cancelledScanRoots.Contains(root);
                deferredCountOut = _deferredQuarantineQueue.Count;
                if (!_ejectCooldownVolSerial.TryGetValue(root, out cooldownVolSerialOut)) cooldownVolSerialOut = 0U;
            }
        }

        public UsbFileAuditor(UsbEngine engine, bool onlyWhenGuiInactive, Action onEventLogged)
        {
            _engine = engine;
            _onlyWhenGuiInactive = onlyWhenGuiInactive;
            _onEventLogged = onEventLogged;
            _cmHandleCallback = OnCmHandleNotify;
        }

        public void SetNotificationWindowHandle(IntPtr hwnd)
        {
            // Retained for call-site compatibility; Safe Eject now uses HWND-independent CM_Register_Notification (works in Session 0 & Interactive Desktop).
        }

        internal static bool TestCmNotificationSupport(out uint statusOut)
        {
            statusOut = 1;
            IntPtr hNotify = IntPtr.Zero;
            NativeWin32.CM_NOTIFY_CALLBACK cb = delegate(IntPtr h, IntPtr ctx, uint act, IntPtr ed, uint sz) { return 0; };
            try
            {
                NativeWin32.CM_NOTIFY_FILTER_INTERFACE flt = new NativeWin32.CM_NOTIFY_FILTER_INTERFACE();
                flt.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.CM_NOTIFY_FILTER_INTERFACE));
                flt.Flags = 0;
                flt.FilterType = NativeWin32.CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
                flt.Reserved = 0;
                flt.ClassGuid = NativeWin32.GUID_DEVINTERFACE_VOLUME;
                statusOut = NativeWin32.CM_Register_Notification(ref flt, IntPtr.Zero, cb, out hNotify);
                return statusOut == 0 && hNotify != IntPtr.Zero;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hNotify != IntPtr.Zero)
                {
                    try { NativeWin32.CM_Unregister_Notification(hNotify); } catch { }
                }
                GC.KeepAlive(cb);
            }
        }

        private uint OnCmHandleNotify(IntPtr hNotify, IntPtr context, uint action, IntPtr eventData, uint eventDataSize)
        {
            if (action == NativeWin32.CM_NOTIFY_ACTION_DEVICEQUERYREMOVE ||
                action == NativeWin32.CM_NOTIFY_ACTION_DEVICEREMOVEPENDING ||
                action == NativeWin32.CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE)
            {
                IntPtr toUnregister = IntPtr.Zero;
                IntPtr hDirToClose = IntPtr.Zero;
                FileSystemWatcher fswToDispose = null;
                lock (_sync)
                {
                    string root;
                    if (_cmNotifyToRoot.TryGetValue(hNotify, out root))
                    {
                        // V18-M10 / V19-M6 / V19-M9: Cancel in-flight scans, prune deferred retries (prevents Safe Eject veto), & bind cooldown to volume serial
                        _cancelledScanRoots.Add(root);
                        PruneDeferredForRootNoLock(root);
                        if (action == NativeWin32.CM_NOTIFY_ACTION_DEVICEQUERYREMOVE)
                        {
                            _ejectCooldownUntilUtc[root] = DateTime.UtcNow.AddSeconds(5.0);
                            // V20-M5: Read cached volume serial instead of blocking PnP callback with synchronous filesystem I/O
                            uint curVolSer;
                            if (_mountedVolSerial.TryGetValue(root, out curVolSer) && curVolSer != 0U)
                            {
                                _ejectCooldownVolSerial[root] = curVolSer;
                            }
                        }
                        else if (action == NativeWin32.CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE)
                        {
                            _ejectCooldownUntilUtc.Remove(root);
                            _ejectCooldownVolSerial.Remove(root);
                            _mountedVolSerial.Remove(root);
                        }
                        // Detach handles under lock, close hDir & FSW synchronously OUTSIDE lock so Windows Safe Eject succeeds immediately
                        // without any AB-BA lock inversion, then offload CM_Unregister_Notification to ThreadPool (MSDN forbids synchronous unregister inside CM_NOTIFY_CALLBACK!)
                        _cmNotifyToRoot.Remove(hNotify);
                        IntPtr existingNotify;
                        if (_devNotifyHandles.TryGetValue(root, out existingNotify) && existingNotify == hNotify)
                        {
                            _devNotifyHandles.Remove(root);
                        }
                        toUnregister = hNotify;

                        IntPtr hDir;
                        if (_dirHandles.TryGetValue(root, out hDir))
                        {
                            _dirHandles.Remove(root);
                            hDirToClose = hDir;
                        }
                        _scannedRoots.Remove(root);
                        FileSystemWatcher w;
                        if (_watchers.TryGetValue(root, out w))
                        {
                            _watchers.Remove(root);
                            fswToDispose = w;
                        }
                    }
                }
                if (hDirToClose != IntPtr.Zero && hDirToClose != new IntPtr(-1))
                {
                    try { NativeWin32.CloseHandle(hDirToClose); } catch { }
                }
                if (fswToDispose != null)
                {
                    try { fswToDispose.EnableRaisingEvents = false; } catch { }
                    try { fswToDispose.Dispose(); } catch { }
                }
                if (toUnregister != IntPtr.Zero)
                {
                    IntPtr hUnreg = toUnregister;
                    NativeWin32.CM_NOTIFY_CALLBACK keepCb = _cmHandleCallback;
                    Interlocked.Increment(ref _pendingAsyncUnregs);
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try { NativeWin32.CM_Unregister_Notification(hUnreg); }
                        catch { }
                        finally
                        {
                            Interlocked.Decrement(ref _pendingAsyncUnregs);
                            GC.KeepAlive(keepCb);
                        }
                    });
                }
            }
            return 0;
        }

        private void RegisterHandleQueryRemoveNoLock(string root)
        {
            if (_dirHandles.ContainsKey(root)) return;
            IntPtr hDir = IntPtr.Zero;
            try
            {
                hDir = NativeWin32.CreateFileW(
                    root,
                    NativeWin32.FILE_LIST_DIRECTORY_ACCESS,
                    NativeWin32.FILE_SHARE_READ | NativeWin32.FILE_SHARE_WRITE | NativeWin32.FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    NativeWin32.OPEN_EXISTING,
                    NativeWin32.FILE_FLAG_BACKUP_SEMANTICS_ATTR,
                    IntPtr.Zero);
                if (hDir == IntPtr.Zero || hDir == new IntPtr(-1)) return;

                NativeWin32.CM_NOTIFY_FILTER_HANDLE filter = new NativeWin32.CM_NOTIFY_FILTER_HANDLE();
                filter.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.CM_NOTIFY_FILTER_HANDLE));
                filter.Flags = 0;
                filter.FilterType = NativeWin32.CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE;
                filter.Reserved = 0;
                filter.hTarget = hDir;

                IntPtr hNotify;
                uint cr = NativeWin32.CM_Register_Notification(ref filter, IntPtr.Zero, _cmHandleCallback, out hNotify);
                if (cr == 0 && hNotify != IntPtr.Zero)
                {
                    _dirHandles[root] = hDir;
                    _devNotifyHandles[root] = hNotify;
                    _cmNotifyToRoot[hNotify] = root;
                    hDir = IntPtr.Zero;
                }
            }
            catch { }
            finally
            {
                if (hDir != IntPtr.Zero && hDir != new IntPtr(-1))
                {
                    try { NativeWin32.CloseHandle(hDir); } catch { }
                }
            }
        }

        private static bool IsExternalUsbDrive(DriveInfo di)
        {
            try
            {
                if (!di.IsReady) return false;
                if (di.DriveType == DriveType.Removable) return true;
                if (di.DriveType == DriveType.Fixed)
                {
                    int dn = NativeDiskHelper.GetVolumeDiskNumber(di.Name);
                    if (dn >= 0)
                    {
                        byte bus;
                        string ser;
                        if (NativeDiskHelper.QueryPhysicalDiskBusAndSerial(dn, out bus, out ser))
                        {
                            return bus == NativeWin32.BusTypeUsb || bus == NativeWin32.BusTypeSd || bus == NativeWin32.BusTypeMmc;
                        }
                    }
                }
            }
            catch { }
            return false;
        }

        internal static void PruneScannedRootsAgainstActive(HashSet<string> scannedRoots, HashSet<string> activeRoots, bool shieldOn)
        {
            if (scannedRoots == null) return;
            if (!shieldOn)
            {
                scannedRoots.Clear();
                return;
            }
            if (scannedRoots.Count == 0) return;
            List<string> staleScanned = null;
            foreach (string sr in scannedRoots)
            {
                if (activeRoots == null || !activeRoots.Contains(sr))
                {
                    if (staleScanned == null) staleScanned = new List<string>();
                    staleScanned.Add(sr);
                }
            }
            if (staleScanned != null)
            {
                for (int si = 0; si < staleScanned.Count; si++) scannedRoots.Remove(staleScanned[si]);
            }
        }

        public void SyncMountedUsbDrives()
        {
            if (_disposed) return;
            if (_onlyWhenGuiInactive && GuiPresenceBeacon.IsGuiActive())
            {
                ReleaseAllWatchers();
                return;
            }
            bool auditOn = _engine.IsFileAuditEnabled();
            bool shieldOn = _engine.IsMalwareShieldEnabled();
            _cachedAuditEnabled = auditOn;
            _cachedShieldEnabled = shieldOn;
            if (!auditOn && !shieldOn)
            {
                ReleaseAllWatchers();
                return;
            }

            HashSet<string> activeRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> labels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, uint> liveVolSerials = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);

            try
            {
                string sysRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
                foreach (DriveInfo di in DriveInfo.GetDrives())
                {
                    if (string.Equals(di.Name, sysRoot, StringComparison.OrdinalIgnoreCase)) continue;
                    if (IsExternalUsbDrive(di))
                    {
                        activeRoots.Add(di.Name);
                        string vLabel = string.Empty;
                        try { vLabel = di.VolumeLabel; } catch { }
                        labels[di.Name] = string.IsNullOrWhiteSpace(vLabel) ? di.Name.TrimEnd('\\') : (di.Name.TrimEnd('\\') + " " + vLabel.Trim());
                        uint vSer = NativeWin32.TryGetVolumeSerialNumber(di.Name);
                        if (vSer != 0U) liveVolSerials[di.Name] = vSer;
                    }
                }
            }
            catch { }

            List<KeyValuePair<string, string>> newlyMounted = new List<KeyValuePair<string, string>>();
            List<IntPtr> toUnreg = new List<IntPtr>();
            List<IntPtr> toCloseDirs = new List<IntPtr>();
            List<FileSystemWatcher> toDisposeFsw = new List<FileSystemWatcher>();

            lock (_sync)
            {
                if (_disposed) return;
                foreach (KeyValuePair<string, uint> vsKv in liveVolSerials)
                {
                    _mountedVolSerial[vsKv.Key] = vsKv.Value;
                }
                List<string> staleMounted = null;
                foreach (string mk in _mountedVolSerial.Keys)
                {
                    if (!activeRoots.Contains(mk))
                    {
                        if (staleMounted == null) staleMounted = new List<string>();
                        staleMounted.Add(mk);
                    }
                }
                if (staleMounted != null)
                {
                    for (int smi = 0; smi < staleMounted.Count; smi++) _mountedVolSerial.Remove(staleMounted[smi]);
                }
                // V21-M7: Prune stale _cancelledScanRoots on surprise unplug (not only when _watchers still had the root)
                List<string> staleCancelled = null;
                foreach (string cr in _cancelledScanRoots)
                {
                    if (!activeRoots.Contains(cr))
                    {
                        if (staleCancelled == null) staleCancelled = new List<string>();
                        staleCancelled.Add(cr);
                    }
                }
                if (staleCancelled != null)
                {
                    for (int sci0 = 0; sci0 < staleCancelled.Count; sci0++) _cancelledScanRoots.Remove(staleCancelled[sci0]);
                }

                List<string> toRemove = new List<string>();
                foreach (string existing in _watchers.Keys)
                {
                    if (!activeRoots.Contains(existing)) toRemove.Add(existing);
                }
                foreach (string rem in toRemove)
                {
                    _scannedRoots.Remove(rem);
                    _ejectCooldownUntilUtc.Remove(rem);
                    _ejectCooldownVolSerial.Remove(rem);
                    _mountedVolSerial.Remove(rem);
                    _cancelledScanRoots.Remove(rem);
                    PruneDeferredForRootNoLock(rem);
                    DetachWatcherHandlesNoLock(rem, toUnreg, toCloseDirs, toDisposeFsw);
                }
                // V18-M10 / V19-M9 / V20-M5: Clear cooldown when unmounted, expired, OR a different USB volume serial reuses the same drive letter!
                DateTime nowCoolUtc = DateTime.UtcNow;
                List<string> staleCool = new List<string>();
                foreach (KeyValuePair<string, DateTime> ckKv in _ejectCooldownUntilUtc)
                {
                    string ck = ckKv.Key;
                    if (!activeRoots.Contains(ck) || nowCoolUtc >= ckKv.Value)
                    {
                        staleCool.Add(ck);
                        continue;
                    }
                    uint oldSer;
                    uint liveSer;
                    if (_ejectCooldownVolSerial.TryGetValue(ck, out oldSer) && oldSer != 0U &&
                        liveVolSerials.TryGetValue(ck, out liveSer) && liveSer != 0U && liveSer != oldSer)
                    {
                        staleCool.Add(ck);
                    }
                }
                for (int sci = 0; sci < staleCool.Count; sci++)
                {
                    _ejectCooldownUntilUtc.Remove(staleCool[sci]);
                    _ejectCooldownVolSerial.Remove(staleCool[sci]);
                    _cancelledScanRoots.Remove(staleCool[sci]);
                }
                // V16-H3: Prune _scannedRoots directly against activeRoots (independent of _watchers.Keys, which Safe Eject / fsw.Error clear first!)
                PruneScannedRootsAgainstActive(_scannedRoots, activeRoots, shieldOn);

                // V15-H7: Track both newly mounted drives AND already-mounted drives that haven't been Malware-Shield-scanned yet
                foreach (string root in activeRoots)
                {
                    if (shieldOn && !_scannedRoots.Contains(root))
                    {
                        DateTime coolScan;
                        if (!_ejectCooldownUntilUtc.TryGetValue(root, out coolScan) || DateTime.UtcNow >= coolScan)
                        {
                            _scannedRoots.Add(root);
                            _cancelledScanRoots.Remove(root);
                            newlyMounted.Add(new KeyValuePair<string, string>(root, labels[root]));
                        }
                    }
                    if (_watchers.ContainsKey(root)) continue;
                    DateTime coolUntil;
                    if (_ejectCooldownUntilUtc.TryGetValue(root, out coolUntil) && DateTime.UtcNow < coolUntil)
                    {
                        continue;
                    }
                    FileSystemWatcher fsw = null;
                    try
                    {
                        string drvTag = labels[root];
                        string rootCopy = root;
                        fsw = new FileSystemWatcher(rootCopy);
                        try { fsw.InternalBufferSize = 65536; } catch { }
                        fsw.IncludeSubdirectories = true;
                        fsw.NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size;
                        fsw.Created += delegate(object s, FileSystemEventArgs e)
                        {
                            HandleFsEvent("FILE_ADD", drvTag, e.FullPath, null);
                        };
                        fsw.Changed += delegate(object s, FileSystemEventArgs e)
                        {
                            HandleFsEvent("FILE_CHG", drvTag, e.FullPath, null);
                        };
                        fsw.Deleted += delegate(object s, FileSystemEventArgs e)
                        {
                            HandleFsEvent("FILE_DEL", drvTag, e.FullPath, null);
                        };
                        fsw.Renamed += delegate(object s, RenamedEventArgs e)
                        {
                            HandleFsEvent("FILE_REN", drvTag, e.FullPath, e.OldFullPath);
                        };
                        FileSystemWatcher fswRef = fsw;
                        fsw.Error += delegate(object s, ErrorEventArgs errArgs)
                        {
                            bool inEjectCooldown = false;
                            List<IntPtr> errNotifies = new List<IntPtr>();
                            List<IntPtr> errDirs = new List<IntPtr>();
                            List<FileSystemWatcher> errFsws = new List<FileSystemWatcher>();
                            lock (_sync)
                            {
                                DateTime cu;
                                if (_ejectCooldownUntilUtc.TryGetValue(rootCopy, out cu) && DateTime.UtcNow < cu)
                                {
                                    inEjectCooldown = true;
                                }
                                _scannedRoots.Remove(rootCopy);
                                FileSystemWatcher wCur;
                                if (_watchers.TryGetValue(rootCopy, out wCur) && ReferenceEquals(wCur, fswRef))
                                {
                                    DetachWatcherHandlesNoLock(rootCopy, errNotifies, errDirs, errFsws);
                                }
                            }
                            DisposeDetachedResources(errNotifies, errDirs, errFsws);
                            if (inEjectCooldown || _disposed) return;
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try
                                {
                                    if (_disposed) return;
                                    lock (_sync)
                                    {
                                        DateTime cu2;
                                        if (_ejectCooldownUntilUtc.TryGetValue(rootCopy, out cu2) && DateTime.UtcNow < cu2) return;
                                    }
                                    if (_cachedShieldEnabled && Directory.Exists(rootCopy) && !IsScanCancelledForRoot(rootCopy))
                                    {
                                        List<string> lockedFiles = new List<string>();
                                        int q = _engine.ScanAndCleanUsbRoot(rootCopy, drvTag, true, delegate { return IsScanCancelledForRoot(rootCopy); }, lockedFiles);
                                        for (int li = 0; li < lockedFiles.Count; li++) EnqueueDeferredQuarantine(lockedFiles[li], drvTag);
                                        if (q > 0 && _onEventLogged != null)
                                        {
                                            try { _onEventLogged(); } catch { }
                                        }
                                    }
                                }
                                catch { }
                            });
                        };
                        fsw.EnableRaisingEvents = true;
                        _watchers[rootCopy] = fsw;
                        RegisterHandleQueryRemoveNoLock(rootCopy);
                        fsw = null;
                    }
                    catch
                    {
                        if (fsw != null)
                        {
                            try { fsw.Dispose(); } catch { }
                        }
                    }
                }
            }

            // Always unregister CM notifications & close handles OUTSIDE lock (_sync) to prevent AB-BA PnP deadlock
            DisposeDetachedResources(toUnreg, toCloseDirs, toDisposeFsw);

            if (shieldOn && newlyMounted.Count > 0 && !_disposed)
            {
                foreach (KeyValuePair<string, string> kv in newlyMounted)
                {
                    string r = kv.Key;
                    string t = kv.Value;
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        if (_disposed || IsScanCancelledForRoot(r)) return;
                        // V15-H7 / V18-M10 / V19-M6: Scan with per-root cancel callback & feed mount-time locked files into deferred retry queue
                        List<string> lockedMount = new List<string>();
                        int q = _engine.ScanAndCleanUsbRoot(r, t, true, delegate { return IsScanCancelledForRoot(r); }, lockedMount);
                        for (int li = 0; li < lockedMount.Count; li++) EnqueueDeferredQuarantine(lockedMount[li], t);
                        if (q > 0 && _onEventLogged != null)
                        {
                            try { _onEventLogged(); } catch { }
                        }
                    });
                }
            }

            // V18-H11: Drain deferred retry queue for files locked >1.2s during large USB writes
            ProcessDeferredQuarantineQueue(shieldOn);
        }

        private void EnqueueDeferredQuarantine(string fullPath, string driveTag)
        {
            if (string.IsNullOrWhiteSpace(fullPath) || _disposed) return;
            lock (_sync)
            {
                if (_deferredQuarantineQueue.ContainsKey(fullPath)) return;
                if (_deferredQuarantineQueue.Count >= 64) return;
                _deferredQuarantineQueue[fullPath] = new DeferredQuarantineItem
                {
                    FullPath = fullPath,
                    DriveTag = driveTag ?? "USB",
                    Attempts = 0,
                    NextRetryUtc = DateTime.UtcNow.AddSeconds(2.0)
                };
            }
        }

        private void ProcessDeferredQuarantineQueue(bool shieldOn)
        {
            List<DeferredQuarantineItem> due = null;
            DateTime now = DateTime.UtcNow;
            lock (_sync)
            {
                if (!shieldOn || _disposed)
                {
                    _deferredQuarantineQueue.Clear();
                    return;
                }
                if (_deferredQuarantineQueue.Count == 0) return;
                due = new List<DeferredQuarantineItem>();
                List<string> dropOnEject = null;
                foreach (DeferredQuarantineItem it in _deferredQuarantineQueue.Values)
                {
                    if (it.InFlight) continue;
                    string itemRoot = string.Empty;
                    try { itemRoot = Path.GetPathRoot(it.FullPath) ?? string.Empty; } catch { }
                    DateTime coolChk;
                    if (!string.IsNullOrEmpty(itemRoot) &&
                        (_cancelledScanRoots.Contains(itemRoot) || (_ejectCooldownUntilUtc.TryGetValue(itemRoot, out coolChk) && now < coolChk)))
                    {
                        if (dropOnEject == null) dropOnEject = new List<string>();
                        dropOnEject.Add(it.FullPath);
                        continue;
                    }
                    if (now >= it.NextRetryUtc)
                    {
                        it.InFlight = true;
                        it.NextRetryUtc = now.AddSeconds(3.0);
                        due.Add(it);
                    }
                }
                if (dropOnEject != null)
                {
                    for (int di = 0; di < dropOnEject.Count; di++) _deferredQuarantineQueue.Remove(dropOnEject[di]);
                }
            }
            if (due == null || due.Count == 0) return;
            for (int i = 0; i < due.Count; i++)
            {
                DeferredQuarantineItem item = due[i];
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        string itemRoot = string.Empty;
                        try { itemRoot = Path.GetPathRoot(item.FullPath) ?? string.Empty; } catch { }
                        string chkItemPath = item.FullPath ?? string.Empty;
                        int adsIdx = chkItemPath.Length > 2 ? chkItemPath.IndexOf(':', 2) : -1;
                        if (adsIdx > 2) chkItemPath = chkItemPath.Substring(0, adsIdx);
                        bool itemExists = !string.IsNullOrEmpty(chkItemPath) &&
                            NativeWin32.GetFileAttributesW(NativeWin32.ToExtendedWin32PathIfTrailingDotOrSpace(chkItemPath)) != NativeWin32.INVALID_FILE_ATTRIBUTES;
                        if (_disposed || (!string.IsNullOrEmpty(itemRoot) && IsScanCancelledForRoot(itemRoot)) || !itemExists)
                        {
                            lock (_sync) { _deferredQuarantineQueue.Remove(item.FullPath); }
                            return;
                        }
                        bool stillLocked;
                        bool quar = _engine.InspectAndQuarantineUsbFileDetailed(item.FullPath, item.DriveTag, out stillLocked);
                        if (quar)
                        {
                            lock (_sync) { _deferredQuarantineQueue.Remove(item.FullPath); }
                            if (_onEventLogged != null) { try { _onEventLogged(); } catch { } }
                        }
                        else if (stillLocked)
                        {
                            lock (_sync)
                            {
                                DeferredQuarantineItem cur;
                                if (_deferredQuarantineQueue.TryGetValue(item.FullPath, out cur))
                                {
                                    cur.Attempts++;
                                    if (cur.Attempts >= 15) _deferredQuarantineQueue.Remove(item.FullPath);
                                    else cur.NextRetryUtc = DateTime.UtcNow.AddSeconds(2.0);
                                }
                            }
                        }
                        else
                        {
                            lock (_sync) { _deferredQuarantineQueue.Remove(item.FullPath); }
                        }
                    }
                    catch
                    {
                        lock (_sync) { _deferredQuarantineQueue.Remove(item.FullPath); }
                    }
                    finally
                    {
                        lock (_sync) { item.InFlight = false; }
                    }
                });
            }
        }

        public void ReleaseAllWatchers()
        {
            ReleaseAllWatchers(false);
        }

        public void ReleaseAllWatchers(bool setEjectCooldown)
        {
            List<IntPtr> toUnreg = new List<IntPtr>();
            List<IntPtr> toCloseDirs = new List<IntPtr>();
            List<FileSystemWatcher> toDisposeFsw = new List<FileSystemWatcher>();
            lock (_sync)
            {
                HashSet<string> allKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string k in _watchers.Keys) allKeys.Add(k);
                foreach (string k in _dirHandles.Keys) allKeys.Add(k);
                foreach (string k in _devNotifyHandles.Keys) allKeys.Add(k);
                DateTime untilUtc = DateTime.UtcNow.AddSeconds(5.0);
                foreach (string k in allKeys)
                {
                    if (setEjectCooldown)
                    {
                        _ejectCooldownUntilUtc[k] = untilUtc;
                        _cancelledScanRoots.Add(k);
                        PruneDeferredForRootNoLock(k);
                        uint mSer;
                        if (_mountedVolSerial.TryGetValue(k, out mSer) && mSer != 0U)
                        {
                            _ejectCooldownVolSerial[k] = mSer;
                        }
                    }
                    DetachWatcherHandlesNoLock(k, toUnreg, toCloseDirs, toDisposeFsw);
                }
                _scannedRoots.Clear();
            }
            DisposeDetachedResources(toUnreg, toCloseDirs, toDisposeFsw);
        }

        private void DetachWatcherHandlesNoLock(string root, List<IntPtr> notifiesOut, List<IntPtr> dirsOut, List<FileSystemWatcher> fswsOut)
        {
            IntPtr hNotify;
            if (_devNotifyHandles.TryGetValue(root, out hNotify))
            {
                _devNotifyHandles.Remove(root);
                _cmNotifyToRoot.Remove(hNotify);
                if (hNotify != IntPtr.Zero) notifiesOut.Add(hNotify);
            }
            IntPtr hDir;
            if (_dirHandles.TryGetValue(root, out hDir))
            {
                _dirHandles.Remove(root);
                if (hDir != IntPtr.Zero && hDir != new IntPtr(-1)) dirsOut.Add(hDir);
            }
            FileSystemWatcher w;
            if (_watchers.TryGetValue(root, out w))
            {
                _watchers.Remove(root);
                if (w != null) fswsOut.Add(w);
            }
        }

        private static void DisposeDetachedResources(List<IntPtr> notifies, List<IntPtr> dirs, List<FileSystemWatcher> fsws)
        {
            if (notifies != null)
            {
                for (int i = 0; i < notifies.Count; i++)
                {
                    IntPtr hNotify = notifies[i];
                    if (hNotify != IntPtr.Zero)
                    {
                        try { NativeWin32.CM_Unregister_Notification(hNotify); } catch { }
                    }
                }
            }
            if (dirs != null)
            {
                for (int i = 0; i < dirs.Count; i++)
                {
                    IntPtr hDir = dirs[i];
                    if (hDir != IntPtr.Zero && hDir != new IntPtr(-1))
                    {
                        try { NativeWin32.CloseHandle(hDir); } catch { }
                    }
                }
            }
            if (fsws != null)
            {
                for (int i = 0; i < fsws.Count; i++)
                {
                    FileSystemWatcher w = fsws[i];
                    if (w != null)
                    {
                        try { w.EnableRaisingEvents = false; } catch { }
                        try { w.Dispose(); } catch { }
                    }
                }
            }
        }

        private static bool IsSystemNoisePath(string fullPath)
        {
            if (string.IsNullOrWhiteSpace(fullPath)) return true;
            string p = fullPath.Replace('/', '\\');
            if (p.IndexOf(@"\System Volume Information", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (p.IndexOf(@"\$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            string fn = Path.GetFileName(p);
            if (string.IsNullOrEmpty(fn)) return true;
            if (fn.StartsWith("~$", StringComparison.Ordinal) || fn.StartsWith(".~", StringComparison.Ordinal)) return true;
            if (fn.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) || fn.EndsWith(".crdownload", StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(fn, "desktop.ini", StringComparison.OrdinalIgnoreCase) || string.Equals(fn, "thumbs.db", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public static bool ShouldAuditPathForTest(string fullPath)
        {
            return !IsSystemNoisePath(fullPath);
        }

        private void HandleFsEvent(string evtCode, string driveTag, string fullPath, string oldFullPath)
        {
            if (_disposed) return;
            if (_onlyWhenGuiInactive && GuiPresenceBeacon.IsGuiActive()) return;

            // Offload real-time Malware Shield check off the FSW IOCP thread using cached flag so IOCP never blocks on JSON mutex I/O
            if (evtCode == "FILE_CHG")
            {
                if (!_cachedShieldEnabled || string.IsNullOrEmpty(fullPath)) return;
                string chgDir = string.Empty;
                string chgRoot = string.Empty;
                try
                {
                    chgDir = Path.GetDirectoryName(fullPath) ?? string.Empty;
                    chgRoot = Path.GetPathRoot(fullPath) ?? string.Empty;
                }
                catch { }
                bool chgIsRoot = !string.IsNullOrEmpty(chgRoot) &&
                                 string.Equals(chgDir.TrimEnd('\\'), chgRoot.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
                if (!UsbEngine.IsDangerousUsbMalwareFile(fullPath, chgIsRoot)) return;
                string chgKey = "CHG|" + fullPath;
                DateTime chgNow = DateTime.UtcNow;
                lock (_sync)
                {
                    DateTime chgPrev;
                    if (_dedup.TryGetValue(chgKey, out chgPrev) && (chgNow - chgPrev).TotalSeconds < 1.2) return;
                    _dedup[chgKey] = chgNow;
                    if (_dedup.Count > 256) _dedup.Clear();
                }
                string pChg = fullPath;
                string tChg = driveTag;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        if (_engine.IsMalwareShieldEnabled())
                        {
                            bool sharingViol;
                            if (_engine.InspectAndQuarantineUsbFileDetailed(pChg, tChg, out sharingViol))
                            {
                                if (_onEventLogged != null)
                                {
                                    try { _onEventLogged(); } catch { }
                                }
                            }
                            else if (sharingViol)
                            {
                                EnqueueDeferredQuarantine(pChg, tChg);
                            }
                        }
                    }
                    catch { }
                });
                return;
            }
            if ((evtCode == "FILE_ADD" || evtCode == "FILE_REN") && _cachedShieldEnabled)
            {
                string pCopy = fullPath;
                string tagCopy = driveTag;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        if (_engine.IsMalwareShieldEnabled())
                        {
                            bool sharingViol;
                            if (_engine.InspectAndQuarantineUsbFileDetailed(pCopy, tagCopy, out sharingViol))
                            {
                                if (_onEventLogged != null)
                                {
                                    try { _onEventLogged(); } catch { }
                                }
                            }
                            else if (sharingViol)
                            {
                                EnqueueDeferredQuarantine(pCopy, tagCopy);
                            }
                        }
                    }
                    catch { }
                });
            }

            if (!_cachedAuditEnabled) return;
            if (IsSystemNoisePath(fullPath)) return;

            string dedupKey = evtCode + "|" + fullPath;
            DateTime now = DateTime.UtcNow;
            lock (_sync)
            {
                DateTime prev;
                if (_dedup.TryGetValue(dedupKey, out prev) && (now - prev).TotalSeconds < 2.5)
                {
                    return;
                }
                _dedup[dedupKey] = now;
                if (_dedup.Count > 256) _dedup.Clear();
            }

            string rel = fullPath.Length > 3 ? fullPath.Substring(3) : Path.GetFileName(fullPath);
            string detail;
            if (evtCode == "FILE_REN" && !string.IsNullOrEmpty(oldFullPath))
            {
                string oldName = Path.GetFileName(oldFullPath);
                string newName = Path.GetFileName(fullPath);
                detail = string.Format("[{0}] Diganti nama: {1} -> {2}", driveTag, oldName, newName);
            }
            else if (evtCode == "FILE_DEL")
            {
                detail = string.Format("[{0}] Dihapus: {1}", driveTag, rel);
            }
            else
            {
                detail = string.Format("[{0}] Dibuat/disalin: {1}", driveTag, rel);
            }

            string codeCopy = evtCode;
            string detailCopy = detail;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    if (!_engine.IsFileAuditEnabled()) return;
                    _engine.RecordFileAudit(codeCopy, detailCopy);
                    if (_onEventLogged != null)
                    {
                        try { _onEventLogged(); } catch { }
                    }
                }
                catch { }
            });
        }

        public void Dispose()
        {
            List<IntPtr> toUnreg = new List<IntPtr>();
            List<IntPtr> toCloseDirs = new List<IntPtr>();
            List<FileSystemWatcher> toDisposeFsw = new List<FileSystemWatcher>();
            lock (_sync)
            {
                _disposed = true;
                HashSet<string> allKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string k in _watchers.Keys) allKeys.Add(k);
                foreach (string k in _dirHandles.Keys) allKeys.Add(k);
                foreach (string k in _devNotifyHandles.Keys) allKeys.Add(k);
                foreach (string k in allKeys)
                {
                    DetachWatcherHandlesNoLock(k, toUnreg, toCloseDirs, toDisposeFsw);
                }
            }
            DisposeDetachedResources(toUnreg, toCloseDirs, toDisposeFsw);
            // Wait briefly for any in-flight async CM_Unregister_Notification from OnCmHandleNotify while keeping callback delegate rooted
            for (int i = 0; i < 50 && Thread.VolatileRead(ref _pendingAsyncUnregs) > 0; i++)
            {
                try { Thread.Sleep(10); } catch { break; }
            }
            GC.KeepAlive(_cmHandleCallback);
        }
    }
}
