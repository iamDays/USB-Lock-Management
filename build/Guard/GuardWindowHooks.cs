// Guard/GuardWindowHooks.cs - GUI Presence Beacon & Win32 Hidden Device Notify Window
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
    // 3. INTER-PROCESS GUI PRESENCE BEACON & HEADLESS --guard DAEMON
    // ========================================================================

    internal static class GuiPresenceBeacon
    {
        public static EventWaitHandleSecurity CreateAdminSystemEventSecurity()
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
            return sec;
        }

        internal static bool IsEventOwnedByAdminOrSystem(EventWaitHandle ev)
        {
            if (ev == null) return false;
            try
            {
                SecurityIdentifier owner = ev.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                if (owner == null) return false;
                return owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                       owner.IsWellKnown(WellKnownSidType.LocalSystemSid);
            }
            catch
            {
                return false;
            }
        }

        public static EventWaitHandle CreateNamedEvent(string eventName, bool initialState, EventResetMode mode)
        {
            if (string.IsNullOrEmpty(eventName)) return null;
            try
            {
                EventWaitHandleSecurity sec = CreateAdminSystemEventSecurity();
                // Explicit Administrators owner lets readers distinguish genuine IPC objects from any squatted by a standard user
                try { sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)); } catch { }
                bool created;
                EventWaitHandle ev = new EventWaitHandle(initialState, mode, eventName, out created, sec);
                if (!created && !IsEventOwnedByAdminOrSystem(ev))
                {
                    try { ev.Dispose(); } catch { }
                    return null;
                }
                if (initialState && !created) { try { ev.Set(); } catch { } }
                return ev;
            }
            catch
            {
                try
                {
                    bool createdSec;
                    EventWaitHandle evSec = new EventWaitHandle(initialState, mode, eventName, out createdSec, CreateAdminSystemEventSecurity());
                    if (!IsEventOwnedByAdminOrSystem(evSec))
                    {
                        try { evSec.Dispose(); } catch { }
                        return null;
                    }
                    if (initialState && !createdSec) { try { evSec.Set(); } catch { } }
                    return evSec;
                }
                catch
                {
                    // Name squatted with a hostile DACL or non-elevated caller: refuse to adopt an untrusted handle
                    return null;
                }
            }
        }

        // Accept a beacon ONLY when it is owned by Administrators/LocalSystem; a standard user cannot create such an object,
        // so pre-creating Global\...GuiActive can no longer switch off the Service protections.
        internal static bool IsTrustedBeaconSignaled(string eventName)
        {
            if (string.IsNullOrEmpty(eventName)) return false;
            try
            {
                EventWaitHandle ev;
                if (!EventWaitHandle.TryOpenExisting(eventName, EventWaitHandleRights.Synchronize | EventWaitHandleRights.ReadPermissions, out ev)) return false;
                using (ev)
                {
                    if (!IsEventOwnedByAdminOrSystem(ev)) return false;
                    return ev.WaitOne(0);
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool TrySignalEvent(string eventName)
        {
            if (string.IsNullOrEmpty(eventName)) return false;
            try
            {
                EventWaitHandle ev;
                if (EventWaitHandle.TryOpenExisting(eventName, EventWaitHandleRights.Modify | EventWaitHandleRights.ReadPermissions, out ev))
                {
                    using (ev)
                    {
                        if (!IsEventOwnedByAdminOrSystem(ev)) return false;
                        ev.Set();
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        public static EventWaitHandle CreateGuiActiveBeacon()
        {
            return CreateNamedEvent(UsbEngine.GuiActiveMutexName, true, EventResetMode.ManualReset);
        }

        // Per-session beacon so the Service knows WHICH interactive session the GUI protects (Fast User Switching / RDP)
        public static string GetGuiSessionBeaconName(uint sessionId)
        {
            return UsbEngine.GuiActiveMutexName + "_S" + sessionId.ToString();
        }

        public static EventWaitHandle CreateGuiSessionBeacon()
        {
            uint sid = 0;
            try { sid = (uint)Process.GetCurrentProcess().SessionId; } catch { }
            return CreateNamedEvent(GetGuiSessionBeaconName(sid), true, EventResetMode.ManualReset);
        }

        public static bool IsGuiActiveInSession(uint sessionId)
        {
            if (sessionId == 0xFFFFFFFF) return false;
            return IsTrustedBeaconSignaled(GetGuiSessionBeaconName(sessionId));
        }

        // True when a GUI is running AND it lives in the currently active interactive session (or no user session is active),
        // so the Service may yield per-session duties (BadUSB helper, idle-lock) to that GUI.
        public static bool GuiOwnsActiveSession()
        {
            if (!IsGuiActive()) return false;
            uint activeSid = NativeWin32.FindActiveInteractiveSessionId();
            if (activeSid == 0 || activeSid == 0xFFFFFFFF) return true;
            return IsGuiActiveInSession(activeSid);
        }

        public static bool IsGuiActive()
        {
            return IsTrustedBeaconSignaled(UsbEngine.GuiActiveMutexName);
        }
    }

    internal sealed class HiddenDeviceNotifyWindow : NativeWindow, IDisposable
    {
        private readonly Action _onDeviceChange;
        private readonly Action _onQueryRemove;
        private readonly Action<int, int> _onWtsSessionChange;
        private IntPtr _hVolNotify = IntPtr.Zero;
        private bool _wtsRegistered;

        public HiddenDeviceNotifyWindow(Action onDeviceChange, Action onQueryRemove)
            : this(onDeviceChange, onQueryRemove, null, false)
        {
        }

        public HiddenDeviceNotifyWindow(Action onDeviceChange, Action onQueryRemove, Action<int, int> onWtsSessionChange, bool watchAllSessions)
        {
            _onDeviceChange = onDeviceChange;
            _onQueryRemove = onQueryRemove;
            _onWtsSessionChange = onWtsSessionChange;
            CreateParams cp = new CreateParams();
            cp.Caption = "DaysprojectUSBLockGuardSink";
            cp.X = 0;
            cp.Y = 0;
            cp.Width = 0;
            cp.Height = 0;
            cp.Style = unchecked((int)0x80000000); // WS_POPUP
            CreateHandle(cp);
            RegisterVolumeNotifications();
            if (_onWtsSessionChange != null && Handle != IntPtr.Zero)
            {
                try
                {
                    _wtsRegistered = NativeWin32.WTSRegisterSessionNotification(
                        Handle,
                        watchAllSessions ? NativeWin32.NOTIFY_FOR_ALL_SESSIONS : NativeWin32.NOTIFY_FOR_THIS_SESSION);
                }
                catch { }
            }
        }

        private void RegisterVolumeNotifications()
        {
            try
            {
                if (Handle == IntPtr.Zero) return;
                NativeWin32.DEV_BROADCAST_DEVICEINTERFACE filter = new NativeWin32.DEV_BROADCAST_DEVICEINTERFACE();
                filter.dbcc_size = Marshal.SizeOf(typeof(NativeWin32.DEV_BROADCAST_DEVICEINTERFACE));
                filter.dbcc_devicetype = NativeWin32.DBT_DEVTYP_DEVICEINTERFACE;
                filter.dbcc_reserved = 0;
                filter.dbcc_classguid = NativeWin32.GUID_DEVINTERFACE_VOLUME;
                filter.dbcc_name = 0;
                IntPtr ptr = Marshal.AllocHGlobal(filter.dbcc_size);
                try
                {
                    Marshal.StructureToPtr(filter, ptr, false);
                    _hVolNotify = NativeWin32.RegisterDeviceNotificationW(Handle, ptr, NativeWin32.DEVICE_NOTIFY_WINDOW_HANDLE);
                }
                finally
                {
                    Marshal.FreeHGlobal(ptr);
                }
            }
            catch { }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == NativeWin32.WM_WTSSESSION_CHANGE && _onWtsSessionChange != null)
            {
                try { _onWtsSessionChange(m.WParam.ToInt32(), m.LParam.ToInt32()); } catch { }
            }
            else if (m.Msg == NativeWin32.WM_DEVICECHANGE)
            {
                int wp = m.WParam.ToInt32();
                if (wp == NativeWin32.DBT_DEVICEQUERYREMOVE)
                {
                    if (_onQueryRemove != null) _onQueryRemove();
                }
                else if (wp == NativeWin32.DBT_DEVICEARRIVAL ||
                         wp == NativeWin32.DBT_DEVICEREMOVECOMPLETE ||
                         wp == NativeWin32.DBT_DEVNODES_CHANGED)
                {
                    if (_onDeviceChange != null) _onDeviceChange();
                }
            }
            base.WndProc(ref m);
        }

        public void Dispose()
        {
            if (_wtsRegistered && Handle != IntPtr.Zero)
            {
                try { NativeWin32.WTSUnRegisterSessionNotification(Handle); } catch { }
                _wtsRegistered = false;
            }
            if (_hVolNotify != IntPtr.Zero)
            {
                try { NativeWin32.UnregisterDeviceNotification(_hVolNotify); } catch { }
                _hVolNotify = IntPtr.Zero;
            }
            try { DestroyHandle(); } catch { }
        }
    }
}
