// Interop/NativeWin32.Declarations.cs - Win32 Constants, Structs & P/Invoke Declarations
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
        public const uint DIGCF_PRESENT    = 0x00000002;
        public const uint DIGCF_ALLCLASSES = 0x00000004;

        public const uint SPDRP_DEVICEDESC   = 0x00000000;
        public const uint SPDRP_HARDWAREID   = 0x00000001;
        public const uint SPDRP_COMPATIBLEIDS = 0x00000002;
        public const uint SPDRP_SERVICE      = 0x00000004;
        public const uint SPDRP_CLASS        = 0x00000007;
        public const uint SPDRP_FRIENDLYNAME = 0x0000000C;

        public const uint DIF_REMOVE             = 0x00000005;
        public const uint DI_REMOVEDEVICE_GLOBAL = 0x00000001;
        public const uint DIF_PROPERTYCHANGE     = 0x00000012;
        public const uint DICS_ENABLE            = 0x00000001;
        public const uint DICS_DISABLE           = 0x00000002;
        public const uint DICS_FLAG_GLOBAL       = 0x00000001;

        public const uint DN_STARTED                 = 0x00000008;
        public const uint DN_HAS_PROBLEM             = 0x00000400;
        public const uint CM_PROB_NOT_CONFIGURED     = 1;
        public const uint CM_PROB_FAILED_START       = 10;
        public const uint CM_PROB_REINSTALL          = 18;
        public const uint CM_PROB_DISABLED           = 22;
        public const uint CM_PROB_FAILED_INSTALL     = 28;
        public const uint CM_PROB_DISABLED_SERVICE   = 32;
        public const uint CM_PROB_BLOCKED_BY_POLICY  = 48;

        public const uint CM_REENUMERATE_SYNCHRONOUS        = 0x00000001;
        public const uint CM_REENUMERATE_RETRY_INSTALLATION = 0x00000002;

        public const uint SC_MANAGER_CONNECT    = 0x0001;
        public const uint SERVICE_CHANGE_CONFIG = 0x0002;
        public const uint SERVICE_NO_CHANGE     = 0xFFFFFFFF;
        public const uint SERVICE_DEMAND_START  = 0x00000003;
        public const uint SERVICE_DISABLED      = 0x00000004;

        // Disk & Storage IOCTL Constants
        public const uint GENERIC_READ          = 0x80000000;
        public const uint GENERIC_WRITE         = 0x40000000;
        public const uint FILE_SHARE_READ       = 0x00000001;
        public const uint FILE_SHARE_WRITE      = 0x00000002;
        public const uint FILE_SHARE_DELETE     = 0x00000004;
        public const uint OPEN_EXISTING         = 3;

        public const uint IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x002D1080;
        public const uint IOCTL_STORAGE_QUERY_PROPERTY    = 0x002D1400;
        public const uint IOCTL_DISK_SET_DISK_ATTRIBUTES  = 0x0007C0F4;
        public const uint IOCTL_DISK_UPDATE_PROPERTIES    = 0x00070140;
        public const ulong DISK_ATTRIBUTE_READ_ONLY       = 0x0000000000000002UL;

        public const byte BusTypeUsb = 0x07;
        public const byte BusTypeSd  = 0x0C;
        public const byte BusTypeMmc = 0x0D;

        // Window Messages for Real-Time USB Monitoring
        public const int WM_DEVICECHANGE          = 0x0219;
        public const int DBT_DEVNODES_CHANGED     = 0x0007;
        public const int DBT_DEVICEARRIVAL        = 0x8000;
        public const int DBT_DEVICEQUERYREMOVE    = 0x8001;
        public const int DBT_DEVICEREMOVECOMPLETE = 0x8004;

        // Low-Level Keyboard Hook Constants for Anti-BadUSB Protection
        public const int WH_KEYBOARD_LL = 13;
        public const int WM_KEYDOWN     = 0x0100;
        public const int WM_KEYUP       = 0x0101;
        public const int WM_SYSKEYDOWN  = 0x0104;
        public const int WM_SYSKEYUP    = 0x0105;

        // Session Lock (Win+L) & Idle Detection Constants
        public const int WM_WTSSESSION_CHANGE    = 0x02B1;
        public const int NOTIFY_FOR_THIS_SESSION = 0;
        public const int NOTIFY_FOR_ALL_SESSIONS = 1;
        public const int WTS_CONSOLE_CONNECT     = 0x1;
        public const int WTS_CONSOLE_DISCONNECT  = 0x2;
        public const int WTS_REMOTE_CONNECT      = 0x3;
        public const int WTS_REMOTE_DISCONNECT   = 0x4;
        public const int WTS_SESSION_LOGON       = 0x5;
        public const int WTS_SESSION_LOGOFF      = 0x6;
        public const int WTS_SESSION_LOCK        = 0x7;
        public const int WTS_SESSION_UNLOCK      = 0x8;

        // Native Video-for-Windows (avicap32.dll) Webcam Capture Constants
        public const int WS_CHILD                  = 0x40000000;
        public const uint SMTO_BLOCK               = 0x0001;
        public const uint SMTO_ABORTIFHUNG         = 0x0002;
        public const uint WM_CAP_DRIVER_CONNECT    = 0x040A; // WM_USER + 10
        public const uint WM_CAP_DRIVER_DISCONNECT = 0x040B; // WM_USER + 11
        public const uint WM_CAP_FILE_SAVEDIBA     = 0x0419; // WM_USER + 25
        public const uint WM_CAP_SET_PREVIEW       = 0x0432; // WM_USER + 50
        public const uint WM_CAP_SET_SCALE         = 0x0435; // WM_USER + 53
        public const uint WM_CAP_GRAB_FRAME        = 0x043C; // WM_USER + 60
        public const uint WM_CAP_FILE_SAVEDIBW     = 0x047D; // WM_USER + 100 + 25

        public delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)]
        public struct LASTINPUTINFO
        {
            public uint cbSize;
            public uint dwTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct KBDLLHOOKSTRUCT
        {
            public uint vkCode;
            public uint scanCode;
            public uint flags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SP_DEVINFO_DATA
        {
            public uint cbSize;
            public Guid ClassGuid;
            public uint DevInst;
            public IntPtr Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SP_CLASSINSTALL_HEADER
        {
            public uint cbSize;
            public uint InstallFunction;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SP_PROPCHANGE_PARAMS
        {
            public SP_CLASSINSTALL_HEADER ClassInstallHeader;
            public uint StateChange;
            public uint Scope;
            public uint HwProfile;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SP_REMOVEDEVICE_PARAMS
        {
            public SP_CLASSINSTALL_HEADER ClassInstallHeader;
            public uint Scope;
            public uint HwProfile;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct STORAGE_DEVICE_NUMBER
        {
            public uint DeviceType;
            public uint DeviceNumber;
            public uint PartitionNumber;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct STORAGE_PROPERTY_QUERY
        {
            public int PropertyId;
            public int QueryType;
            public byte AdditionalParameters;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SET_DISK_ATTRIBUTES
        {
            public uint Version;
            public byte Persist;
            public byte RelinquishOwnership;
            public byte Reserved1a;
            public byte Reserved1b;
            public ulong Attributes;
            public ulong AttributesMask;
            public uint Reserved2a;
            public uint Reserved2b;
            public uint Reserved2c;
            public uint Reserved2d;
        }

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr SetupDiGetClassDevsW(IntPtr ClassGuid, string Enumerator, IntPtr hwndParent, uint Flags);

        [DllImport("setupapi.dll", SetLastError = true)]
        public static extern IntPtr SetupDiCreateDeviceInfoList(IntPtr ClassGuid, IntPtr hwndParent);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool SetupDiOpenDeviceInfoW(IntPtr DeviceInfoSet, string DeviceInstanceId, IntPtr hwndParent, uint OpenFlags, ref SP_DEVINFO_DATA DeviceInfoData);

        [DllImport("setupapi.dll", SetLastError = true)]
        public static extern bool SetupDiEnumDeviceInfo(IntPtr DeviceInfoSet, uint MemberIndex, ref SP_DEVINFO_DATA DeviceInfoData);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool SetupDiGetDeviceRegistryPropertyW(
            IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData, uint Property,
            out uint PropertyRegDataType, byte[] PropertyBuffer, uint PropertyBufferSize, out uint RequiredSize);

        [DllImport("setupapi.dll", SetLastError = true)]
        public static extern bool SetupDiSetClassInstallParamsW(
            IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData,
            ref SP_PROPCHANGE_PARAMS ClassInstallParams, int ClassInstallParamsSize);

        [DllImport("setupapi.dll", SetLastError = true)]
        public static extern bool SetupDiSetClassInstallParamsW(
            IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData,
            ref SP_REMOVEDEVICE_PARAMS ClassInstallParams, int ClassInstallParamsSize);

        [DllImport("setupapi.dll", SetLastError = true)]
        public static extern bool SetupDiCallClassInstaller(
            uint InstallFunction, IntPtr DeviceInfoSet, ref SP_DEVINFO_DATA DeviceInfoData);

        [DllImport("setupapi.dll", SetLastError = true)]
        public static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        public static extern int CM_Get_Device_IDW(uint dnDevInst, StringBuilder Buffer, int BufferLen, uint ulFlags);

        [DllImport("cfgmgr32.dll")]
        public static extern int CM_Get_Parent(out uint pdnDevInst, uint dnDevInst, uint ulFlags);

        [DllImport("cfgmgr32.dll")]
        public static extern int CM_Get_DevNode_Status(out uint pulStatus, out uint pulProblemNumber, uint dnDevInst, uint ulFlags);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        public static extern int CM_Locate_DevNodeW(out uint pdnDevInst, string pDeviceID, uint ulFlags);

        [DllImport("cfgmgr32.dll")]
        public static extern int CM_Reenumerate_DevNode(uint dnDevInst, uint ulFlags);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr OpenSCManagerW(string machineName, string databaseName, uint dwAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool ChangeServiceConfigW(
            IntPtr hService, uint dwServiceType, uint dwStartType, uint dwErrorControl,
            string lpBinaryPathName, string lpLoadOrderGroup, IntPtr lpdwTagId,
            string lpDependencies, string lpServiceStartName, string lpPassword, string lpDisplayName);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool CloseServiceHandle(IntPtr hSCObject);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateFileW(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(
            IntPtr hDevice, uint dwIoControlCode, IntPtr lpInBuffer, uint nInBufferSize,
            IntPtr lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        public const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFU;
        public const uint FILE_ATTRIBUTE_DIRECTORY     = 0x00000010U;
        public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400U;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATAW
        {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr hFindFile);
        public const int ERROR_FILE_NOT_FOUND = 2;
        public const int ERROR_PATH_NOT_FOUND = 3;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);

        [DllImport("dwmapi.dll", PreserveSig = true)]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        public static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

        [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool UnhookWindowsHookEx(IntPtr hhk);

        [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        public static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("user32.dll")]
        public static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll")]
        public static extern int GetDeviceCaps(IntPtr hdc, int nIndex);

        [DllImport("user32.dll")]
        public static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        public static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int dwFlags);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        public static extern bool WTSUnRegisterSessionNotification(IntPtr hWnd);

        [DllImport("avicap32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr capCreateCaptureWindowW(
            string lpszWindowName, int dwStyle, int x, int y, int nWidth, int nHeight, IntPtr hWndParent, int nID);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr SendMessageTimeoutW(
            IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam, uint fuFlags, uint uTimeout, out IntPtr lpdwResult);

        [DllImport("user32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        public static extern IntPtr SendMessageTimeoutA(
            IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam, uint fuFlags, uint uTimeout, out IntPtr lpdwResult);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool DestroyWindow(IntPtr hWnd);

        [DllImport("kernel32.dll")]
        public static extern bool Beep(uint dwFreq, uint dwDuration);

        [DllImport("user32.dll")]
        public static extern int GetSystemMetrics(int nIndex);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool LockWorkStation();

        [DllImport("user32.dll")]
        public static extern short GetAsyncKeyState(int vKey);

        [DllImport("powrprof.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        public static extern bool SetSuspendState(
            [MarshalAs(UnmanagedType.U1)] bool hibernate,
            [MarshalAs(UnmanagedType.U1)] bool forceCritical,
            [MarshalAs(UnmanagedType.U1)] bool disableWakeEvent);

        [DllImport("kernel32.dll")]
        public static extern ulong GetTickCount64();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("userenv.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, [MarshalAs(UnmanagedType.Bool)] bool bInherit);

        [DllImport("userenv.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int RegCreateKeyExW(
            IntPtr hKey,
            string lpSubKey,
            int Reserved,
            string lpClass,
            uint dwOptions,
            uint samDesired,
            IntPtr lpSecurityAttributes,
            out IntPtr phkResult,
            out uint lpdwDisposition);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegCreateKeyExW")]
        public static extern int RegCreateKeyExWithSecurityW(
            IntPtr hKey,
            string lpSubKey,
            int Reserved,
            string lpClass,
            uint dwOptions,
            uint samDesired,
            ref SECURITY_ATTRIBUTES lpSecurityAttributes,
            out IntPtr phkResult,
            out uint lpdwDisposition);

        public const uint REG_CREATED_NEW_KEY = 0x00000001;
        public const uint REG_OPENED_EXISTING_KEY = 0x00000002;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int RegSetValueExW(
            IntPtr hKey,
            string lpValueName,
            int Reserved,
            uint dwType,
            string lpData,
            uint cbData);

        [DllImport("advapi32.dll")]
        public static extern int RegCloseKey(IntPtr hKey);

        public const uint REG_SZ = 1U;
        public const uint KEY_WOW64_64KEY = 0x0100U;

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr RegisterDeviceNotificationW(IntPtr hRecipient, IntPtr NotificationFilter, uint Flags);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool UnregisterDeviceNotification(IntPtr Handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle Pipe, out uint ClientProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const uint FILE_LIST_DIRECTORY_ACCESS = 0x00000001;
        public const uint FILE_FLAG_BACKUP_SEMANTICS_ATTR = 0x02000000;

        public static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));
        public const uint REG_OPTION_VOLATILE = 0x00000001;
        public const uint KEY_READ_WRITE = 0x00020019 | 0x00020006;
        public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        public const uint DEVICE_NOTIFY_WINDOW_HANDLE = 0x00000000;
        public const uint DEVICE_NOTIFY_SERVICE_HANDLE = 0x00000001;
        public const uint DBT_DEVTYP_DEVICEINTERFACE = 0x00000005;
        public const uint DBT_DEVTYP_HANDLE = 0x00000006;
        public static readonly Guid GUID_DEVINTERFACE_DISK       = new Guid("53f56307-b6bf-11d0-94f2-00a0c91efb8b");
        public static readonly Guid GUID_DEVINTERFACE_VOLUME     = new Guid("53f5630d-b6bf-11d0-94f2-00a0c91efb8b");
        public static readonly Guid GUID_DEVINTERFACE_KEYBOARD   = new Guid("884b96c3-56ef-11d1-bc8c-00a0c91405dd");
        public static readonly Guid GUID_DEVINTERFACE_USB_DEVICE = new Guid("a5dcbf10-6530-11d2-901f-00c04fb951ed");

        public static uint TryGetVolumeSerialNumber(string rootPath)
        {
            if (string.IsNullOrWhiteSpace(rootPath)) return 0U;
            try
            {
                string r = rootPath.Trim();
                if (!r.EndsWith("\\", StringComparison.Ordinal)) r += "\\";
                uint vs, mc, fsf;
                if (GetVolumeInformationW(r, null, 0U, out vs, out mc, out fsf, null, 0U)) return vs;
            }
            catch { }
            return 0U;
        }

        // Configuration Manager PnP Notifications (works identically in Session 0 Service & Interactive Desktop without HWND)
        public const uint CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE = 0;
        public const uint CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE    = 1;
        public const uint CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL = 0;
        public const uint CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL = 1;
        public const uint CM_NOTIFY_ACTION_DEVICEQUERYREMOVE      = 2;
        public const uint CM_NOTIFY_ACTION_DEVICEQUERYREMOVEFAILED = 3;
        public const uint CM_NOTIFY_ACTION_DEVICEREMOVEPENDING    = 4;
        public const uint CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE   = 5;

        [StructLayout(LayoutKind.Sequential, Size = 416)]
        public struct CM_NOTIFY_FILTER_HANDLE
        {
            public uint cbSize;
            public uint Flags;
            public uint FilterType;
            public uint Reserved;
            public IntPtr hTarget;
        }

        [StructLayout(LayoutKind.Sequential, Size = 416)]
        public struct CM_NOTIFY_FILTER_INTERFACE
        {
            public uint cbSize;
            public uint Flags;
            public uint FilterType;
            public uint Reserved;
            public Guid ClassGuid;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        public delegate uint CM_NOTIFY_CALLBACK(IntPtr hNotify, IntPtr Context, uint Action, IntPtr EventData, uint EventDataSize);

        [DllImport("cfgmgr32.dll", SetLastError = false)]
        public static extern uint CM_Register_Notification(ref CM_NOTIFY_FILTER_HANDLE pFilter, IntPtr pContext, CM_NOTIFY_CALLBACK pCallback, out IntPtr pNotifyContext);

        [DllImport("cfgmgr32.dll", SetLastError = false)]
        public static extern uint CM_Register_Notification(ref CM_NOTIFY_FILTER_INTERFACE pFilter, IntPtr pContext, CM_NOTIFY_CALLBACK pCallback, out IntPtr pNotifyContext);

        [DllImport("cfgmgr32.dll", SetLastError = false)]
        public static extern uint CM_Unregister_Notification(IntPtr NotifyContext);

        // Hardened single-instance Named Pipe creation (FILE_FLAG_FIRST_PIPE_INSTANCE + PIPE_REJECT_REMOTE_CLIENTS)
        public const uint PIPE_ACCESS_INBOUND          = 0x00000001;
        public const uint PIPE_ACCESS_DUPLEX           = 0x00000003;
        public const uint FILE_FLAG_OVERLAPPED         = 0x40000000;
        public const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
        public const uint PIPE_TYPE_BYTE               = 0x00000000;
        public const uint PIPE_READMODE_BYTE           = 0x00000000;
        public const uint PIPE_WAIT                    = 0x00000000;
        public const uint PIPE_REJECT_REMOTE_CLIENTS   = 0x00000008;
        public const uint SDDL_REVISION_1              = 1;

        [StructLayout(LayoutKind.Sequential)]
        public struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bInheritHandle;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string StringSecurityDescriptor, uint StringSDRevision, out IntPtr SecurityDescriptor, out uint SecurityDescriptorSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern SafePipeHandle CreateNamedPipeW(
            string lpName, uint dwOpenMode, uint dwPipeMode, uint nMaxInstances,
            uint nOutBufferSize, uint nInBufferSize, uint nDefaultTimeOut, ref SECURITY_ATTRIBUTES lpSecurityAttributes);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CancelIoEx(SafeHandle hFile, IntPtr lpOverlapped);

        public static SafePipeHandle CreateHardenedInboundPipeHandle(string pipeName, string sddl)
        {
            return CreateHardenedInboundPipeHandle(pipeName, sddl, 4U, true);
        }

        public static SafePipeHandle CreateHardenedInboundPipeHandle(string pipeName, string sddl, uint maxInstances, bool firstInstance)
        {
            IntPtr sd = IntPtr.Zero;
            uint sdSize;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out sd, out sdSize) || sd == IntPtr.Zero)
            {
                return null;
            }
            try
            {
                SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
                sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
                sa.lpSecurityDescriptor = sd;
                sa.bInheritHandle = false;
                uint openMode = PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED;
                if (firstInstance) openMode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
                uint instCap = (maxInstances < 1U || maxInstances > 16U) ? 4U : maxInstances;
                SafePipeHandle h = CreateNamedPipeW(
                    @"\\.\pipe\" + pipeName,
                    openMode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    instCap,
                    64,
                    256,
                    0,
                    ref sa);
                if (h == null || h.IsInvalid)
                {
                    if (h != null) h.Dispose();
                    return null;
                }
                return h;
            }
            finally
            {
                if (sd != IntPtr.Zero) { try { LocalFree(sd); } catch { } }
            }
        }

        public static SafePipeHandle CreateHardenedDuplexPipeHandle(string pipeName, string sddl)
        {
            if (string.IsNullOrEmpty(pipeName) || string.IsNullOrEmpty(sddl)) return null;
            IntPtr sd = IntPtr.Zero;
            uint sdSize;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out sd, out sdSize) || sd == IntPtr.Zero)
            {
                return null;
            }
            try
            {
                SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
                sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
                sa.lpSecurityDescriptor = sd;
                sa.bInheritHandle = false;
                uint openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE;
                SafePipeHandle h = CreateNamedPipeW(
                    @"\\.\pipe\" + pipeName,
                    openMode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1U,
                    256,
                    2048,
                    0,
                    ref sa);
                if (h == null || h.IsInvalid)
                {
                    if (h != null) h.Dispose();
                    return null;
                }
                return h;
            }
            finally
            {
                if (sd != IntPtr.Zero) { try { LocalFree(sd); } catch { } }
            }
        }

        public static string TryGetSessionUserSidString(uint sessionId)
        {
            if (sessionId == 0 || sessionId == 0xFFFFFFFF) return string.Empty;
            IntPtr hUser = IntPtr.Zero;
            try
            {
                if (!WTSQueryUserToken(sessionId, out hUser) || hUser == IntPtr.Zero) return string.Empty;
                using (WindowsIdentity wi = new WindowsIdentity(hUser))
                {
                    if (wi != null && wi.User != null) return wi.User.Value ?? string.Empty;
                }
            }
            catch { }
            finally
            {
                if (hUser != IntPtr.Zero) { try { CloseHandle(hUser); } catch { } }
            }
            return string.Empty;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct DEV_BROADCAST_DEVICEINTERFACE
        {
            public int dbcc_size;
            public uint dbcc_devicetype;
            public uint dbcc_reserved;
            public Guid dbcc_classguid;
            public short dbcc_name;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct DEV_BROADCAST_HANDLE
        {
            public int dbch_size;
            public uint dbch_devicetype;
            public uint dbch_reserved;
            public IntPtr dbch_handle;
            public IntPtr dbch_hdevnotify;
            public Guid dbch_eventguid;
            public int dbch_nameoffset;
            public byte dbch_data;
        }

        public static bool TryGetProcessImagePathAndSession(uint pid, out string exePathOut, out uint sessionIdOut)
        {
            exePathOut = string.Empty;
            sessionIdOut = 0xFFFFFFFF;
            if (pid == 0) return false;
            if (!ProcessIdToSessionId(pid, out sessionIdOut)) return false;
            IntPtr hProc = IntPtr.Zero;
            try
            {
                hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (hProc == IntPtr.Zero) return false;
                StringBuilder sb = new StringBuilder(1024);
                uint sz = (uint)sb.Capacity;
                if (!QueryFullProcessImageNameW(hProc, 0, sb, ref sz) || sz == 0) return false;
                exePathOut = sb.ToString();
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hProc != IntPtr.Zero) { try { CloseHandle(hProc); } catch { } }
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WTSINFO
        {
            public int State;
            public int SessionId;
            public int IncomingBytes;
            public int OutgoingBytes;
            public int IncomingFrames;
            public int OutgoingFrames;
            public int IncomingCompressedBytes;
            public int OutgoingCompressedBytes;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string WinStationName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string Domain;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string UserName;
            public long ConnectTime;
            public long DisconnectTime;
            public long LastInputTime;
            public long LogonTime;
            public long CurrentTime;
        }

        public const int WTSSessionInfo = 24;

        public const int SM_CXSCREEN = 0;
        public const int SM_CYSCREEN = 1;
        public const int SM_CLEANBOOT = 67;
        public const int SM_XVIRTUALSCREEN = 76;
        public const int SM_YVIRTUALSCREEN = 77;
        public const int SM_CXVIRTUALSCREEN = 78;
        public const int SM_CYVIRTUALSCREEN = 79;

        public const uint SRCCOPY = 0x00CC0020;
        public const uint CAPTUREBLT = 0x40000000;
        public const uint DESKTOP_READOBJECTS = 0x0001;
        public const int UOI_NAME = 2;

        public const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
        public const uint TOKEN_DUPLICATE = 0x0002;
        public const uint TOKEN_QUERY = 0x0008;
        public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        public const uint TOKEN_ADJUST_SESSIONID = 0x0100;
        public const uint MAXIMUM_ALLOWED = 0x02000000;
        public const int TokenSessionIdClass = 12;
        public const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        public const uint CREATE_NO_WINDOW = 0x08000000;
        public const uint NORMAL_PRIORITY_CLASS = 0x00000020;
        public const int STARTF_USESHOWWINDOW = 0x00000001;
        public const int WTSActive = 0;

        [StructLayout(LayoutKind.Sequential)]
        public struct WTS_SESSION_INFO
        {
            public uint SessionId;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pWinStationName;
            public int State;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("gdi32.dll", SetLastError = true)]
        public static extern IntPtr CreateCompatibleDC(IntPtr hdc);

        [DllImport("gdi32.dll", SetLastError = true)]
        public static extern IntPtr CreateCompatibleBitmap(IntPtr hdc, int nWidth, int nHeight);

        [DllImport("gdi32.dll", SetLastError = true)]
        public static extern IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool BitBlt(
            IntPtr hdcDest, int nXDest, int nYDest, int nWidth, int nHeight,
            IntPtr hdcSrc, int nXSrc, int nYSrc, uint dwRop);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeleteObject(IntPtr hObject);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeleteDC(IntPtr hdc);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetUserObjectInformationW(
            IntPtr hObj, int nIndex, byte[] pvInfo, int nLength, out int lpnLengthNeeded);

        [DllImport("kernel32.dll")]
        public static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WTSEnumerateSessionsW(
            IntPtr hServer, int Reserved, int Version, out IntPtr ppSessionInfo, out int pCount);

        [DllImport("wtsapi32.dll")]
        public static extern void WTSFreeMemory(IntPtr pMemory);

        public const int WTSUserName = 5;
        public const int WTSConnectState = 8;
        public const uint WTS_CURRENT_SESSION = 0xFFFFFFFFU;

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WTSQuerySessionInformationW(
            IntPtr hServer, uint sessionId, int wtsInfoClass, out IntPtr ppBuffer, out int pBytesReturned);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WTSQueryUserToken(uint SessionId, out IntPtr phToken);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WTSDisconnectSession(IntPtr hServer, int sessionId, bool bWait);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WTSSendMessageW(
            IntPtr hServer,
            uint sessionId,
            string pTitle,
            int titleLength,
            string pMessage,
            int messageLength,
            uint style,
            int timeoutSeconds,
            out uint pResponse,
            [MarshalAs(UnmanagedType.Bool)] bool bWait);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DuplicateTokenEx(
            IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes,
            int ImpersonationLevel, int TokenType, out IntPtr phNewToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetTokenInformation(
            IntPtr TokenHandle, int TokenInformationClass, ref uint TokenInformation, int TokenInformationLength);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegLoadKeyW(IntPtr hKey, string lpSubKey, string lpFile);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegUnLoadKeyW(IntPtr hKey, string lpSubKey);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AdjustTokenPrivileges(
            IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState,
            int BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CreateProcessAsUserW(
            IntPtr hToken,
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    }
}
