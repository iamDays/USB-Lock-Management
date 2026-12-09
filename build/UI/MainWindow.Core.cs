// UI/MainWindow.Core.cs - MainWindow Core Fields, Lifecycle, Tray & Real-Time Guard Hooks & Master Shell
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using Ellipse = System.Windows.Shapes.Ellipse;

namespace Daysproject.USBLock
{
    internal sealed partial class MainWindow : Window
    {
        public const string UpgradeCloseEventNameLegacy = @"Global\DaysprojectUSBLockUpgradeClose";
        public static string ShowWindowEventName
        {
            get { return @"Global\DaysprojectUSBLockShowWin_" + BuildVersion.Short + "_" + NativeWin32.GetOrCreateAdminBootIpcToken(); }
        }
        public static string GuiSingleInstanceMutexName
        {
            get { return @"Global\DaysprojectUSBLockGuiSingleInstance_" + BuildVersion.Short + "_" + NativeWin32.GetOrCreateAdminBootIpcToken(); }
        }
        public static string UpgradeCloseEventName
        {
            get { return @"Global\DaysprojectUSBLockUpgradeClose_" + NativeWin32.GetOrCreateAdminBootIpcToken(); }
        }

        public static bool TrySignalUpgradeCloseAll()
        {
            bool legacy;
            return TrySignalUpgradeCloseAll(out legacy);
        }

        public static bool TrySignalUpgradeCloseAll(out bool signaledLegacy)
        {
            bool a = GuiPresenceBeacon.TrySignalEvent(UpgradeCloseEventName);
            signaledLegacy = GuiPresenceBeacon.TrySignalEvent(UpgradeCloseEventNameLegacy);
            return a || signaledLegacy;
        }

        public static void WaitForUpgradedGuiExit(bool signaledLegacy)
        {
            for (int uw = 0; uw < 25; uw++)
            {
                bool curActive = GuiPresenceBeacon.IsGuiActive();
                bool legacyActive = signaledLegacy && GuiPresenceBeacon.IsTrustedBeaconSignaled(UsbEngine.GuiActiveMutexNameLegacy);
                if (!curActive && !legacyActive) break;
                try { System.Threading.Thread.Sleep(100); } catch { break; }
            }
        }

        internal static bool HasConflictingCliModeFlags(bool selfTestGui, string screenshotDir, bool uninstallFlow, bool guardDaemon, string cliAction)
        {
            return HasConflictingCliModeFlags(selfTestGui, screenshotDir, uninstallFlow, guardDaemon, cliAction, false);
        }

        // V18-M13: Reject ALL mutually exclusive CLI execution mode pairs (not only those combined with -SelfTestGui/-ScreenshotTabs)
        internal static bool HasConflictingCliModeFlags(bool selfTestGui, string screenshotDir, bool uninstallFlow, bool guardDaemon, string cliAction, bool startInTray)
        {
            int modes = 0;
            if (selfTestGui) modes++;
            if (!string.IsNullOrEmpty(screenshotDir)) modes++;
            if (uninstallFlow) modes++;
            if (guardDaemon) modes++;
            if (!string.IsNullOrEmpty(cliAction)) modes++;
            if (startInTray) modes++;
            return modes > 1;
        }

        // V18-M12 / V21-M12: Deterministic adaptive window MinWidth/MinHeight computation (always clamped <= maxW/maxH so 1366x768@150% never overflows WorkArea!)
        internal static void ComputeAdaptiveWindowMinSize(double workAreaW, double workAreaH, out double minW, out double minH)
        {
            double maxW = workAreaW > 400 ? workAreaW - 40 : 1380;
            double maxH = workAreaH > 400 ? workAreaH - 40 : 720;
            minW = Math.Min(maxW, Math.Min(1040, Math.Max(760, maxW)));
            minH = Math.Min(maxH, Math.Min(610, Math.Max(480, maxH)));
        }

        // V18-M12 / V19-M10: Adaptive ScrollViewer — ViewportWidth already excludes Padding & scrollbar; sync on SizeChanged, ScrollChanged, and Loaded
        internal static ScrollViewer MakeAdaptivePageScrollViewer(FrameworkElement content, Thickness padding, double minContentWidth, Visibility initVis)
        {
            if (content != null) content.HorizontalAlignment = HorizontalAlignment.Left;
            ScrollViewer sv = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                Padding = padding,
                Visibility = initVis,
                Content = content
            };
            Action syncWidth = delegate
            {
                if (content == null) return;
                double vp = sv.ViewportWidth;
                if (vp <= 10.0) return;
                double innerAvail = Math.Floor(Math.Max(0.0, vp));
                double targetW = innerAvail < minContentWidth ? minContentWidth : innerAvail;
                if (double.IsNaN(content.Width) || Math.Abs(content.Width - targetW) > 0.5)
                {
                    content.Width = targetW;
                }
            };
            sv.SizeChanged += delegate { syncWidth(); };
            sv.Loaded += delegate { syncWidth(); };
            sv.ScrollChanged += delegate(object s, ScrollChangedEventArgs se)
            {
                if (Math.Abs(se.ViewportWidthChange) > 0.1 || (content != null && double.IsNaN(content.Width)))
                {
                    syncWidth();
                }
            };
            return sv;
        }

        private readonly UsbEngine _engine;
        private readonly bool _isSelfTest;
        private DashboardState _currentState;
        private bool _isBusy;
        private bool _allowFullExit;
        private bool _uninstalledDone;
        private bool _isPinDialogOpen;
        private int _bgTickCount;

        private EventWaitHandle _guiBeacon;
        private EventWaitHandle _guiSessionBeacon;
        private EventWaitHandle _guiBeaconLegacy;
        private EventWaitHandle _guiSessionBeaconLegacy;
        private HwndSource _wndHwndSource;
        private long _fleetRefreshGen;
        private int _autoUpdateLaunching;
        private volatile bool _startupHandoffDone = true;
        private bool _pendingUpgradeClose;
        private DesktopFleetCaptureResult _pendingCaptureResult;
        private DateTime _pendingCaptureUtc = DateTime.MinValue;
        private bool _securityHidePending;
        private int _securityHideGen;
        private bool _securityLocked;
        private EventWaitHandle _showWinSignal;
        private EventWaitHandle _upgradeCloseSignal;
        private SystemTrayManager _tray;
        private UsbFileAuditor _fileAuditor;
        private int _fileAuditRefreshScheduled;
        private BadUsbGuard _badUsbGuard;
        private DispatcherTimer _tickTimer;
        private DispatcherTimer _devDebounceTimer;
        private DispatcherTimer _noticeClearTimer;
        private readonly List<DispatcherTimer> _flashBadgeTimers = new List<DispatcherTimer>();
        private int _tgPollTickCounter;
        private bool _idleAutoLockedCurrentSpan;
        private IntPtr _wtsRegisteredHwnd = IntPtr.Zero;

        // Sidebar (12 workflow-grouped menus, aligned 56px top band)
        internal const int TabControl      = 0;
        internal const int TabWhitelist    = 1;
        internal const int TabAutomation   = 2;
        internal const int TabSystem       = 3;
        internal const int TabClients      = 4;
        internal const int TabStatus       = 5;
        internal const int TabLogs         = 6;
        internal const int TabNetwork      = 7;
        internal const int TabTelegram     = 8;
        internal const int TabPin          = 9;
        internal const int TabAbout        = 10;
        internal const int TabClientPolicy = 11;

        private readonly Border[] _navCards = new Border[12];
        private readonly Border[] _navActiveBars = new Border[12];
        private readonly System.Windows.Shapes.Path[] _navIconPaths = new System.Windows.Shapes.Path[12];
        private readonly TextBlock[] _navLabels = new TextBlock[12];
        private Border _badgeNavPending;
        private TextBlock _txtNavPending;

        // Aligned 56px Top Header
        private readonly UIElement[] _pages = new UIElement[12];

        // Tab 11: Kebijakan Klien (khusus mode Server — mendukung Default + kustomisasi per Grup)
        private int _cpSubViewIndex;
        private string _cpSelectedGroup = string.Empty;
        private Button _btnCpGroupScope;
        private Grid _cpTopBarGrid;
        private FrameworkElement _cpSegBar;
        private Border _cpGroupBanner;
        private TextBlock _txtCpGroupBanner;
        private Button _btnCpGroupAction;
        private Button _btnCpSubAccess; private Button _btnCpSubWl; private Button _btnCpSubSched; private Button _btnCpSubPower; private Button _btnCpSubMsg; private Button _btnCpSubSys; private Button _btnCpSubTools;
        private UIElement _viewCpAccess; private UIElement _viewCpWl; private UIElement _viewCpSched; private UIElement _viewCpPower; private UIElement _viewCpMsg; private UIElement _viewCpSys; private UIElement _viewCpTools;
        private Border _cpAccessSchedNote; private TextBlock _txtCpAccessModeBadge;
        private Border _cardCpDefFull; private Border _cardCpDefSafe; private Border _cardCpDefPrint;
        private Button _btnCpDefFull; private Button _btnCpDefSafe; private Button _btnCpDefPrint;
        private Button _btnCpStOpen; private Button _btnCpStRo; private Button _btnCpStLock;
        private Button _btnCpMtpOpen; private Button _btnCpMtpLock;
        private Button _btnCpTetOpen; private Button _btnCpTetLock;
        private Button _btnCpWifiOpen; private Button _btnCpWifiLock;
        private Button _btnCpCdOpen; private Button _btnCpCdLock;
        private Button _btnCpPortOpen; private Button _btnCpPortLock;
        private ListBox _lstCpConnectedUsb; private TextBlock _emptyCpConnectedUsb;
        private ListBox _lstCpWhitelist; private TextBlock _emptyCpWhitelist;
        private ListBox _lstCpBlacklist; private TextBlock _emptyCpBlacklist;
        private Button _btnCpShowConn; private Button _btnCpShowWl; private Button _btnCpShowBl; private TextBlock _txtCpWlBlSub;
        private int _cpDevFilter;

        private Button _btnCpSchedOff; private Button _btnCpSchedOn;
        private readonly Button[] _btnCpSchedDays = new Button[7];
        private readonly bool[] _cpSchedDaySelected = new bool[] { true, true, true, true, true, false, false };
        private TextBox _txtCpSchedStart; private TextBox _txtCpSchedEnd;
        private TextBlock _txtCpSchedTimeHint; private TextBlock _txtCpSchedSavedBadge;
        private FrameworkElement _pnlCpSchedFields;
        private Button _btnCpInOpen; private Button _btnCpInSafe; private Button _btnCpInRo; private Button _btnCpInFull;
        private Button _btnCpOutFull; private Button _btnCpOutSafe; private Button _btnCpOutRo; private Button _btnCpOutOpen;
        private bool _cpSchedEnabledDraft; private string _cpSchedInModeDraft = "Safe"; private string _cpSchedOutModeDraft = "Full";
        private bool _cpSchedDirtyByUser; private bool _suppressCpSchedTextEvents;
        private DispatcherTimer _cpSchedSaveTimer; private int _cpSchedSaveGen;
        private Button _btnCpIdleOff; private Button _btnCpIdleOn;
        private readonly Button[] _btnCpIdleMins = new Button[5];
        private Button _btnCpIdleFull; private Button _btnCpIdleSafe; private Button _btnCpIdleRo;
        private TextBlock _txtCpIdleSavedBadge; private FrameworkElement _pnlCpIdleControls;
        private bool _cpIdleEnabledDraft; private int _cpIdleMinutesDraft = 10; private string _cpIdleTargetModeDraft = "Full";
        private bool _cpIdleDirtyByUser;
        private DispatcherTimer _cpIdleSaveTimer; private int _cpIdleSaveGen;
        private Button _btnCpPwrOff; private Button _btnCpPwrOn;
        private readonly Button[] _btnCpPwrDays = new Button[7];
        private readonly bool[] _cpPwrDaySelected = new bool[] { true, true, true, true, true, false, false };
        private Button _btnCpPwrShutdown; private Button _btnCpPwrRestart; private Button _btnCpPwrSleep;
        private TextBox _txtCpPwrTime; private TextBlock _txtCpPwrTimeHint;
        private TextBox _txtCpPwrMsg; private TextBlock _txtCpPwrMsgPlaceholder;
        private readonly Button[] _btnCpPwrWarns = new Button[4];
        private TextBlock _txtCpPwrSavedBadge; private FrameworkElement _pnlCpPwrControls;
        private bool _cpPwrEnabledDraft; private string _cpPwrActionDraft = "Shutdown"; private int _cpPwrWarnSecsDraft = 60;
        private bool _cpPwrDirtyByUser; private bool _suppressCpPwrTextEvents;
        private DispatcherTimer _cpPwrSaveTimer; private int _cpPwrSaveGen;
        private Button _btnCpWakeOff; private Button _btnCpWakeOn;
        private readonly Button[] _btnCpWakeDays = new Button[7];
        private readonly bool[] _cpWakeDaySelected = new bool[] { true, true, true, true, true, false, false };
        private TextBox _txtCpWakeTime; private TextBlock _txtCpWakeTimeHint;
        private TextBlock _txtCpWakeSavedBadge; private FrameworkElement _pnlCpWakeControls;
        private bool _cpWakeEnabledDraft; private bool _cpWakeDirtyByUser; private bool _suppressCpWakeTextEvents;
        private DispatcherTimer _cpWakeSaveTimer; private int _cpWakeSaveGen;
        private Button _btnCpMsgOff; private Button _btnCpMsgOn;
        private readonly Button[] _btnCpMsgDays = new Button[7];
        private readonly bool[] _cpMsgDaySelected = new bool[] { true, true, true, true, true, false, false };
        private TextBox _txtCpMsgTime; private TextBlock _txtCpMsgTimeHint;
        private TextBox _txtCpMsgText; private TextBlock _txtCpMsgPlaceholder; private TextBlock _txtCpMsgCount;
        private TextBlock _txtCpMsgSavedBadge; private FrameworkElement _pnlCpMsgControls;
        private bool _cpMsgEnabledDraft; private bool _cpMsgDirtyByUser; private bool _suppressCpMsgTextEvents;
        private DispatcherTimer _cpMsgSaveTimer; private int _cpMsgSaveGen;
        private Button _btnCpAutoUpdOff; private Button _btnCpAutoUpdOn;
        private Button _btnCpTrayOff; private Button _btnCpTrayOn;
        private Button _btnCpUnplugOff; private Button _btnCpUnplugOn;
        private Button _btnCpMalwareOff; private Button _btnCpMalwareOn;
        private Button _btnCpBadUsbOff; private Button _btnCpBadUsbOn;
        private Button _btnCpAuditOff; private Button _btnCpAuditOn;
        private Button _btnCpShotOff; private Button _btnCpShotOn;
        private Button _btnCpCamOff; private Button _btnCpCamOn;
        private Button _btnCpBootOff; private Button _btnCpBootOn;
        private Button _btnCpSysRegOpen; private Button _btnCpSysRegLock;
        private Button _btnCpSysDevOpen; private Button _btnCpSysDevLock;
        private Button _btnCpSysTaskOpen; private Button _btnCpSysTaskLock;
        private Button _btnCpSysTermOpen; private Button _btnCpSysTermLock;
        private Button _btnCpSysDpOpen; private Button _btnCpSysDpLock;

        // Tab 4: Daftar Klien (khusus mode Server)
        private string _clientFilterMode = "ALL"; // ALL, ON, OFF, PND, REV
        private string _clientGroupFilter = string.Empty;
        private string _clientSelectedDeviceId = string.Empty;
        private int _clientAutoRefreshTick;
        private int _lastBalloonTargetTab = -1;
        private string _lastBalloonTargetDeviceId = string.Empty;
        private Grid _clientsTopBarGrid;
        private FrameworkElement _clientsFilterSeg;
        private WrapPanel _clientsRightTools;
        private Button _btnClientFilterAll;
        private Button _btnClientFilterOn;
        private Button _btnClientFilterOff;
        private Button _btnClientFilterPnd;
        private Button _btnClientFilterRev;
        private Button _btnClientGroupFilter;
        private TextBox _txtClientSearch;
        private Button _btnClientBulk;
        private ListBox _lstFleetClients;
        private TextBlock _emptyFleetClients;
        private bool _suppressClientSelChanged;
        private readonly HashSet<ContextMenu> _openClientMenus = new HashSet<ContextMenu>();
        private readonly HashSet<ContextMenu> _openDevMenus = new HashSet<ContextMenu>();
        private readonly HashSet<ContextMenu> _openUsbHistMenus = new HashSet<ContextMenu>();
        private readonly HashSet<ContextMenu> _openLogMenus = new HashSet<ContextMenu>();
        private readonly HashSet<ContextMenu> _openMiscMenus = new HashSet<ContextMenu>();
        private volatile bool _isClosingOrDisposed;
        private int _guardPassInFlight;
        private long _dashBgRefreshGen;
        private string _lastLocalDevListSig = string.Empty;
        private string _lastCpDevListSig = string.Empty;
        private string _lastStatusConnectedSig = string.Empty;
        private string _lastFleetClientsSig = string.Empty;
        private bool IsClientContextMenuOpen { get { return HasAnyOpenContextMenu(_openClientMenus); } }
        private bool IsDevContextMenuOpen { get { return HasAnyOpenContextMenu(_openDevMenus); } }
        private bool IsUsbHistContextMenuOpen { get { return HasAnyOpenContextMenu(_openUsbHistMenus); } }
        private bool IsLogContextMenuOpen { get { return HasAnyOpenContextMenu(_openLogMenus); } }
        private TextBlock _pageTitleText;
        private TextBlock _pageSubtitleText;
        private TextBlock _headerNoticeText;
        private Border _headerRoleBadge;
        private Ellipse _headerRoleDot;
        private TextBlock _headerRoleText;
        private Border _headerModeBadge;
        private Ellipse _headerModeDot;
        private TextBlock _headerModeText;
        private Button _btnRefreshTop;
        private StackPanel _navServerSection;
        private TextBlock _hdrProtSection;
        private int _activeTabIndex;

        // Tab 0: Kontrol Akses
        private Button _btnTimedPreset;
        private Border _cardPreFull;  private Button _btnPresetFull;
        private Border _cardPreSafe;  private Button _btnPresetSafe;
        private Border _cardPrePrint; private Button _btnPresetPrint;

        private Button _btnStOpen; private Button _btnStRo; private Button _btnStLock;
        private Button _btnMtpOpen; private Button _btnMtpLock;
        private Button _btnTetOpen; private Button _btnTetLock;
        private Button _btnWifiOpen; private Button _btnWifiLock;
        private Button _btnCdOpen; private Button _btnCdLock;
        private Button _btnPortOpen; private Button _btnPortLock;

        // Tab 1: Perangkat Terhubung (Whitelist, Blacklist & Kunci Admin)
        private Border _wlClientBannerIcon;
        private TextBlock _wlClientBannerText;
        private TextBlock _txtConnectedWlSub;
        private ListBox _lstConnectedWl;
        private TextBlock _emptyConnectedWl;
        private ListBox _lstWhitelist;
        private TextBlock _emptyWhitelist;
        private ListBox _lstBlacklist;
        private TextBlock _emptyBlacklist;
        private Button _btnShowConnTab;
        private Button _btnShowWlTab;
        private Button _btnShowBlTab;
        private Border _segLocalMkSwitch;
        private Button _btnLocalMkOff;
        private Button _btnLocalMkOn;
        private int _activeLocalDevSubTab;

        // Tab 2: Otomatisasi (Jadwal & Auto-Lock)

        private Button _btnAutoSubUsb; private Button _btnAutoSubPower; private Button _btnAutoSubMsg;
        private UIElement _viewAutoUsb; private UIElement _viewAutoPower; private UIElement _viewAutoMsg;
        private Button _btnSchedOff; private Button _btnSchedOn;
        private readonly Button[] _btnSchedDays = new Button[7];
        private readonly bool[] _schedDaySelected = new bool[] { true, true, true, true, true, false, false };
        private TextBox _txtSchedStart;
        private TextBox _txtSchedEnd;
        private TextBlock _txtSchedTimeHint;
        private TextBlock _txtSchedSavedBadge;
        private FrameworkElement _pnlSchedFields;
        private Button _btnInOpen; private Button _btnInSafe; private Button _btnInRo; private Button _btnInFull;
        private Button _btnOutFull; private Button _btnOutSafe; private Button _btnOutRo; private Button _btnOutOpen;
        private bool _schedEnabledDraft;
        private string _schedInModeDraft = "Safe";
        private string _schedOutModeDraft = "Full";
        private bool _schedDirtyByUser;
        private bool _suppressSchedTextEvents;
        private DispatcherTimer _schedSaveTimer;
        private int _schedSaveGen;

        private Button _btnIdleOff; private Button _btnIdleOn;
        private readonly Button[] _btnIdleMins = new Button[5];
        private readonly int[] _idleMinValues = new int[] { 0, 5, 10, 15, 30 };
        private Button _btnIdleFull; private Button _btnIdleSafe; private Button _btnIdleRo;
        private TextBlock _txtIdleSavedBadge;
        private FrameworkElement _pnlIdleControls;
        private bool _idleEnabledDraft;
        private int _idleMinutesDraft = 10;
        private string _idleTargetModeDraft = "Full";
        private bool _idleDirtyByUser;
        private DispatcherTimer _idleSaveTimer;
        private int _idleSaveGen;
        private Button _btnPwrOff; private Button _btnPwrOn;
        private readonly Button[] _btnPwrDays = new Button[7];
        private readonly bool[] _pwrDaySelected = new bool[] { true, true, true, true, true, false, false };
        private readonly int[] _pwrWarnValues = new int[] { 0, 30, 60, 300 };
        private Button _btnPwrShutdown; private Button _btnPwrRestart; private Button _btnPwrSleep;
        private TextBox _txtPwrTime; private TextBlock _txtPwrTimeHint;
        private TextBox _txtPwrMsg; private TextBlock _txtPwrMsgPlaceholder;
        private readonly Button[] _btnPwrWarns = new Button[4];
        private TextBlock _txtPwrSavedBadge; private FrameworkElement _pnlPwrControls;
        private bool _pwrEnabledDraft; private string _pwrActionDraft = "Shutdown"; private int _pwrWarnSecsDraft = 60;
        private bool _pwrDirtyByUser; private bool _suppressPwrTextEvents;
        private DispatcherTimer _pwrSaveTimer; private int _pwrSaveGen;
        private Button _btnLocalWakeOff; private Button _btnLocalWakeOn;
        private readonly Button[] _btnLocalWakeDays = new Button[7];
        private readonly bool[] _localWakeDaySelected = new bool[] { true, true, true, true, true, false, false };
        private TextBox _txtLocalWakeTime; private TextBlock _txtLocalWakeTimeHint;
        private TextBlock _txtLocalWakeSavedBadge; private FrameworkElement _pnlLocalWakeControls;
        private bool _localWakeEnabledDraft; private bool _localWakeDirtyByUser; private bool _suppressLocalWakeTextEvents;
        private DispatcherTimer _localWakeSaveTimer; private int _localWakeSaveGen;
        private Button _btnMsgOff; private Button _btnMsgOn;
        private readonly Button[] _btnMsgDays = new Button[7];
        private readonly bool[] _msgDaySelected = new bool[] { true, true, true, true, true, false, false };
        private TextBox _txtMsgTime; private TextBlock _txtMsgTimeHint;
        private TextBox _txtMsgText; private TextBlock _txtMsgPlaceholder; private TextBlock _txtMsgCount;
        private TextBlock _txtMsgSavedBadge; private FrameworkElement _pnlMsgControls;
        private bool _msgEnabledDraft; private bool _msgDirtyByUser; private bool _suppressMsgTextEvents;
        private DispatcherTimer _msgSaveTimer; private int _msgSaveGen;
        private readonly object _autoSaveBgLock = new object();

        // Tab 3: Kunci Sistem (2 sub-views: Proteksi & Aplikasi | Kunci Alat Windows)
        private Button _btnSysSubGuard;
        private Button _btnSysSubTools;
        private UIElement _viewSysGuard;
        private UIElement _viewSysTools;
        private Border _pillSysInstall; private TextBlock _txtSysInstallPill;
        private Button _btnSysInstall;  private Button _btnSysUninstall;
        private Button _btnGuardOff;   private Button _btnGuardOn;
        private Button _btnTrayOff;    private Button _btnTrayOn;
        private Button _btnMalwareOff; private Button _btnMalwareOn;
        private Button _btnBadUsbOff;  private Button _btnBadUsbOn;
        private Border _pillUnplugCount; private TextBlock _txtUnplugPill;
        private Button _btnUnplugOff;  private Button _btnUnplugOn;
        private Button _btnSysRegOpen;  private Button _btnSysRegLock;
        private Button _btnSysDevOpen;  private Button _btnSysDevLock;
        private Button _btnSysTaskOpen; private Button _btnSysTaskLock;
        private Button _btnSysTermOpen; private Button _btnSysTermLock;
        private Button _btnSysDpOpen;   private Button _btnSysDpLock;

        // Tab 4: Status & Port
        private StackPanel _pnlConnected;
        private StackPanel _pnlPorts;
        private StackPanel _pnlDriversLeft;
        private StackPanel _pnlDriversRight;
        private TextBlock _txtConnectedCount;
        private TextBlock _txtPortsCount;
        private TextBlock _txtDriversCount;

        // Tab 5: Bot Telegram, Tab 6: Jaringan LAN, Tab 7: PIN & Cadangan
        private Button _btnLocalPinOff; private Button _btnLocalPinOn;
        private bool _localPinActivatingDraft;
        private PasswordBox _pwdOld;
        private FrameworkElement _localPinOldHost; private ColumnDefinition _colLocalPinOld; private ColumnDefinition _colLocalPinOldGap;
        private PasswordBox _pwdNew1;
        private PasswordBox _pwdNew2;
        private TextBlock _txtPinMatchHint;
        private Button _btnSavePin;
        private UIElement _rowServerTempPin;
        private TextBox _txtServerTempPin;
        private TextBlock _txtServerTempPinHint;
        private TextBlock _txtLocalPinSubtitle;
        private TextBlock _txtGlobalMkSubtitle;
        private Border _pnlGlobalMkBody;
        private bool _globalMkActivatingDraft;
        private ListBox _lstGlobalMkCandidates;
        private TextBlock _emptyGlobalMkCandidates;
        private TextBlock _txtBackupRoleNote;
        private int _lastShownTempPinSlot = -1;
        private readonly List<UIElement> _clientManagedBanners = new List<UIElement>();
        private readonly List<UIElement> _clientReadOnlyTargets = new List<UIElement>();
        private UIElement _pinEditFieldsContainer;

        private Button _btnNotifyOff; private Button _btnNotifyOn;
        private Button _btnShotOff;   private Button _btnShotOn;
        private Button _btnCamOff;    private Button _btnCamOn;
        private Button _btnBootOff;   private Button _btnBootOn;
        private Button _btnTgBotOff;  private Button _btnTgBotOn;
        private Button _btnOfflineAlertOff; private Button _btnOfflineAlertOn;
        private Button _btnRoleStandalone; private Button _btnRoleCoordinator; private Button _btnRoleAgent;
        private Border _badgeBotStatus; private Ellipse _dotBotStatus; private TextBlock _txtBotStatus;
        private Border _badgeFleetStatus; private Ellipse _dotFleetStatus; private TextBlock _txtFleetStatus;
        private PasswordBox _pwdTgToken;
        private TextBox _txtTgToken;
        private Button _btnToggleTgToken;
        private bool _tgTokenVisible;
        private TextBox _txtTgChatId;
        private TextBox _txtTgAdminIds;
        private TextBox _txtWebhookUrl;
        private TextBox _txtPcGroup;
        private TextBox _txtPcAlias;
        private TextBox _txtHubPort;
        private TextBox _txtHubLanAddr;
        private TextBox _txtHubKeyReadonly;
        private TextBox _txtAgentHubUrl;
        private PasswordBox _pwdAgentFleetKey;
        private TextBox _txtAgentFleetKey;
        private Button _btnToggleAgentKey;
        private bool _agentKeyVisible;
        private Button _btnExportCfg;
        private UIElement _pnlAuditFileControls;
        private Button _btnClearLog;
        private Button _btnClearHist;
        private TextBlock _txtAgentStatusDetail;
        private UIElement _rowOfflineAlert;
        private UIElement _rowWebhook;
        private UIElement _gridTgCmdServer;
        private UIElement _gridTgCmdStandalone;
        private TextBlock _txtTgCmdSubtitle;
        private TextBlock _txtTgFooterRoleHint;
        private TextBlock _txtTgSavedBadge;
        private DispatcherTimer _tgAutoSaveTimer;
        private DispatcherTimer _autoUpdateRetryTimer;
        private int _tgAutoSaveGen;
        private bool _tgAutoSavePending;
        private bool _tgExplicitSaveInFlight;
        private bool _tgTextDirtyByUser;
        private bool _netTextDirtyByUser;
        private UIElement _cardFleetCoord;
        private UIElement _cardFleetAgent;
        private UIElement _cardFleetStandalone;
        private Button _btnExportAgentCfg;
        private Button _btnRequestEnrollStand;
        private Button _btnRequestEnrollAgent;
        private Button _btnSaveCoord;
        private Button _btnSaveAgent;
        private Button _btnSaveStand;
        private TextBlock _txtRolePendingCoord;
        private TextBlock _txtRolePendingAgent;
        private TextBlock _txtRolePendingStand;
        private string _fleetRoleDraft = "Standalone";
        private bool _notifyEnabledDraft;
        private bool _shotOnViolationDraft = true;
        private bool _webcamOnViolationDraft = false;
        private bool _bootNotifyDraft = false;
        private bool _tgRemoteDraft = true;
        private bool _offlineAlertDraft = true;
        private bool _notifyDirtyByUser;
        private bool _suppressNotifyEvents;

        // Tab 6: Log Aktivitas, Riwayat Forensik USB & Manajer Karantina
        private int _logSubViewIndex;
        private Button _btnSubLogs; private Button _btnSubHistory; private Button _btnSubQuarantine;
        private TextBlock _txtLogSubCount;
        private UIElement _pnlLogSearchWrap;
        private StackPanel _pnlToolsLogs;
        private StackPanel _pnlToolsHistory;
        private StackPanel _pnlToolsQuarantine;
        private UIElement _viewLogsHost;
        private UIElement _viewHistoryHost;
        private UIElement _viewQuarantineHost;
        private Button _btnAuditOff; private Button _btnAuditOn;
        private TextBox _txtLogFilter;
        private ListBox _lstLogs;
        private ListBox _lstUsbHistory;
        private TextBlock _emptyUsbHistory;
        private Button _btnHistBlacklist;
        private ListBox _lstQuarantine;
        private TextBlock _emptyQuarantine;
        private Button _btnQuarRestore;
        private Button _btnQuarDelete;
        private Button _btnQuarClearAll;
        private string _lastLogsSig = string.Empty;
        private int _lastFilteredLogCount;
        private string _lastUsbHistSig = string.Empty;
        private string _lastQuarSig = string.Empty;

        public MainWindow(UsbEngine engine, DashboardState initialData, bool isSelfTest)
        {
            _engine = engine;
            _isSelfTest = isSelfTest;
            _currentState = initialData;

            Title = initialData.AppTitle;
            double maxW = SystemParameters.WorkArea.Width > 400 ? SystemParameters.WorkArea.Width - 40 : 1380;
            double maxH = SystemParameters.WorkArea.Height > 400 ? SystemParameters.WorkArea.Height - 40 : 720;
            Width = Math.Min(1380, maxW);
            Height = Math.Min(720, maxH);
            // V17-L6 / V18-M12: Clamp MinWidth/MinHeight against WorkArea so 1366x768 125% DPI / 1080p 175% DPI never clip behind taskbar
            double calcMinW, calcMinH;
            ComputeAdaptiveWindowMinSize(SystemParameters.WorkArea.Width, SystemParameters.WorkArea.Height, out calcMinW, out calcMinH);
            MinWidth = calcMinW;
            MinHeight = calcMinH;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = UiTheme.BgMain;
            FontFamily = UiTheme.AppFont;
            Icon = UiTheme.LoadExeIcon();
            UiTheme.AttachWindowChrome(this);

            _noticeClearTimer = new DispatcherTimer();
            _noticeClearTimer.Interval = TimeSpan.FromSeconds(3.0);
            _noticeClearTimer.Tick += delegate
            {
                _noticeClearTimer.Stop();
                if (!_isBusy && _headerNoticeText != null) _headerNoticeText.Text = string.Empty;
            };

            BuildLayout();
            BindDashboardState(initialData);
            SwitchTab(ResolveInitialTabForRole(initialData != null ? initialData.FleetRole : "Standalone"));

            PreviewKeyDown += OnWindowPreviewKeyDown;

            if (!_isSelfTest)
            {
                InitializeTrayAndMonitors(initialData);
            }
        }

        private void OnWindowPreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.F5)
            {
                e.Handled = true;
                RunAsync("Memperbarui...", delegate { }, "Diperbarui");
                return;
            }
            if ((Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
            {
                if (e.Key == Key.F)
                {
                    if (_activeTabIndex == TabClients && _txtClientSearch != null)
                    {
                        _txtClientSearch.Focus();
                        _txtClientSearch.SelectAll();
                        e.Handled = true;
                        return;
                    }
                    if (_activeTabIndex == TabLogs && _txtLogFilter != null)
                    {
                        if (_logSubViewIndex != 0) SwitchLogSubView(0);
                        _txtLogFilter.Focus();
                        _txtLogFilter.SelectAll();
                        e.Handled = true;
                        return;
                    }
                }
                if (e.Key == Key.D1) { SwitchTab(0); e.Handled = true; }
                else if (e.Key == Key.D2) { SwitchTab(1); e.Handled = true; }
                else if (e.Key == Key.D3) { SwitchTab(2); e.Handled = true; }
                else if (e.Key == Key.D4) { SwitchTab(3); e.Handled = true; }
                else if (e.Key == Key.D5) { SwitchTab(4); e.Handled = true; }
                else if (e.Key == Key.D6) { SwitchTab(5); e.Handled = true; }
                else if (e.Key == Key.D7) { SwitchTab(6); e.Handled = true; }
                else if (e.Key == Key.D8) { SwitchTab(7); e.Handled = true; }
                else if (e.Key == Key.D9) { SwitchTab(8); e.Handled = true; }
                else if (e.Key == Key.D0) { SwitchTab(9); e.Handled = true; }
            }
        }

        public void SwitchTabForTest(int idx)
        {
            SwitchTab(idx);
        }

        public void SwitchSysSubTabForTest(int subIdx)
        {
            SwitchSysSubView(subIdx);
        }

        public void SwitchLogSubViewForTest(int subIdx)
        {
            SwitchLogSubView(subIdx);
        }

        public void SwitchWhitelistSubTabForTest(bool showBlacklist)
        {
            SwitchWhitelistBlacklistSubTab(showBlacklist);
        }

        public static int ResolveInitialTabForRole(string fleetRole)
        {
            return UsbEngine.NormalizeFleetRole(fleetRole) == "Coordinator" ? TabClients : TabControl;
        }

        public int GetActiveTabIndexForTest()
        {
            return _activeTabIndex;
        }

        public string GetHeaderRoleTextForTest()
        {
            return _headerRoleText != null ? (_headerRoleText.Text ?? string.Empty) : string.Empty;
        }

        public bool IsPolicyWriteLockedForClientForTest()
        {
            return _pinEditFieldsContainer != null && !_pinEditFieldsContainer.IsEnabled;
        }

        internal static string FormatBotStatusBadgeTextForTest(DashboardState s, out string severityOut, out string tooltipOut)
        {
            severityOut = "Dim";
            tooltipOut = string.Empty;
            if (s == null) return "Bot Belum Diatur";
            if (s.FleetRole == "Agent")
            {
                severityOut = s.FleetAgentConnected ? "Green" : "Amber";
                return s.FleetAgentConnected ? "Via Server LAN" : "Klien (Server Offline)";
            }
            bool hasTgDest = !string.IsNullOrEmpty(s.TelegramChatId) || !string.IsNullOrEmpty(UsbEngine.NormalizeTelegramAdminIds(s.TelegramAdminIds));
            if (string.IsNullOrEmpty(s.TelegramBotToken) || !hasTgDest)
            {
                severityOut = "Dim";
                tooltipOut = "Tempel Token Bot dan isi Chat ID atau ID Admin Bot untuk menghubungkan Telegram.";
                return "Bot Belum Diatur";
            }
            string handle = !string.IsNullOrEmpty(s.TelegramBotUsername) ? ("@" + s.TelegramBotUsername) : "Bot Terpasang";
            if (!s.TelegramRemoteEnabled)
            {
                severityOut = s.NotifyEnabled ? "Amber" : "Dim";
                tooltipOut = s.NotifyEnabled
                    ? "Kendali perintah Telegram dimatikan; notifikasi keluar tetap aktif."
                    : "Bot Telegram tidak aktif.";
                return handle + (s.NotifyEnabled ? " · Remote Mati" : " · Bot Mati");
            }
            if (s.TelegramPollHealthy)
            {
                if (!s.NotifyEnabled)
                {
                    severityOut = "Amber";
                    tooltipOut = "Kendali bot aktif, tetapi notifikasi pelanggaran sedang mati.";
                    return handle + " · Remote · Notif Mati";
                }
                severityOut = "Green";
                string pollPart = !string.IsNullOrEmpty(s.TelegramLastPollTime) ? ("Aktif · " + s.TelegramLastPollTime) : "Aktif";
                tooltipOut = "Bot Telegram terhubung dan siap menerima perintah.";
                return handle + " · " + pollPart;
            }
            if (s.TelegramLastPollStatusCode == 401 || s.TelegramLastPollStatusCode == 404)
            {
                severityOut = "Red";
                tooltipOut = "Token Bot ditolak Telegram (HTTP " + s.TelegramLastPollStatusCode + "). Periksa token dari @BotFather.";
                return handle + " · Token Tidak Valid (" + s.TelegramLastPollStatusCode + ")";
            }
            if (s.TelegramLastPollStatusCode == 409 || s.TelegramConflictActive)
            {
                severityOut = "Amber";
                tooltipOut = "Token Bot sedang dipakai bersamaan oleh proses/PC lain (HTTP 409).";
                return handle + " · Konflik Bot Ganda (409)";
            }
            if (s.TelegramLastPollStatusCode == 429)
            {
                severityOut = "Amber";
                tooltipOut = "Batas permintaan Telegram tercapai (HTTP 429). Bot lanjut otomatis setelah jeda.";
                return handle + " · Rate Limit (429)";
            }
            if (!string.IsNullOrEmpty(s.TelegramLastPollError))
            {
                severityOut = "Amber";
                tooltipOut = "Gagal menghubungi Telegram: " + s.TelegramLastPollError;
                return handle + " · Offline / Gagal Koneksi";
            }
            severityOut = "Amber";
            tooltipOut = "Menunggu sinkronisasi awal dengan API Telegram.";
            return handle + " · Siaga";
        }

        private void RefreshBotStatusBadge(DashboardState s)
        {
            if (s == null || _badgeBotStatus == null || _dotBotStatus == null || _txtBotStatus == null) return;
            _badgeBotStatus.Background = UiTheme.BgCardAlt;
            _badgeBotStatus.BorderBrush = UiTheme.BorderCard;
            string sev, tip;
            string label = FormatBotStatusBadgeTextForTest(s, out sev, out tip);
            _txtBotStatus.Text = label;
            _badgeBotStatus.ToolTip = string.IsNullOrEmpty(tip) ? null : tip;
            _txtBotStatus.InvalidateMeasure();
            _badgeBotStatus.InvalidateMeasure();
            if (sev == "Green") { _dotBotStatus.Fill = UiTheme.GreenFg; _txtBotStatus.Foreground = UiTheme.TextBody; }
            else if (sev == "Red") { _dotBotStatus.Fill = UiTheme.RedFg; _txtBotStatus.Foreground = UiTheme.RedFg; }
            else if (sev == "Amber") { _dotBotStatus.Fill = UiTheme.AmberFg; _txtBotStatus.Foreground = UiTheme.TextBody; }
            else { _dotBotStatus.Fill = UiTheme.TextDim; _txtBotStatus.Foreground = UiTheme.TextDim; }
        }

        public void SwitchFleetRoleForTest(string role)
        {
            string norm = UsbEngine.NormalizeFleetRole(role);
            _fleetRoleDraft = norm;
            if (_currentState != null)
            {
                _currentState.FleetRole = norm;
                BindDashboardState(_currentState);
            }
            RefreshNotifySegment();
            SyncRoleScopedUi(norm);
            UpdateHeaderRoleBadge();
            RefreshFleetClientsList();
        }

        public bool IsClientsTabVisibleForTest()
        {
            return _navCards != null && _navCards.Length > TabClients && _navCards[TabClients] != null &&
                   _navCards[TabClients].Visibility == Visibility.Visible;
        }

        public bool IsClientPolicyTabVisibleForTest()
        {
            return _navCards != null && _navCards.Length > TabClientPolicy && _navCards[TabClientPolicy] != null &&
                   _navCards[TabClientPolicy].Visibility == Visibility.Visible;
        }

        public string GetProtectionSectionHeaderForTest()
        {
            return _hdrProtSection != null ? (_hdrProtSection.Text ?? string.Empty) : string.Empty;
        }

        public void SwitchClientPolicySubTabForTest(int subIdx)
        {
            SwitchClientPolicySubView(subIdx);
        }

        public void SelectClientPolicyGroupForTest(string groupName)
        {
            SelectClientPolicyGroupUi(groupName ?? string.Empty);
        }

        public void SwitchAutoSubTabForTest(int subIdx)
        {
            SwitchAutomationSubView(subIdx);
        }

        public int GetClientPolicySubTabForTest()
        {
            return _cpSubViewIndex;
        }

        public bool AreAllClientSystemPoliciesLockedForTest()
        {
            return _pnlAuditFileControls != null && !_pnlAuditFileControls.IsEnabled &&
                   _btnTrayOff != null && !_btnTrayOff.IsEnabled &&
                   _btnUnplugOff != null && !_btnUnplugOff.IsEnabled &&
                   _btnGuardOff != null && !_btnGuardOff.IsEnabled &&
                   _btnGuardOn != null && !_btnGuardOn.IsEnabled &&
                   _btnClearLog != null && !_btnClearLog.IsEnabled &&
                   _btnClearHist != null && !_btnClearHist.IsEnabled &&
                   _btnExportCfg != null && !_btnExportCfg.IsEnabled &&
                   _btnQuarRestore != null && !_btnQuarRestore.IsEnabled &&
                   _btnQuarDelete != null && !_btnQuarDelete.IsEnabled &&
                   _btnQuarClearAll != null && !_btnQuarClearAll.IsEnabled;
        }

        public bool AreAllClientSystemPoliciesUnlockedForTest()
        {
            return _pnlAuditFileControls != null && _pnlAuditFileControls.IsEnabled &&
                   _btnTrayOff != null && _btnTrayOff.IsEnabled &&
                   _btnUnplugOff != null && _btnUnplugOff.IsEnabled &&
                   _btnGuardOff != null && _btnGuardOff.IsEnabled &&
                   _btnGuardOn != null && _btnGuardOn.IsEnabled &&
                   _btnClearLog != null && _btnClearLog.IsEnabled &&
                   _btnClearHist != null && _btnClearHist.IsEnabled &&
                   _btnExportCfg != null && _btnExportCfg.IsEnabled &&
                   _pinEditFieldsContainer != null && _pinEditFieldsContainer.IsEnabled;
        }

        public void SimulateServerUpdateAvailableForTest(string serverVersion)
        {
            if (_currentState == null) return;
            _currentState.FleetServerVersion = serverVersion ?? string.Empty;
            _currentState.FleetAgentConnected = !string.IsNullOrEmpty(serverVersion);
            _currentState.EnrollmentStatus = !string.IsNullOrEmpty(serverVersion) ? "Approved" : _currentState.EnrollmentStatus;
            _currentState.ServerUpdateAvailable = (_currentState.FleetRole == "Agent") &&
                                                  FleetCrypto.IsNewerVersion(serverVersion, BuildVersion.Short);
            BindDashboardState(_currentState);
        }

        public string GetInstallButtonTextForTest()
        {
            return _btnSysInstall != null && _btnSysInstall.Content != null ? _btnSysInstall.Content.ToString() : string.Empty;
        }

        public void SelectFleetClientForTest(string deviceId)
        {
            _clientSelectedDeviceId = deviceId ?? string.Empty;
            RefreshFleetClientsList();
        }

        public string GetPageSubtitleForTest()
        {
            return _pageSubtitleText != null ? (_pageSubtitleText.Text ?? string.Empty) : string.Empty;
        }

        private bool IsClientRoleActive()
        {
            return _currentState != null && UsbEngine.NormalizeFleetRole(_currentState.FleetRole) == "Agent";
        }

        internal bool CanMutateLocalDevicesInCurrentRole()
        {
            if (!IsClientRoleActive()) return true;
            return _currentState != null && _currentState.PinEnabled && _currentState.HasPinHash;
        }

        internal string GetWlClientBannerTextForTest()
        {
            return _wlClientBannerText != null ? (_wlClientBannerText.Text ?? string.Empty) : string.Empty;
        }

        private void SyncRoleScopedUi(string savedRole)
        {
            string norm = UsbEngine.NormalizeFleetRole(savedRole);
            bool isClientRole = (norm == "Agent");
            bool isServerRole = (norm == "Coordinator");

            Visibility cliVis = isClientRole ? Visibility.Visible : Visibility.Collapsed;
            for (int i = 0; i < _clientManagedBanners.Count; i++)
            {
                if (_clientManagedBanners[i] != null) _clientManagedBanners[i].Visibility = cliVis;
            }

            // Lock synced policy controls in Klien mode so UI matches actual Server-enforced behavior
            for (int i = 0; i < _clientReadOnlyTargets.Count; i++)
            {
                UIElement el = _clientReadOnlyTargets[i];
                if (el == null) continue;
                el.IsEnabled = !isClientRole;
                el.Opacity = isClientRole ? 0.58 : 1.0;
            }

            if (!isClientRole && _pinEditFieldsContainer != null && _currentState != null)
            {
                bool pinVisualOn = _currentState.PinEnabled || _localPinActivatingDraft;
                _pinEditFieldsContainer.Opacity = pinVisualOn ? 1.0 : 0.65;
            }

            if (_rowServerTempPin != null)
            {
                bool showTempPin = !isClientRole &&
                                   _currentState != null && _currentState.PinEnabled &&
                                   !string.IsNullOrEmpty(_currentState.ServerTempPin);
                _rowServerTempPin.Visibility = showTempPin ? Visibility.Visible : Visibility.Collapsed;
            }

            if (_txtLocalPinSubtitle != null)
            {
                if (isServerRole)
                    _txtLocalPinSubtitle.Text = "Berlaku untuk PC Server dan semua PC Klien di jaringan LAN.";
                else if (isClientRole)
                    _txtLocalPinSubtitle.Text = "Dikelola oleh PC Server.";
                else
                    _txtLocalPinSubtitle.Text = "Kunci akses pengaturan di PC ini.";
            }

            if (_txtGlobalMkSubtitle != null)
            {
                if (isServerRole)
                    _txtGlobalMkSubtitle.Text = "Buka USB & lewati PIN di PC Server dan semua klien saat menancap · klik kanan untuk tambah/hapus.";
                else if (isClientRole)
                    _txtGlobalMkSubtitle.Text = "Dikelola oleh PC Server.";
                else
                    _txtGlobalMkSubtitle.Text = "Buka USB & lewati PIN saat menancap · klik kanan untuk tambah atau hapus.";
            }

            if (_txtBackupRoleNote != null)
            {
                if (isServerRole)
                {
                    _txtBackupRoleNote.Text = "Cadangan pengaturan PC Server & kebijakan klien terenkripsi AES-256.";
                }
                else if (isClientRole)
                {
                    _txtBackupRoleNote.Text = "Impor file .usblock untuk konfigurasi baru.";
                }
                else
                {
                    _txtBackupRoleNote.Text = "Ekspor atau impor konfigurasi terenkripsi AES-256.";
                }
            }

            bool canEditLocalDev = !isClientRole || (_currentState != null && _currentState.PinEnabled && _currentState.HasPinHash);
            if (_wlClientBannerText != null)
            {
                _wlClientBannerText.Text = canEditLocalDev
                    ? "Mode Klien · Klik kanan perangkat untuk atur Whitelist/Blacklist lokal (tidak tertimpa sinkronisasi Server). Entri Server hanya bisa dilihat."
                    : "Mode Klien · Aktifkan PIN Pengaman di PC Server untuk mengelola Whitelist/Blacklist lokal di PC ini.";
            }
            if (_wlClientBannerIcon != null)
            {
                _wlClientBannerIcon.Child = canEditLocalDev
                    ? UiIcons.Make(UiIcons.ShieldCheck, 13.5, UiTheme.GreenFg, 1.9)
                    : UiIcons.Make(UiIcons.Lock, 13.5, UiTheme.AmberFg, 1.9);
            }

            if (_btnHistBlacklist != null)
            {
                if (!canEditLocalDev)
                {
                    _btnHistBlacklist.IsEnabled = false;
                    _btnHistBlacklist.ToolTip = "Aktifkan PIN Pengaman di PC Server untuk memblokir perangkat lokal di PC Klien";
                }
                else
                {
                    _btnHistBlacklist.ToolTip = isClientRole
                        ? "Blokir permanen perangkat terpilih lokal di PC ini meski sudah dicabut"
                        : "Blokir permanen perangkat terpilih dari riwayat meskipun sudah dicabut";
                    _btnHistBlacklist.IsEnabled = (_lstUsbHistory != null && _lstUsbHistory.SelectedItem != null);
                }
            }

            if (_navServerSection != null) _navServerSection.Visibility = isServerRole ? Visibility.Visible : Visibility.Collapsed;
            if (_hdrProtSection != null)
            {
                _hdrProtSection.Text = isServerRole ? "PC SERVER (LOKAL)" : "PROTEKSI";
                _hdrProtSection.Margin = isServerRole ? new Thickness(11, 13, 10, 5) : new Thickness(11, 2, 10, 5);
            }
            if (_navCards != null && _navCards.Length > TabClients && _navCards[TabClients] != null)
            {
                _navCards[TabClients].Visibility = isServerRole ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_navCards != null && _navCards.Length > TabClientPolicy && _navCards[TabClientPolicy] != null)
            {
                _navCards[TabClientPolicy].Visibility = isServerRole ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_navCards != null && _navCards.Length > TabTelegram && _navCards[TabTelegram] != null)
            {
                _navCards[TabTelegram].Visibility = isClientRole ? Visibility.Collapsed : Visibility.Visible;
            }
            if (!isServerRole && _pages != null && _pages.Length > TabClients && _pages[TabClients] != null && _pages[TabClients].Visibility == Visibility.Visible) SwitchTab(TabControl);
            if (!isServerRole && _pages != null && _pages.Length > TabClientPolicy && _pages[TabClientPolicy] != null && _pages[TabClientPolicy].Visibility == Visibility.Visible) SwitchTab(TabControl);
            if (isClientRole && _pages != null && _pages.Length > TabTelegram && _pages[TabTelegram] != null && _pages[TabTelegram].Visibility == Visibility.Visible) SwitchTab(TabNetwork);

            SwitchConnectedDeviceSubTab(_activeLocalDevSubTab);
            UpdateQuarantineButtonStates();
            RefreshScheduleDraftControls();
            RefreshIdleLockDraftControls();
            RefreshPowerScheduleDraftControls();
            RefreshLocalWakeScheduleDraftControls();
            RefreshMsgScheduleDraftControls();
        }

        private static bool IsNodePendingApproval(FleetNodeRecord n)
        {
            if (n == null || string.Equals(n.Status, "Revoked", StringComparison.OrdinalIgnoreCase)) return false;
            if (string.Equals(n.Status, "Pending", StringComparison.OrdinalIgnoreCase)) return true;
            return !n.IsCoordinatorSelf && !string.IsNullOrEmpty(n.PendingHardwareHash);
        }

        private void UpdateHeaderRoleBadge()
        {
            if (_headerRoleBadge == null || _headerRoleDot == null || _headerRoleText == null) return;
            if (_headerRoleBadge.Background == null) _headerRoleBadge.Background = UiTheme.BgCardAlt;
            if (_headerRoleBadge.BorderBrush == null) _headerRoleBadge.BorderBrush = UiTheme.BorderCard;
            string role = _currentState != null ? UsbEngine.NormalizeFleetRole(_currentState.FleetRole) : "Standalone";
            if (role == "Coordinator")
            {
                int onC = 0, totC = 0, pndC = 0;
                if (_currentState != null && _currentState.FleetNodes != null && _currentState.FleetNodes.Count > 0)
                {
                    long nowU = FleetCrypto.NowUnix();
                    for (int i = 0; i < _currentState.FleetNodes.Count; i++)
                    {
                        FleetNodeRecord n = _currentState.FleetNodes[i];
                        if (string.Equals(n.Status, "Revoked", StringComparison.OrdinalIgnoreCase)) continue;
                        if (string.Equals(n.Status, "Pending", StringComparison.OrdinalIgnoreCase)) { pndC++; continue; }
                        totC++;
                        if (n.IsOnline(nowU)) onC++;
                        if (!n.IsCoordinatorSelf && !string.IsNullOrEmpty(n.PendingHardwareHash)) pndC++;
                    }
                }
                else if (_currentState != null)
                {
                    onC = _currentState.FleetHubOnlineCount;
                    totC = _currentState.FleetHubTotalCount;
                    pndC = _currentState.FleetHubPendingCount;
                }

                if (pndC > 0)
                {
                    _headerRoleDot.Fill = UiTheme.AmberFg;
                    _headerRoleText.Foreground = UiTheme.AmberFg;
                    _headerRoleText.Text = string.Format("Server · {0} Menunggu", pndC);
                    _headerRoleBadge.ToolTip = "Mode Server LAN aktif · Ada PC Klien menunggu persetujuan. Klik untuk membuka Daftar Klien.";
                }
                else if (totC > 0)
                {
                    _headerRoleDot.Fill = UiTheme.GreenFg;
                    _headerRoleText.Foreground = UiTheme.TextBody;
                    _headerRoleText.Text = string.Format("Server · {0}/{1} Online", onC, totC);
                    _headerRoleBadge.ToolTip = "Mode Server LAN aktif · Klik untuk membuka Daftar Klien.";
                }
                else
                {
                    _headerRoleDot.Fill = UiTheme.GreenFg;
                    _headerRoleText.Foreground = UiTheme.TextBody;
                    _headerRoleText.Text = "Server LAN";
                    _headerRoleBadge.ToolTip = "Mode Server LAN aktif · Klik untuk membuka Daftar Klien.";
                }
            }
            else if (role == "Agent")
            {
                string enr = _currentState != null ? (_currentState.EnrollmentStatus ?? "Pending") : "Pending";
                bool conn = _currentState != null && _currentState.FleetAgentConnected;
                if (string.Equals(enr, "Revoked", StringComparison.OrdinalIgnoreCase))
                {
                    _headerRoleDot.Fill = UiTheme.RedFg;
                    _headerRoleText.Foreground = UiTheme.RedFg;
                    _headerRoleText.Text = "Klien · Dicabut";
                    _headerRoleBadge.ToolTip = "Akses PC Klien dicabut oleh Server · Klik untuk membuka Jaringan LAN.";
                }
                else if (string.Equals(enr, "Approved", StringComparison.OrdinalIgnoreCase))
                {
                    _headerRoleDot.Fill = conn ? UiTheme.GreenFg : UiTheme.AmberFg;
                    _headerRoleText.Foreground = conn ? UiTheme.TextBody : UiTheme.AmberFg;
                    _headerRoleText.Text = conn ? "Klien · Terhubung" : "Klien · Server Offline";
                    _headerRoleBadge.ToolTip = conn
                        ? "Mode Klien terhubung ke PC Server · Klik untuk melihat Jaringan LAN."
                        : "Mode Klien (PC Server tidak terhubung) · Klik untuk cek Jaringan LAN.";
                }
                else
                {
                    _headerRoleDot.Fill = UiTheme.AmberFg;
                    _headerRoleText.Foreground = UiTheme.AmberFg;
                    _headerRoleText.Text = "Klien · Menunggu Izin";
                    _headerRoleBadge.ToolTip = "PC Klien menunggu persetujuan Admin di PC Server · Klik untuk membuka Jaringan LAN.";
                }
            }
            else
            {
                _headerRoleDot.Fill = UiTheme.TextDim;
                _headerRoleText.Foreground = UiTheme.TextMuted;
                _headerRoleText.Text = "Mandiri";
                _headerRoleBadge.ToolTip = "Mode Mandiri (komputer tunggal) · Klik untuk mengatur Jaringan LAN.";
            }
        }

        private void ShowTransientNotice(string text, Brush fg, bool autoClear)
        {
            if (_isClosingOrDisposed || _headerNoticeText == null) return;
            _noticeClearTimer.Stop();
            _headerNoticeText.Foreground = fg;
            _headerNoticeText.Text = text ?? string.Empty;
            if (autoClear && !string.IsNullOrEmpty(text))
            {
                _noticeClearTimer.Start();
            }
        }

        // ====================================================================
        // TRAY & REAL-TIME GUARD HOOKS
        // ====================================================================

        private void InitializeTrayAndMonitors(DashboardState initialData)
        {
            _guiBeacon = GuiPresenceBeacon.CreateGuiActiveBeacon();
            _guiSessionBeacon = GuiPresenceBeacon.CreateGuiSessionBeacon();
            // V13-H1: Also publish legacy GUI beacons so pre-v4.0.7 Windows Services (e.g. v4.0.1) release port 47821 cleanly on GUI startup
            if (!NativeWin32.UseIsolatedProcessIpcToken && !_isSelfTest)
            {
                _guiBeaconLegacy = GuiPresenceBeacon.CreateNamedEvent(UsbEngine.GuiActiveMutexNameLegacy, true, EventResetMode.ManualReset);
                uint sidLeg = 0;
                try { sidLeg = (uint)Process.GetCurrentProcess().SessionId; } catch { }
                _guiSessionBeaconLegacy = GuiPresenceBeacon.CreateNamedEvent(UsbEngine.GuiActiveMutexNameLegacy + "_S" + sidLeg.ToString(), true, EventResetMode.ManualReset);
            }
            _showWinSignal = GuiPresenceBeacon.CreateNamedEvent(ShowWindowEventName, false, EventResetMode.AutoReset);
            _upgradeCloseSignal = GuiPresenceBeacon.CreateNamedEvent(UpgradeCloseEventName, false, EventResetMode.AutoReset);
            _engine.DesktopFleetCaptureReceived += OnDesktopFleetCaptureReceived;
            _engine.DesktopFleetAlertReceived += OnDesktopFleetAlertReceived;
            _engine.ClientAutoUpdateReady += OnClientAutoUpdateReady;
            _engine.AgentBackgroundStateChanged += OnAgentBackgroundStateChanged;
            try { Microsoft.Win32.SystemEvents.PowerModeChanged += OnSystemPowerModeChanged; } catch { }
            try { Microsoft.Win32.SystemEvents.SessionEnding += OnSystemSessionEnding; } catch { }

            _tray = new SystemTrayManager();
            _tray.UpdateStatusText(initialData.LiveModeLabel, initialData.TimedUnlockActive ? "Timed" : initialData.LiveMode);
            _tray.OnRequestShowWindow = delegate
            {
                Dispatcher.BeginInvoke(new Action(RestoreFromTray));
            };
            _tray.OnBalloonClicked = delegate
            {
                Dispatcher.BeginInvoke(new Action(HandleTrayBalloonClicked));
            };
            _tray.OnRequestQuickAction = delegate(string actionCode)
            {
                Dispatcher.BeginInvoke(new Action(delegate { HandleTrayQuickAction(actionCode); }));
            };

            _fileAuditor = new UsbFileAuditor(_engine, false, delegate
            {
                // V9-M19: Debounce (600ms) and offload GetDashboardData() off the UI thread so bulk USB file copies never freeze WPF!
                if (Interlocked.CompareExchange(ref _fileAuditRefreshScheduled, 1, 0) != 0) return;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    bool flagCleared = false;
                    try
                    {
                        Thread.Sleep(600);
                        Interlocked.Exchange(ref _fileAuditRefreshScheduled, 0);
                        flagCleared = true;
                        if (_isClosingOrDisposed) return;
                        DashboardState stAud = _engine.GetDashboardData();
                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (!_isClosingOrDisposed && !_isBusy && IsVisible && !_securityLocked)
                            {
                                try { BindDashboardState(stAud); } catch { }
                            }
                        }));
                    }
                    catch { }
                    finally
                    {
                        if (!flagCleared) Interlocked.Exchange(ref _fileAuditRefreshScheduled, 0);
                    }
                });
            });
            _fileAuditor.SyncMountedUsbDrives();
            bool needSvcHandoffWait = (initialData != null && !_isSelfTest &&
                (initialData.FleetRole == "Coordinator" ||
                 (initialData.FleetRole == "Standalone" && initialData.TelegramRemoteEnabled && !string.IsNullOrEmpty(initialData.TelegramBotToken))) &&
                !NativeWin32.UseIsolatedProcessIpcToken && UsbEngine.IsWindowsServiceInstalled());
            if (needSvcHandoffWait) _startupHandoffDone = false;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    try { _engine.CheckAndReportBootOrSafeModePass(false); } catch { }
                    // V13-H1 / V14-H6: Give a running Windows Service up to 1.5s to observe the GUI beacon and release port 47821 BEFORE OnSecondTick calls EnsureFleetHubState()
                    if (needSvcHandoffWait)
                    {
                        for (int hw = 0; hw < 10 && !_isClosingOrDisposed; hw++)
                        {
                            try { Thread.Sleep(150); } catch { break; }
                        }
                    }
                    if (_isClosingOrDisposed) return;
                    try { _engine.EnsureFleetHubState(); } catch { }
                    try
                    {
                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (!_isClosingOrDisposed && _currentState != null && _currentState.FleetRole == "Coordinator")
                            {
                                RefreshFleetClientsFromLiveHub();
                            }
                        }));
                    }
                    catch { }
                }
                finally
                {
                    _startupHandoffDone = true;
                }
            });

            _badUsbGuard = new BadUsbGuard(_engine, delegate(string alertMsg)
            {
                if (_isClosingOrDisposed) return;
                // V13-M18: Offload GetDashboardData() off the WPF UI thread
                ThreadPool.QueueUserWorkItem(delegate
                {
                    if (_isClosingOrDisposed) return;
                    DashboardState stBad = null;
                    try { stBad = _engine.GetDashboardData(); } catch { }
                    if (_isClosingOrDisposed) return;
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_isClosingOrDisposed) return;
                        try
                        {
                            if (!_isBusy && stBad != null) BindDashboardState(stBad);
                            if (_tray != null)
                            {
                                _lastBalloonTargetTab = -1;
                                _tray.ShowBalloon(BuildVersion.AppTitle, alertMsg, true);
                            }
                            ShowTransientNotice("Serangan BadUSB diblokir!", UiTheme.RedFg, true);
                        }
                        catch { }
                    }));
                });
            });
            _badUsbGuard.SyncProtectionState(initialData.AntiBadUsbEnabled);

            _devDebounceTimer = new DispatcherTimer();
            _devDebounceTimer.Interval = TimeSpan.FromMilliseconds(400);
            _devDebounceTimer.Tick += delegate
            {
                _devDebounceTimer.Stop();
                if (_isClosingOrDisposed) return;
                TriggerSilentGuardPass();
            };

            _tickTimer = new DispatcherTimer();
            _tickTimer.Interval = TimeSpan.FromSeconds(1);
            _tickTimer.Tick += OnSecondTick;
            _tickTimer.Start();

            SourceInitialized += OnWindowSourceInitialized;
            Closing += OnWindowClosing;
        }

        private void OnWindowSourceInitialized(object sender, EventArgs e)
        {
            HwndSource src = PresentationSource.FromVisual(this) as HwndSource;
            if (src != null)
            {
                _wndHwndSource = src;
                src.AddHook(WndProcHook);
                if (_fileAuditor != null)
                {
                    try { _fileAuditor.SetNotificationWindowHandle(src.Handle); } catch { }
                }
                try
                {
                    if (NativeWin32.WTSRegisterSessionNotification(src.Handle, NativeWin32.NOTIFY_FOR_THIS_SESSION))
                    {
                        _wtsRegisteredHwnd = src.Handle;
                    }
                }
                catch { }
            }
        }

        private IntPtr WndProcHook(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            if (_isClosingOrDisposed) return IntPtr.Zero;
            if (msg == NativeWin32.WM_WTSSESSION_CHANGE)
            {
                int code = wParam.ToInt32();
                if (code == NativeWin32.WTS_SESSION_LOCK ||
                    code == NativeWin32.WTS_CONSOLE_DISCONNECT ||
                    code == NativeWin32.WTS_REMOTE_DISCONNECT ||
                    code == NativeWin32.WTS_SESSION_LOGOFF)
                {
                    int mySid = -1;
                    try { mySid = Process.GetCurrentProcess().SessionId; } catch { }
                    bool otherActive = (mySid >= 0 && code != NativeWin32.WTS_CONSOLE_DISCONNECT && NativeWin32.HasOtherActiveInteractiveSession((uint)mySid));
                    // V21-H3: Note session lock on BadUsbGuard so Win+L duration never drains or promotes pending HIDs
                    BadUsbGuard buLock = _badUsbGuard;
                    if (buLock != null) { try { buLock.NotifySessionLockState(true); } catch { } }
                    if (!otherActive)
                    {
                        TriggerIdleOrSessionAutoLockAsync("Layar Windows terkunci atau sesi terputus");
                    }
                    Dispatcher.BeginInvoke(new Action(RequestSecurityHide));
                }
                else if (code == NativeWin32.WTS_SESSION_UNLOCK)
                {
                    // V19-M7: Reset pending HID approval timestamps upon unlock so HIDs plugged while Win+L was active get a fresh verification window
                    BadUsbGuard buUnlock = _badUsbGuard;
                    if (buUnlock != null) { try { buUnlock.ResetPendingHidTimestamps(); } catch { } }
                }
                return IntPtr.Zero;
            }
            if (msg == NativeWin32.WM_DEVICECHANGE)
            {
                int wp = wParam.ToInt32();
                UsbFileAuditor fa = _fileAuditor;
                BadUsbGuard bu = _badUsbGuard;
                if (wp == NativeWin32.DBT_DEVICEQUERYREMOVE)
                {
                    if (fa != null) { try { fa.ReleaseAllWatchers(true); } catch { } }
                }
                else if (wp == NativeWin32.DBT_DEVICEARRIVAL || wp == NativeWin32.DBT_DEVICEREMOVECOMPLETE || wp == NativeWin32.DBT_DEVNODES_CHANGED)
                {
                    if (wp == NativeWin32.DBT_DEVICEREMOVECOMPLETE && fa != null)
                    {
                        try { fa.ReleaseAllWatchers(false); } catch { }
                    }
                    if (bu != null)
                    {
                        try { bu.NotifyUsbTopologyChanged(); } catch { }
                    }
                    if (_devDebounceTimer != null && !_isClosingOrDisposed)
                    {
                        _devDebounceTimer.Stop();
                        _devDebounceTimer.Start();
                    }
                }
            }
            return IntPtr.Zero;
        }

        private void OnSecondTick(object sender, EventArgs e)
        {
            if (_securityHidePending) TryApplySecurityHide();
            if (_securityLocked && !IsVisible && !_isSelfTest && !_isClosingOrDisposed)
            {
                try
                {
                    IntPtr secHwnd = new System.Windows.Interop.WindowInteropHelper(this).Handle;
                    if (NativeWin32.HasVisibleNativeDialogsInProcess(secHwnd))
                    {
                        NativeWin32.DismissAllNativeDialogsInProcess(secHwnd);
                    }
                }
                catch { }
            }

            if (_showWinSignal != null && _showWinSignal.WaitOne(0))
            {
                // Async like the tray double-click: a PIN dialog left open must never freeze this timer (guard pass, schedule, heartbeat)
                Dispatcher.BeginInvoke(new Action(RestoreFromTray));
            }

            if (_upgradeCloseSignal != null && _upgradeCloseSignal.WaitOne(0))
            {
                _pendingUpgradeClose = true;
            }
            if (_pendingUpgradeClose && !_isBusy)
            {
                _pendingUpgradeClose = false;
                _allowFullExit = true;
                Close();
                if (Application.Current != null) Application.Current.Shutdown(0);
                return;
            }

            if (_currentState != null && _currentState.TimedUnlockActive)
            {
                TimeSpan rem = _currentState.TimedUnlockUntilUtc - DateTime.UtcNow;
                if (rem.TotalSeconds <= 0)
                {
                    _headerModeText.Text = "Mengunci kembali...";
                    TriggerSilentGuardPass();
                }
                else
                {
                    string mmss = string.Format("Buka Sementara {0:00}:{1:00}", (int)rem.TotalMinutes, rem.Seconds);
                    _headerModeText.Text = mmss;
                    if (_tray != null) _tray.UpdateStatusText(mmss);
                }
            }

            if (_pages != null && _pages.Length > TabPin && _pages[TabPin] != null && _pages[TabPin].Visibility == Visibility.Visible)
            {
                UpdateServerTempPinLive(false);
            }

            if (_currentState != null && _currentState.FleetRole == "Coordinator")
            {
                bool clientsOrPolicyVisible =
                    (_pages != null && _pages.Length > TabClients && _pages[TabClients] != null && _pages[TabClients].Visibility == Visibility.Visible) ||
                    (_pages != null && _pages.Length > TabClientPolicy && _pages[TabClientPolicy] != null && _pages[TabClientPolicy].Visibility == Visibility.Visible);
                int refreshEvery = clientsOrPolicyVisible ? 3 : 5;
                _clientAutoRefreshTick++;
                if (_clientAutoRefreshTick >= refreshEvery)
                {
                    _clientAutoRefreshTick = 0;
                    RefreshFleetClientsFromLiveHub();
                }
            }

            if (_currentState != null && _currentState.IdleLockEnabled && _currentState.IdleLockMinutes > 0)
            {
                // V9-M2: Disconnected GUI session (Switch User / RDP) must never count idle time against another active user's session
                if (!NativeWin32.IsCurrentSessionActive())
                {
                    _idleAutoLockedCurrentSpan = false;
                }
                else
                {
                    uint idleSecs = NativeWin32.GetUserIdleSeconds();
                    if (idleSecs < 4U)
                    {
                        _idleAutoLockedCurrentSpan = false;
                    }
                    else if (!_idleAutoLockedCurrentSpan && idleSecs >= (uint)(_currentState.IdleLockMinutes * 60))
                    {
                        _idleAutoLockedCurrentSpan = true;
                        TriggerIdleOrSessionAutoLockAsync(string.Format("PC diam {0} menit", _currentState.IdleLockMinutes));
                        RequestSecurityHide();
                    }
                }
            }

            _tgPollTickCounter++;
            bool isAgentRole = (_currentState != null && _currentState.FleetRole == "Agent");
            bool isCoordRole = (_currentState != null && _currentState.FleetRole == "Coordinator");
            bool isHubOrBot = (_currentState != null && (isCoordRole || (_currentState.TelegramRemoteEnabled && !string.IsNullOrEmpty(_currentState.TelegramBotToken))));
            int tgPollInterval = (isAgentRole || isHubOrBot) ? 1 : 3;
            if (_tgPollTickCounter >= tgPollInterval && !(isCoordRole && !_startupHandoffDone))
            {
                _tgPollTickCounter = 0;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        // V14-L8: PollTelegramRemoteCommandsPass() already runs EnsureFleetHubState() + CheckCoordinatorOfflineAlertsPass() for Coordinator (no duplicate call or ThreadPool _currentState read!)
                        bool changed = isAgentRole
                            ? _engine.PollFleetAgentPass()
                            : _engine.PollTelegramRemoteCommandsPass();
                        if (changed)
                        {
                            if (_fileAuditor != null)
                            {
                                try { _fileAuditor.SyncMountedUsbDrives(); } catch { }
                            }
                            DashboardState stTg = _engine.GetDashboardData();
                            if (_isClosingOrDisposed) return;
                            Dispatcher.BeginInvoke(new Action(delegate
                            {
                                if (_isClosingOrDisposed) return;
                                if (_badUsbGuard != null)
                                {
                                    try { _badUsbGuard.SyncProtectionState(stTg.AntiBadUsbEnabled); } catch { }
                                }
                                if (!_isBusy) BindDashboardState(stTg);
                            }));
                        }
                    }
                    catch { }
                });
            }

            _bgTickCount++;
            if (_bgTickCount >= 4)
            {
                _bgTickCount = 0;
                TriggerSilentGuardPass();
            }
        }

        private void TriggerIdleOrSessionAutoLockAsync(string reason)
        {
            Task.Factory.StartNew(delegate
            {
                try
                {
                    if (_engine.TriggerAutoIdleOrSessionLock(reason))
                    {
                        DashboardState st = _engine.GetDashboardData();
                        if (_isClosingOrDisposed) return;
                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (_isClosingOrDisposed) return;
                            if (!_isBusy) BindDashboardState(st);
                            if (_tray != null)
                            {
                                _lastBalloonTargetTab = -1;
                                _tray.ShowBalloon(BuildVersion.AppTitle, reason + ": USB dikunci otomatis.", false);
                            }
                        }));
                    }
                }
                catch { }
            });
        }

        private void RequestSecurityHide()
        {
            _securityHidePending = true;
            TryApplySecurityHide();
        }

        // Retried every tick until applied: closes every other WPF window (dialogs, previews), hides the main window,
        // and blocks new RunAsync work until the PIN is entered again via RestoreFromTray.
        private void TryApplySecurityHide()
        {
            if (!_securityHidePending) return;
            if (_isSelfTest || _isClosingOrDisposed) { _securityHidePending = false; return; }
            bool pinRequired = false;
            bool agentNoPin = false;
            try
            {
                // V21-H2: Use IsPinConfigured() instead of IsPinRequired() so an inserted Master Key NEVER skips hiding/closing MainWindow & child dialogs on Win+L!
                pinRequired = _engine.IsPinConfigured();
                agentNoPin = _engine.IsAgentWithoutPin();
            }
            catch { }
            // V9-H14 / V11-H10 / V21-H2: Always lock/hide MainWindow & close non-PIN dialogs even while unowned PinLoginWindow is open
            if (!pinRequired && !agentNoPin) { _securityHidePending = false; return; }
            try
            {
                // V19-H19: Single process-wide sweep dismissing all Win32 #32770 dialogs (including Shell worker-thread Properties & deepest popups first)
                IntPtr myHwnd = IntPtr.Zero;
                try { myHwnd = new System.Windows.Interop.WindowInteropHelper(this).Handle; } catch { }
                NativeWin32.DismissAllNativeDialogsInProcess(myHwnd);

                List<Window> others = new List<Window>();
                List<EmergencyOtpDialog> openOtps = new List<EmergencyOtpDialog>();
                List<PinLoginWindow> openPins = new List<PinLoginWindow>();
                if (Application.Current != null)
                {
                    foreach (Window w in Application.Current.Windows)
                    {
                        if (w == null || ReferenceEquals(w, this)) continue;
                        EmergencyOtpDialog otp = w as EmergencyOtpDialog;
                        if (otp != null)
                        {
                            openOtps.Add(otp);
                            continue;
                        }
                        PinLoginWindow pw = w as PinLoginWindow;
                        if (pw != null)
                        {
                            openPins.Add(pw);
                        }
                        else if (w.IsVisible)
                        {
                            others.Add(w);
                        }
                    }
                }
                // V19-H18: Abort EmergencyOtpDialog BEFORE PinLoginWindow so an in-flight _otpSubmitting never cancels Closing on itself or its owner!
                for (int i = 0; i < openOtps.Count; i++)
                {
                    try { openOtps[i].CancelForSecurityHide(); } catch { }
                }
                for (int i = 0; i < others.Count; i++)
                {
                    try { others[i].Close(); } catch { }
                }
                // V18-H6: Cleanly cancel/close open PinLoginWindow instead of leaving a poisoned dialog whose later valid PIN is silently dropped
                for (int i = 0; i < openPins.Count; i++)
                {
                    try { openPins[i].CancelForSecurityHide(); } catch { }
                }
            }
            catch { }
            _securityHideGen++;
            _securityLocked = true;
            _securityHidePending = false;
            CloseAllTrackedContextMenus();
            if (IsVisible)
            {
                try { FlushAllPendingAutoSavesSync(); } catch { }
                Hide();
                if (_tray != null)
                {
                    _lastBalloonTargetTab = -1;
                    _tray.ShowBalloon(
                        BuildVersion.AppTitle,
                        agentNoPin
                            ? "PIN Pengaman dimatikan Server LAN. Pengaturan lokal dikunci."
                            : "Pengaturan dikunci. Klik 2x ikon tray lalu masukkan PIN untuk membuka.",
                        agentNoPin);
                }
            }
        }

        private void TriggerSilentGuardPass()
        {
            if (_isBusy) return;
            if (Interlocked.CompareExchange(ref _guardPassInFlight, 1, 0) != 0) return;
            // V9-H13: Capture WPF IsVisible on the UI thread BEFORE entering background Task (avoids swallowed cross-thread InvalidOperationException!)
            bool wasVisible = IsVisible;
            Task.Factory.StartNew(delegate
            {
                try
                {
                    EnforcementResult enf = _engine.EnforceActiveLocksPass();
                    if (_fileAuditor != null) _fileAuditor.SyncMountedUsbDrives();

                    bool changed = enf.BlockedDevices > 0 || enf.RestoredDrivers > 0 || enf.UnpluggedPeripherals > 0 ||
                                   enf.TimedRelockTriggered || enf.MasterKeyUnlocked || enf.MasterKeyRelocked || enf.ScheduleSwitched;
                    if (changed || wasVisible)
                    {
                        DashboardState st = _engine.GetDashboardData();
                        if (_isClosingOrDisposed) return;
                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (_isClosingOrDisposed) return;
                            if (!_isBusy) BindDashboardState(st);
                            if (_tray != null && enf.AlertMessages.Count > 0)
                            {
                                _lastBalloonTargetTab = -1;
                                bool isWarn = !(enf.TimedRelockTriggered || enf.MasterKeyUnlocked || enf.ScheduleSwitched);
                                _tray.ShowBalloon(BuildVersion.AppTitle, enf.AlertMessages[0], isWarn);
                            }
                        }));
                    }
                }
                catch { }
                finally { Interlocked.Exchange(ref _guardPassInFlight, 0); }
            });
        }

        private bool HasUnsavedFormChanges()
        {
            if (_netTextDirtyByUser || _tgTextDirtyByUser || _tgAutoSavePending) return true;
            if (_msgDirtyByUser && !IsClientRoleActive())
            {
                string dummyM;
                string mTxt = _txtMsgText != null ? (_txtMsgText.Text ?? "").Trim() : string.Empty;
                if ((_msgEnabledDraft && mTxt.Length == 0) ||
                    (_txtMsgTime != null && !UsbEngine.TryNormalizeMsgScheduleTimesCsv((_txtMsgTime.Text ?? "").Trim(), out dummyM)))
                {
                    return true;
                }
            }
            if (_cpMsgDirtyByUser && _currentState != null && _currentState.FleetRole == "Coordinator" && !IsActiveClientPolicyGroupReadOnly())
            {
                string dummyCm;
                string cmTxt = _txtCpMsgText != null ? (_txtCpMsgText.Text ?? "").Trim() : string.Empty;
                if ((_cpMsgEnabledDraft && cmTxt.Length == 0) ||
                    (_txtCpMsgTime != null && !UsbEngine.TryNormalizeMsgScheduleTimesCsv((_txtCpMsgTime.Text ?? "").Trim(), out dummyCm)))
                {
                    return true;
                }
            }
            if (_currentState != null && !string.IsNullOrEmpty(_currentState.FleetRole))
            {
                string savedRole = UsbEngine.NormalizeFleetRole(_currentState.FleetRole);
                if (!string.Equals(_fleetRoleDraft, savedRole, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private void FlushAllPendingAutoSavesSync()
        {
            if (_isSelfTest) return;
            FlushPendingTelegramAutoSaveSync();
            try
            {
                if ((_schedSaveTimer != null && _schedSaveTimer.IsEnabled) || _schedDirtyByUser)
                {
                    if (_schedSaveTimer != null) _schedSaveTimer.Stop();
                    Interlocked.Increment(ref _schedSaveGen);
                    if (!IsClientRoleActive() && ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft))
                    {
                        List<string> days = new List<string>();
                        for (int d = 0; d < 7; d++) { if (_schedDaySelected[d]) days.Add((d + 1).ToString()); }
                        if (!_schedEnabledDraft || days.Count > 0)
                        {
                            lock (_autoSaveBgLock) { _engine.SaveScheduleConfig(_schedEnabledDraft, string.Join(",", days.ToArray()), (_txtSchedStart.Text ?? "").Trim(), (_txtSchedEnd.Text ?? "").Trim(), _schedInModeDraft, _schedOutModeDraft); }
                            _schedDirtyByUser = false;
                        }
                    }
                }
            }
            catch { }
            try
            {
                if ((_idleSaveTimer != null && _idleSaveTimer.IsEnabled) || _idleDirtyByUser)
                {
                    if (_idleSaveTimer != null) _idleSaveTimer.Stop();
                    Interlocked.Increment(ref _idleSaveGen);
                    if (!IsClientRoleActive())
                    {
                        lock (_autoSaveBgLock) { _engine.SaveIdleLockConfig(_idleEnabledDraft, _idleMinutesDraft, _idleTargetModeDraft); }
                        _idleDirtyByUser = false;
                    }
                }
            }
            catch { }
            try
            {
                if ((_pwrSaveTimer != null && _pwrSaveTimer.IsEnabled) || _pwrDirtyByUser)
                {
                    if (_pwrSaveTimer != null) _pwrSaveTimer.Stop();
                    Interlocked.Increment(ref _pwrSaveGen);
                    if (!IsClientRoleActive() && ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint))
                    {
                        List<string> days = new List<string>();
                        for (int d = 0; d < 7; d++) { if (_pwrDaySelected[d]) days.Add((d + 1).ToString()); }
                        if (!_pwrEnabledDraft || days.Count > 0)
                        {
                            string pMsg = _txtPwrMsg != null ? (_txtPwrMsg.Text ?? "").Trim() : string.Empty;
                            lock (_autoSaveBgLock) { _engine.SavePowerScheduleConfig(_pwrEnabledDraft, _pwrActionDraft, string.Join(",", days.ToArray()), (_txtPwrTime.Text ?? "").Trim(), _pwrWarnSecsDraft, pMsg); }
                            _pwrDirtyByUser = false;
                        }
                    }
                }
            }
            catch { }
            try
            {
                if ((_localWakeSaveTimer != null && _localWakeSaveTimer.IsEnabled) || _localWakeDirtyByUser)
                {
                    if (_localWakeSaveTimer != null) _localWakeSaveTimer.Stop();
                    Interlocked.Increment(ref _localWakeSaveGen);
                    if (!IsClientRoleActive() && ValidateLocalWakeTimeInputUi(_txtLocalWakeTime, _txtLocalWakeTimeHint))
                    {
                        List<string> days = new List<string>();
                        for (int d = 0; d < 7; d++) { if (_localWakeDaySelected[d]) days.Add((d + 1).ToString()); }
                        if (!_localWakeEnabledDraft || days.Count > 0)
                        {
                            lock (_autoSaveBgLock) { _engine.SaveLocalWakeScheduleConfig(_localWakeEnabledDraft, string.Join(",", days.ToArray()), (_txtLocalWakeTime.Text ?? "").Trim()); }
                            _localWakeDirtyByUser = false;
                        }
                    }
                }
            }
            catch { }
            try
            {
                if ((_msgSaveTimer != null && _msgSaveTimer.IsEnabled) || _msgDirtyByUser)
                {
                    if (_msgSaveTimer != null) _msgSaveTimer.Stop();
                    Interlocked.Increment(ref _msgSaveGen);
                    if (!IsClientRoleActive() && ValidateMultiTimeInputUi(_txtMsgTime, _txtMsgTimeHint))
                    {
                        List<string> days = new List<string>();
                        for (int d = 0; d < 7; d++) { if (_msgDaySelected[d]) days.Add((d + 1).ToString()); }
                        string mText = _txtMsgText != null ? (_txtMsgText.Text ?? "").Trim() : string.Empty;
                        if (!_msgEnabledDraft || (days.Count > 0 && mText.Length > 0))
                        {
                            lock (_autoSaveBgLock) { _engine.SaveMsgScheduleConfig(_msgEnabledDraft, string.Join(",", days.ToArray()), (_txtMsgTime.Text ?? "").Trim(), mText); }
                            _msgDirtyByUser = false;
                        }
                    }
                }
            }
            catch { }
            FlushPendingClientPolicyAutoSavesSync(_cpSelectedGroup);
            // Drain barrier: wait for any in-flight background ThreadPool auto-save to finish disk write before exit
            lock (_autoSaveBgLock) { }
        }

        // V12-M16: Stop & invalidate all pending Kebijakan Klien autosave timers/drafts when selected group disappears or leaving Coordinator role
        private void CancelClientPolicyPendingAutoSaves()
        {
            if (_cpSchedSaveTimer != null) _cpSchedSaveTimer.Stop();
            if (_cpIdleSaveTimer != null) _cpIdleSaveTimer.Stop();
            if (_cpPwrSaveTimer != null) _cpPwrSaveTimer.Stop();
            if (_cpWakeSaveTimer != null) _cpWakeSaveTimer.Stop();
            if (_cpMsgSaveTimer != null) _cpMsgSaveTimer.Stop();
            Interlocked.Increment(ref _cpSchedSaveGen);
            Interlocked.Increment(ref _cpIdleSaveGen);
            Interlocked.Increment(ref _cpPwrSaveGen);
            Interlocked.Increment(ref _cpWakeSaveGen);
            Interlocked.Increment(ref _cpMsgSaveGen);
            _cpSchedDirtyByUser = false;
            _cpIdleDirtyByUser = false;
            _cpPwrDirtyByUser = false;
            _cpWakeDirtyByUser = false;
            _cpMsgDirtyByUser = false;
        }

        // V13-M16: Stop & invalidate all pending local Automation autosave timers/drafts when transitioning to Agent role
        private void CancelLocalAutomationPendingAutoSaves()
        {
            if (_schedSaveTimer != null) _schedSaveTimer.Stop();
            if (_idleSaveTimer != null) _idleSaveTimer.Stop();
            if (_pwrSaveTimer != null) _pwrSaveTimer.Stop();
            if (_localWakeSaveTimer != null) _localWakeSaveTimer.Stop();
            if (_msgSaveTimer != null) _msgSaveTimer.Stop();
            Interlocked.Increment(ref _schedSaveGen);
            Interlocked.Increment(ref _idleSaveGen);
            Interlocked.Increment(ref _pwrSaveGen);
            Interlocked.Increment(ref _localWakeSaveGen);
            Interlocked.Increment(ref _msgSaveGen);
            _schedDirtyByUser = false;
            _idleDirtyByUser = false;
            _pwrDirtyByUser = false;
            _localWakeDirtyByUser = false;
            _msgDirtyByUser = false;
        }

        private void FlushPendingClientPolicyAutoSavesSync(string targetGroup)
        {
            if (_isSelfTest || _currentState == null || _currentState.FleetRole != "Coordinator") return;
            bool anyFlushed = false;
            try
            {
                if ((_cpSchedSaveTimer != null && _cpSchedSaveTimer.IsEnabled) || _cpSchedDirtyByUser)
                {
                    if (_cpSchedSaveTimer != null) _cpSchedSaveTimer.Stop();
                    Interlocked.Increment(ref _cpSchedSaveGen);
                    if (ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft))
                    {
                        List<string> days = new List<string>();
                        for (int d = 0; d < 7; d++) { if (_cpSchedDaySelected[d]) days.Add((d + 1).ToString()); }
                        if (!_cpSchedEnabledDraft || days.Count > 0)
                        {
                            lock (_autoSaveBgLock) { _engine.SaveClientPolicySchedule(targetGroup, _cpSchedEnabledDraft, string.Join(",", days.ToArray()), (_txtCpSchedStart.Text ?? "").Trim(), (_txtCpSchedEnd.Text ?? "").Trim(), _cpSchedInModeDraft, _cpSchedOutModeDraft, false); }
                            _cpSchedDirtyByUser = false;
                            anyFlushed = true;
                        }
                    }
                }
            }
            catch { }
            try
            {
                if ((_cpIdleSaveTimer != null && _cpIdleSaveTimer.IsEnabled) || _cpIdleDirtyByUser)
                {
                    if (_cpIdleSaveTimer != null) _cpIdleSaveTimer.Stop();
                    Interlocked.Increment(ref _cpIdleSaveGen);
                    lock (_autoSaveBgLock) { _engine.SaveClientPolicyIdleLock(targetGroup, _cpIdleEnabledDraft, _cpIdleMinutesDraft, _cpIdleTargetModeDraft, false); }
                    _cpIdleDirtyByUser = false;
                    anyFlushed = true;
                }
            }
            catch { }
            try
            {
                if ((_cpPwrSaveTimer != null && _cpPwrSaveTimer.IsEnabled) || _cpPwrDirtyByUser)
                {
                    if (_cpPwrSaveTimer != null) _cpPwrSaveTimer.Stop();
                    Interlocked.Increment(ref _cpPwrSaveGen);
                    if (ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint))
                    {
                        List<string> days = new List<string>();
                        for (int d = 0; d < 7; d++) { if (_cpPwrDaySelected[d]) days.Add((d + 1).ToString()); }
                        if (!_cpPwrEnabledDraft || days.Count > 0)
                        {
                            string pMsg = _txtCpPwrMsg != null ? (_txtCpPwrMsg.Text ?? "").Trim() : string.Empty;
                            lock (_autoSaveBgLock) { _engine.SaveClientPolicyPowerSchedule(targetGroup, _cpPwrEnabledDraft, _cpPwrActionDraft, string.Join(",", days.ToArray()), (_txtCpPwrTime.Text ?? "").Trim(), _cpPwrWarnSecsDraft, pMsg, false); }
                            _cpPwrDirtyByUser = false;
                            anyFlushed = true;
                        }
                    }
                }
            }
            catch { }
            try
            {
                if ((_cpWakeSaveTimer != null && _cpWakeSaveTimer.IsEnabled) || _cpWakeDirtyByUser)
                {
                    if (_cpWakeSaveTimer != null) _cpWakeSaveTimer.Stop();
                    Interlocked.Increment(ref _cpWakeSaveGen);
                    if (ValidateWakeTimeInputUi(_txtCpWakeTime, _txtCpWakeTimeHint))
                    {
                        List<string> days = new List<string>();
                        for (int d = 0; d < 7; d++) { if (_cpWakeDaySelected[d]) days.Add((d + 1).ToString()); }
                        if (!_cpWakeEnabledDraft || days.Count > 0)
                        {
                            lock (_autoSaveBgLock) { _engine.SaveClientPolicyWakeSchedule(targetGroup, _cpWakeEnabledDraft, string.Join(",", days.ToArray()), (_txtCpWakeTime.Text ?? "").Trim(), false); }
                            _cpWakeDirtyByUser = false;
                            anyFlushed = true;
                        }
                    }
                }
            }
            catch { }
            try
            {
                if ((_cpMsgSaveTimer != null && _cpMsgSaveTimer.IsEnabled) || _cpMsgDirtyByUser)
                {
                    if (_cpMsgSaveTimer != null) _cpMsgSaveTimer.Stop();
                    Interlocked.Increment(ref _cpMsgSaveGen);
                    if (ValidateMultiTimeInputUi(_txtCpMsgTime, _txtCpMsgTimeHint))
                    {
                        List<string> days = new List<string>();
                        for (int d = 0; d < 7; d++) { if (_cpMsgDaySelected[d]) days.Add((d + 1).ToString()); }
                        string mText = _txtCpMsgText != null ? (_txtCpMsgText.Text ?? "").Trim() : string.Empty;
                        if (!_cpMsgEnabledDraft || (days.Count > 0 && mText.Length > 0))
                        {
                            lock (_autoSaveBgLock) { _engine.SaveClientPolicyMsgSchedule(targetGroup, _cpMsgEnabledDraft, string.Join(",", days.ToArray()), (_txtCpMsgTime.Text ?? "").Trim(), mText, false); }
                            _cpMsgDirtyByUser = false;
                            anyFlushed = true;
                        }
                    }
                }
            }
            catch { }
            // Drain any in-flight ThreadPool client-policy auto-save before switching groups
            lock (_autoSaveBgLock) { }
            if (anyFlushed)
            {
                try { _currentState = _engine.GetDashboardData(); } catch { }
            }
        }

        private void ResetAllPendingAutoSavesAndDrafts()
        {
            if (_tgAutoSaveTimer != null) _tgAutoSaveTimer.Stop();
            if (_schedSaveTimer != null) _schedSaveTimer.Stop();
            if (_idleSaveTimer != null) _idleSaveTimer.Stop();
            if (_pwrSaveTimer != null) _pwrSaveTimer.Stop();
            if (_localWakeSaveTimer != null) _localWakeSaveTimer.Stop();
            if (_msgSaveTimer != null) _msgSaveTimer.Stop();
            if (_cpSchedSaveTimer != null) _cpSchedSaveTimer.Stop();
            if (_cpIdleSaveTimer != null) _cpIdleSaveTimer.Stop();
            if (_cpPwrSaveTimer != null) _cpPwrSaveTimer.Stop();
            if (_cpWakeSaveTimer != null) _cpWakeSaveTimer.Stop();
            if (_cpMsgSaveTimer != null) _cpMsgSaveTimer.Stop();

            Interlocked.Increment(ref _tgAutoSaveGen);
            Interlocked.Increment(ref _schedSaveGen);
            Interlocked.Increment(ref _idleSaveGen);
            Interlocked.Increment(ref _pwrSaveGen);
            Interlocked.Increment(ref _localWakeSaveGen);
            Interlocked.Increment(ref _msgSaveGen);
            Interlocked.Increment(ref _cpSchedSaveGen);
            Interlocked.Increment(ref _cpIdleSaveGen);
            Interlocked.Increment(ref _cpPwrSaveGen);
            Interlocked.Increment(ref _cpWakeSaveGen);
            Interlocked.Increment(ref _cpMsgSaveGen);

            _tgAutoSavePending = false;
            _tgTextDirtyByUser = false;
            _netTextDirtyByUser = false;
            _notifyDirtyByUser = false;
            _schedDirtyByUser = false;
            _idleDirtyByUser = false;
            _pwrDirtyByUser = false;
            _localWakeDirtyByUser = false;
            _msgDirtyByUser = false;
            _cpSchedDirtyByUser = false;
            _cpIdleDirtyByUser = false;
            _cpPwrDirtyByUser = false;
            _cpMsgDirtyByUser = false;
            _cpWakeDirtyByUser = false;
            _localPinActivatingDraft = false;
            _globalMkActivatingDraft = false;
            _cpSelectedGroup = string.Empty;
            _lastCpDevListSig = string.Empty;
        }

        internal void MarkInitialTraySecurityLockIfNeeded()
        {
            // V21-H2: Use IsPinConfigured() so an inserted Master Key never leaves --start-tray unlocked if later unplugged!
            if (_engine != null && (_engine.IsPinConfigured() || _engine.IsAgentWithoutPin()))
            {
                _securityLocked = true;
                _securityHideGen++;
            }
        }

        internal bool IsSecurityLockedForTest { get { return _securityLocked; } }
        internal int SecurityHideGenForTest { get { return _securityHideGen; } }

        private void OnWindowClosing(object sender, System.ComponentModel.CancelEventArgs e)
        {
            // V21-H2: Never tear down or hide while a critical background engine operation (_isBusy) is actively mutating USB/config state!
            if (!_allowFullExit && _isBusy)
            {
                e.Cancel = true;
                if (_tray != null)
                {
                    _tray.ShowBalloon(BuildVersion.AppTitle, "Tunggu proses selesai sebelum menutup jendela.", false);
                }
                return;
            }
            if (!_allowFullExit && _currentState != null && _currentState.MinimizeToTray)
            {
                FlushAllPendingAutoSavesSync();
                // V20-H11 / V21-H2: Engage _securityLocked (using IsPinConfigured()), dismiss native dialogs, AND close open WPF child windows when hiding to Tray!
                CloseAllTrackedContextMenus();
                try
                {
                    IntPtr myHwnd = new WindowInteropHelper(this).Handle;
                    NativeWin32.DismissAllNativeDialogsInProcess(myHwnd);
                }
                catch { }
                if (Application.Current != null)
                {
                    List<Window> childWins = new List<Window>();
                    List<EmergencyOtpDialog> childOtps = new List<EmergencyOtpDialog>();
                    List<PinLoginWindow> childPins = new List<PinLoginWindow>();
                    foreach (Window w in Application.Current.Windows)
                    {
                        if (w == null || ReferenceEquals(w, this)) continue;
                        EmergencyOtpDialog otp = w as EmergencyOtpDialog;
                        if (otp != null) { childOtps.Add(otp); continue; }
                        PinLoginWindow pw = w as PinLoginWindow;
                        if (pw != null) { childPins.Add(pw); continue; }
                        if (w.IsVisible) childWins.Add(w);
                    }
                    for (int ci = 0; ci < childOtps.Count; ci++) { try { childOtps[ci].CancelForSecurityHide(); } catch { } }
                    for (int ci = 0; ci < childWins.Count; ci++) { try { childWins[ci].Close(); } catch { } }
                    for (int ci = 0; ci < childPins.Count; ci++) { try { childPins[ci].CancelForSecurityHide(); } catch { } }
                }
                if (_engine != null && (_engine.IsPinConfigured() || _engine.IsAgentWithoutPin()))
                {
                    _securityLocked = true;
                    _securityHideGen++;
                }
                e.Cancel = true;
                Hide();
                if (_tray != null)
                {
                    _lastBalloonTargetTab = -1;
                    _tray.ShowBalloon(BuildVersion.AppTitle, "Berjalan di System Tray. Klik 2x ikon untuk membuka.", false);
                }
                return;
            }
            if (!_allowFullExit && !_isSelfTest && HasUnsavedFormChanges())
            {
                if (!ModernDialog.Confirm(this, "Perubahan Belum Disimpan", "Perubahan pengaturan belum disimpan. Tetap keluar?"))
                {
                    e.Cancel = true;
                    return;
                }
            }
            if (!_uninstalledDone) FlushAllPendingAutoSavesSync();
            ShutdownCleanResources();
        }

        private void ShutdownCleanResources()
        {
            _isClosingOrDisposed = true;
            if (_wndHwndSource != null)
            {
                try { _wndHwndSource.RemoveHook(WndProcHook); } catch { }
                _wndHwndSource = null;
            }
            if (_wtsRegisteredHwnd != IntPtr.Zero)
            {
                try { NativeWin32.WTSUnRegisterSessionNotification(_wtsRegisteredHwnd); } catch { }
                _wtsRegisteredHwnd = IntPtr.Zero;
            }
            if (_tickTimer != null) _tickTimer.Stop();
            if (_devDebounceTimer != null) _devDebounceTimer.Stop();
            if (_noticeClearTimer != null) _noticeClearTimer.Stop();
            if (_schedSaveTimer != null) _schedSaveTimer.Stop();
            if (_idleSaveTimer != null) _idleSaveTimer.Stop();
            if (_pwrSaveTimer != null) _pwrSaveTimer.Stop();
            if (_localWakeSaveTimer != null) _localWakeSaveTimer.Stop();
            if (_msgSaveTimer != null) _msgSaveTimer.Stop();
            if (_cpSchedSaveTimer != null) _cpSchedSaveTimer.Stop();
            if (_cpIdleSaveTimer != null) _cpIdleSaveTimer.Stop();
            if (_cpPwrSaveTimer != null) _cpPwrSaveTimer.Stop();
            if (_cpWakeSaveTimer != null) _cpWakeSaveTimer.Stop();
            if (_cpMsgSaveTimer != null) _cpMsgSaveTimer.Stop();
            if (_tgAutoSaveTimer != null) _tgAutoSaveTimer.Stop();
            if (_autoUpdateRetryTimer != null) { _autoUpdateRetryTimer.Stop(); _autoUpdateRetryTimer = null; }
            for (int fti = 0; fti < _flashBadgeTimers.Count; fti++)
            {
                try { if (_flashBadgeTimers[fti] != null) _flashBadgeTimers[fti].Stop(); } catch { }
            }
            _flashBadgeTimers.Clear();
            if (_fileAuditor != null) { _fileAuditor.Dispose(); _fileAuditor = null; }
            if (_badUsbGuard != null) { _badUsbGuard.Dispose(); _badUsbGuard = null; }
            try { _engine.DesktopFleetCaptureReceived -= OnDesktopFleetCaptureReceived; } catch { }
            try { _engine.DesktopFleetAlertReceived -= OnDesktopFleetAlertReceived; } catch { }
            try { _engine.ClientAutoUpdateReady -= OnClientAutoUpdateReady; } catch { }
            try { _engine.AgentBackgroundStateChanged -= OnAgentBackgroundStateChanged; } catch { }
            try { Microsoft.Win32.SystemEvents.PowerModeChanged -= OnSystemPowerModeChanged; } catch { }
            try { Microsoft.Win32.SystemEvents.SessionEnding -= OnSystemSessionEnding; } catch { }
            try { _engine.StopFleetHubServer(); } catch { }
            if (_tray != null) { _tray.Dispose(); _tray = null; }
            // V14-M2: Dispose beacon handles WITHOUT calling .Reset(), so an overlapping newly launched GUI's beacon during upgrade is NEVER cleared!
            if (_guiBeacon != null)
            {
                try { _guiBeacon.Dispose(); } catch { }
                _guiBeacon = null;
            }
            if (_guiSessionBeacon != null)
            {
                try { _guiSessionBeacon.Dispose(); } catch { }
                _guiSessionBeacon = null;
            }
            if (_guiBeaconLegacy != null)
            {
                try { _guiBeaconLegacy.Dispose(); } catch { }
                _guiBeaconLegacy = null;
            }
            if (_guiSessionBeaconLegacy != null)
            {
                try { _guiSessionBeaconLegacy.Dispose(); } catch { }
                _guiSessionBeaconLegacy = null;
            }
            if (_showWinSignal != null)
            {
                try { _showWinSignal.Dispose(); } catch { }
                _showWinSignal = null;
            }
            if (_upgradeCloseSignal != null)
            {
                try { _upgradeCloseSignal.Dispose(); } catch { }
                _upgradeCloseSignal = null;
            }
        }

        private void OnSystemPowerModeChanged(object sender, Microsoft.Win32.PowerModeChangedEventArgs e)
        {
            if (_isClosingOrDisposed || e == null) return;
            if (e.Mode == Microsoft.Win32.PowerModes.Suspend)
            {
                _engine.NoteCoordinatorPowerResumedOrSuspended();
                if (_currentState != null && _currentState.FleetRole == "Agent")
                {
                    ThreadPool.QueueUserWorkItem(delegate { if (!_isClosingOrDisposed) { try { _engine.NotifyServerGoingOffline("sleep"); } catch { } } });
                }
            }
            else if (e.Mode == Microsoft.Win32.PowerModes.Resume)
            {
                _engine.NoteCoordinatorPowerResumedOrSuspended();
                _engine.WakeAgentHeartbeatImmediately();
            }
        }

        private void OnSystemSessionEnding(object sender, Microsoft.Win32.SessionEndingEventArgs e)
        {
            if (_isClosingOrDisposed || e == null) return;
            if (e.Reason == Microsoft.Win32.SessionEndReasons.SystemShutdown &&
                _currentState != null && _currentState.FleetRole == "Agent")
            {
                _engine.NotifyServerGoingOffline("shutdown");
            }
        }

        private void OnAgentBackgroundStateChanged()
        {
            if (_isClosingOrDisposed) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                if (_isClosingOrDisposed) return;
                try
                {
                    UsbFileAuditor fa = _fileAuditor;
                    if (fa != null && !_isClosingOrDisposed)
                    {
                        try { fa.SyncMountedUsbDrives(); } catch { }
                    }
                    if (_isClosingOrDisposed) return;
                    DashboardState stBg = _engine.GetDashboardData();
                    if (_isClosingOrDisposed) return;
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_isClosingOrDisposed) return;
                        BadUsbGuard bu = _badUsbGuard;
                        if (bu != null)
                        {
                            try { bu.SyncProtectionState(stBg.AntiBadUsbEnabled); } catch { }
                        }
                        if (!_isBusy && !_isClosingOrDisposed) BindDashboardState(stBg);
                    }));
                }
                catch { }
            });
        }

        private bool VerifyPinForTrayAction()
        {
            if (_engine.IsAgentWithoutPin())
            {
                if (_tray != null)
                {
                    _tray.ShowBalloon(BuildVersion.AppTitle, "PC Klien dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk membuka pengaturan lokal.", true);
                }
                return false;
            }
            if (!_engine.IsPinRequired()) return true;
            if (_isPinDialogOpen) return false;
            if (_securityHidePending) TryApplySecurityHide();
            int preHideGen = _securityHideGen;
            bool pinOk = false;
            _isPinDialogOpen = true;
            try
            {
                PinLoginWindow login = new PinLoginWindow(_engine, true);
                login.ShowDialog();
                if (login.UnlockedUsbOnlyViaOtp)
                {
                    try
                    {
                        BindDashboardState(_engine.GetDashboardData());
                        if (_tray != null) _tray.ShowBalloon(BuildVersion.AppTitle, "Kunci USB dibuka sementara 15 menit (PIN Sementara).", false);
                    }
                    catch { }
                    return false;
                }
                // V17-H6: If Win+L / idle lock / Server PIN-off fired TryApplySecurityHide while PinLoginWindow or its child modal was open, abort unlock
                if (_securityHideGen != preHideGen || _securityHidePending)
                {
                    _securityLocked = true;
                    return false;
                }
                if (!login.Authenticated || _engine.IsAgentWithoutPin())
                {
                    if (_engine.IsAgentWithoutPin() && _tray != null)
                    {
                        _tray.ShowBalloon(BuildVersion.AppTitle, "PC Klien dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk membuka pengaturan lokal.", true);
                    }
                    return false;
                }
                pinOk = true;
                return true;
            }
            finally
            {
                _isPinDialogOpen = false;
                if (!pinOk && _securityHidePending) TryApplySecurityHide();
            }
        }

        private void RestoreFromTray()
        {
            if (IsVisible && WindowState != WindowState.Minimized)
            {
                Activate();
                return;
            }
            if (!VerifyPinForTrayAction()) return;

            _securityLocked = false;
            _securityHidePending = false;
            Show();
            WindowState = WindowState.Normal;
            Activate();
            if (_isBusy)
            {
                ShowTransientNotice("Sedang menyelesaikan perintah latar belakang...", UiTheme.AmberFg, false);
            }
            else
            {
                RunAsync("Memperbarui...", delegate { }, "");
            }
            DesktopFleetCaptureResult pendCap = _pendingCaptureResult;
            _pendingCaptureResult = null;
            bool capFresh = (DateTime.UtcNow - _pendingCaptureUtc).TotalMinutes <= 10.0;
            bool stillCoordinator = _currentState != null && _currentState.FleetRole == "Coordinator";
            if (pendCap != null && capFresh && stillCoordinator) OnDesktopFleetCaptureReceived(pendCap);
        }

        private void RefreshDashboardDataAsync()
        {
            if (_isClosingOrDisposed || _isBusy) return;
            long gen = Interlocked.Increment(ref _dashBgRefreshGen);
            ThreadPool.QueueUserWorkItem(delegate
            {
                if (_isClosingOrDisposed || Interlocked.Read(ref _dashBgRefreshGen) != gen) return;
                DashboardState snap = null;
                try { snap = _engine.GetDashboardData(); }
                catch { return; }
                if (snap == null || _isClosingOrDisposed || Interlocked.Read(ref _dashBgRefreshGen) != gen) return;
                try
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_isClosingOrDisposed || _isBusy || Interlocked.Read(ref _dashBgRefreshGen) != gen) return;
                        try { BindDashboardState(snap); } catch { }
                    }));
                }
                catch { }
            });
        }

        private void HandleTrayBalloonClicked()
        {
            int targetTab = _lastBalloonTargetTab;
            string targetDev = _lastBalloonTargetDeviceId;
            _lastBalloonTargetTab = -1;
            _lastBalloonTargetDeviceId = string.Empty;

            RestoreFromTray();
            if (!IsVisible || WindowState == WindowState.Minimized) return;

            if (targetTab == TabClients && _currentState != null && _currentState.FleetRole == "Coordinator")
            {
                if (!string.IsNullOrEmpty(targetDev)) _clientSelectedDeviceId = targetDev;
                SwitchTab(TabClients);
                RefreshFleetClientsFromLiveHub();
            }
            else if (targetTab == TabLogs)
            {
                SwitchTab(TabLogs);
                SwitchLogSubView(0);
                RefreshDashboardDataAsync();
            }
        }

        private void HandleTrayQuickAction(string code)
        {
            bool isAgent = _engine.IsAgentRoleActive();

            if (_engine.IsAgentWithoutPin())
            {
                if (_tray != null)
                {
                    _tray.ShowBalloon(BuildVersion.AppTitle, "PC Klien dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk kendali lokal atau keluar aplikasi.", true);
                }
                return;
            }

            if (code == "PresetFull")
            {
                if (isAgent && !VerifyPinForTrayAction()) return;
                RunTrayBgAction("Mode Ketat aktif", delegate { _engine.ApplyPreset("Full"); });
                return;
            }

            bool needPin = true;
            if (!isAgent && (code == "PresetSafe" || code == "PresetReadOnly"))
            {
                DashboardState liveSt = null;
                try { liveSt = _engine.GetDashboardData(); } catch { }
                if (liveSt != null &&
                    liveSt.LiveMode == "Open" &&
                    !liveSt.TimedUnlockActive &&
                    !liveSt.MasterKeyUnlockActive)
                {
                    needPin = false;
                }
            }
            if (needPin && !VerifyPinForTrayAction()) return;

            if (code == "PresetSafe")
            {
                RunTrayBgAction("Mode Kantor / Ujian aktif", delegate { _engine.ApplyPreset("Safe"); });
            }
            else if (code == "PresetReadOnly")
            {
                RunTrayBgAction("Mode Tempat Print aktif", delegate { _engine.ApplyPreset("ReadOnly"); });
            }
            else if (code == "Timed15")
            {
                RunTrayBgAction("Dibuka sementara 15 menit", delegate { _engine.StartTimedUnlock(15); });
            }
            else if (code == "UnlockAll")
            {
                RunTrayBgAction("Semua kunci USB dibuka", delegate { _engine.UnlockAll(); });
            }
            else if (code == "ExitApp")
            {
                // V13-H12: Never kill MainWindow in the middle of an exclusive background operation (Install/Uninstall/Import/Save)
                if (_isBusy)
                {
                    if (_tray != null) _tray.ShowBalloon(BuildVersion.AppTitle, "Tunggu proses selesai sebelum keluar...", false);
                    return;
                }
                if (!_isSelfTest && HasUnsavedFormChanges())
                {
                    // V9-M18: PIN was already verified above; unlock _securityLocked before showing the window so cancelling ExitApp never strands _securityLocked=true while visible!
                    _securityLocked = false;
                    _securityHidePending = false;
                    if (!IsVisible || WindowState == WindowState.Minimized)
                    {
                        Show();
                        WindowState = WindowState.Normal;
                        Activate();
                    }
                    if (!ModernDialog.Confirm(this, "Perubahan Belum Disimpan", "Perubahan pengaturan belum disimpan. Tetap keluar?"))
                    {
                        DesktopFleetCaptureResult pendCapExit = _pendingCaptureResult;
                        _pendingCaptureResult = null;
                        bool capFreshExit = (DateTime.UtcNow - _pendingCaptureUtc).TotalMinutes <= 10.0;
                        bool stillCoordExit = _currentState != null && _currentState.FleetRole == "Coordinator";
                        if (pendCapExit != null && capFreshExit && stillCoordExit) OnDesktopFleetCaptureReceived(pendCapExit);
                        return;
                    }
                }
                FlushAllPendingAutoSavesSync();
                _allowFullExit = true;
                Close();
                if (Application.Current != null) Application.Current.Shutdown(0);
            }
        }

        private void RunTrayBgAction(string doneNotice, Action work)
        {
            if (_isClosingOrDisposed) return;
            // V12-M17: Never execute concurrent tray mutations while MainWindow is executing an exclusive action (Uninstall/Import/Save)
            if (_isBusy)
            {
                if (_tray != null) _tray.ShowBalloon(BuildVersion.AppTitle, "Tunggu proses sebelumnya selesai...", false);
                return;
            }
            if (IsVisible)
            {
                RunAsync("Memproses...", work, doneNotice);
                return;
            }
            // V13-H12 / V14-M15: Set _isBusy AND IsEnabled=false while hidden tray action runs so restoring window mid-action stays consistent
            _isBusy = true;
            IsEnabled = false;
            Task.Factory.StartNew(delegate
            {
                try
                {
                    work();
                    DashboardState st = _engine.GetDashboardData();
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        _isBusy = false;
                        IsEnabled = true;
                        if (_isClosingOrDisposed) return;
                        BindDashboardState(st);
                        if (IsVisible) ShowTransientNotice(doneNotice, UiTheme.GreenFg, true);
                        if (_tray != null) _tray.ShowBalloon(BuildVersion.AppTitle, doneNotice, false);
                    }));
                }
                catch (Exception ex)
                {
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        _isBusy = false;
                        IsEnabled = true;
                        if (_isClosingOrDisposed) return;
                        if (IsVisible) ShowTransientNotice("Gagal: " + ex.Message, UiTheme.RedFg, true);
                        if (_tray != null) _tray.ShowBalloon(BuildVersion.AppTitle, "Gagal menjalankan perintah: " + ex.Message, true);
                    }));
                }
            });
        }

        // ====================================================================
        // MASTER SHELL (CONTINUOUS 52PX TOP BAND + ALIGNED SIDEBAR)
        // ====================================================================

        private void BuildLayout()
        {
            Grid root = new Grid();
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(236) });
            root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(60) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // 1. Top-Left Sidebar Brand Cell (Exact 56px height, continuous bottom border with Main Header)
            Border sideTop = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 1, 1),
                Padding = new Thickness(14, 0, 14, 0)
            };

            DockPanel brandDock = new DockPanel { VerticalAlignment = VerticalAlignment.Center };

            Border mark = new Border
            {
                Width = 30,
                Height = 30,
                CornerRadius = new CornerRadius(7),
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderCard,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = UiIcons.Make(UiIcons.Lock, 14.5, UiTheme.TextWhite, 2.0)
            };
            DockPanel.SetDock(mark, Dock.Left);
            brandDock.Children.Add(mark);

            StackPanel brandTextStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            brandTextStack.Children.Add(new TextBlock
            {
                Text = "USB Lock Management",
                Foreground = UiTheme.TextWhite,
                FontSize = 13.5,
                FontWeight = FontWeights.Bold
            });

            StackPanel subBrandLine = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 1, 0, 0) };
            subBrandLine.Children.Add(new TextBlock { Text = "By Daysproject", Foreground = UiTheme.TextMuted, FontSize = 11 });
            subBrandLine.Children.Add(new TextBlock { Text = "  ·  ", Foreground = UiTheme.TextDim, FontSize = 11, FontWeight = FontWeights.Bold });
            subBrandLine.Children.Add(new TextBlock { Text = BuildVersion.Short, Foreground = UiTheme.TextBody, FontSize = 11, FontWeight = FontWeights.SemiBold });
            brandTextStack.Children.Add(subBrandLine);

            brandDock.Children.Add(brandTextStack);

            sideTop.Child = brandDock;
            Grid.SetRow(sideTop, 0);
            Grid.SetColumn(sideTop, 0);
            root.Children.Add(sideTop);

            // 2. Top-Right Main Header Cell (Exact 56px height, uniform 30px right controls)
            Border mainTop = new Border
            {
                Background = UiTheme.BgHeader,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(24, 0, 24, 0)
            };

            DockPanel topDock = new DockPanel { VerticalAlignment = VerticalAlignment.Center };

            StackPanel rightActions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(rightActions, Dock.Right);

            _headerRoleBadge = UiTheme.MakeStatusBadge(out _headerRoleDot, out _headerRoleText);
            _headerRoleBadge.Background = UiTheme.BgCardAlt;
            _headerRoleBadge.BorderBrush = UiTheme.BorderCard;
            _headerRoleBadge.Height = 30;
            _headerRoleBadge.Padding = new Thickness(11, 0, 11, 0);
            _headerRoleBadge.Margin = new Thickness(0, 0, 8, 0);
            _headerRoleBadge.Cursor = Cursors.Hand;
            _headerRoleText.Text = "Mandiri";
            _headerRoleBadge.MouseEnter += delegate { _headerRoleBadge.Background = UiTheme.BgCard; _headerRoleBadge.BorderBrush = UiTheme.BorderStrong; };
            _headerRoleBadge.MouseLeave += delegate { _headerRoleBadge.Background = UiTheme.BgCardAlt; _headerRoleBadge.BorderBrush = UiTheme.BorderCard; };
            _headerRoleBadge.MouseLeftButtonDown += delegate
            {
                string r = _currentState != null ? UsbEngine.NormalizeFleetRole(_currentState.FleetRole) : "Standalone";
                SwitchTab(r == "Coordinator" ? TabClients : TabNetwork);
            };
            rightActions.Children.Add(_headerRoleBadge);

            _headerModeBadge = UiTheme.MakeStatusBadge(out _headerModeDot, out _headerModeText);
            _headerModeBadge.Height = 30;
            _headerModeBadge.Padding = new Thickness(11, 0, 11, 0);
            _headerModeBadge.Margin = new Thickness(0, 0, 8, 0);
            rightActions.Children.Add(_headerModeBadge);

            _btnRefreshTop = UiTheme.MakeSecondaryButton(null, new Thickness(0));
            _btnRefreshTop.Width = 30;
            _btnRefreshTop.Height = 30;
            _btnRefreshTop.Content = UiIcons.Make(UiIcons.Refresh, 13.5, UiTheme.TextMuted, 2.0);
            _btnRefreshTop.ToolTip = "Segarkan (F5)";
            _btnRefreshTop.Click += delegate { RunAsync("Memperbarui...", delegate { }, "Diperbarui"); };
            rightActions.Children.Add(_btnRefreshTop);

            topDock.Children.Add(rightActions);

            StackPanel leftHdr = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 16, 0) };
            Grid titleRow = new Grid { VerticalAlignment = VerticalAlignment.Center };
            titleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            titleRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            _pageTitleText = new TextBlock
            {
                Text = "Kontrol Akses",
                Foreground = UiTheme.TextWhite,
                FontSize = 15,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(_pageTitleText, 0);
            titleRow.Children.Add(_pageTitleText);

            _headerNoticeText = new TextBlock
            {
                Text = string.Empty,
                Foreground = UiTheme.TextDim,
                FontSize = 11.5,
                Margin = new Thickness(12, 1, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(_headerNoticeText, 1);
            titleRow.Children.Add(_headerNoticeText);
            leftHdr.Children.Add(titleRow);

            _pageSubtitleText = new TextBlock
            {
                Text = "Atur mode kunci cepat, saklar perangkat USB, dan buka sementara untuk PC ini.",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(0, 2, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            leftHdr.Children.Add(_pageSubtitleText);
            topDock.Children.Add(leftHdr);

            mainTop.Child = topDock;
            Grid.SetRow(mainTop, 0);
            Grid.SetColumn(mainTop, 1);
            root.Children.Add(mainTop);

            // 3. Sidebar Navigation Body (workflow-grouped: Proteksi -> Pemantauan -> Pengaturan + Tentang pinned at bottom)
            Border sideBody = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 1, 0),
                Padding = new Thickness(10, 10, 10, 10)
            };

            DockPanel sideDock = new DockPanel { LastChildFill = true };

            // Bottom pinned footer: Tentang
            StackPanel sideFooter = new StackPanel();
            sideFooter.Children.Add(new Border
            {
                Height = 1,
                Background = UiTheme.BorderSubtle,
                Margin = new Thickness(4, 4, 4, 8)
            });
            Border aboutNav = MakeNavItem(TabAbout, UiIcons.Info, "Tentang");
            aboutNav.Margin = new Thickness(0);
            sideFooter.Children.Add(aboutNav);
            DockPanel.SetDock(sideFooter, Dock.Bottom);
            sideDock.Children.Add(sideFooter);

            // Top scrollable workflow groups
            StackPanel navStack = new StackPanel();

            _navServerSection = new StackPanel { Visibility = Visibility.Collapsed };
            _navServerSection.Children.Add(MakeNavSectionHeader("SERVER LAN", true));
            Border clientsNav = MakeNavItem(TabClients, UiIcons.Monitor, "Daftar Klien");
            clientsNav.Visibility = Visibility.Collapsed;
            _navServerSection.Children.Add(clientsNav);
            Border clientPolNav = MakeNavItem(TabClientPolicy, UiIcons.Shield, "Kebijakan Klien");
            clientPolNav.Visibility = Visibility.Collapsed;
            _navServerSection.Children.Add(clientPolNav);
            navStack.Children.Add(_navServerSection);

            _hdrProtSection = MakeNavSectionHeader("PROTEKSI", true);
            navStack.Children.Add(_hdrProtSection);
            navStack.Children.Add(MakeNavItem(TabControl,    UiIcons.Sliders,       "Kontrol Akses"));
            navStack.Children.Add(MakeNavItem(TabWhitelist,  UiIcons.UsbPort,       "Perangkat Terhubung"));
            navStack.Children.Add(MakeNavItem(TabAutomation, UiIcons.Clock,         "Penjadwalan Otomatis"));
            navStack.Children.Add(MakeNavItem(TabSystem,     UiIcons.Cpu,           "Pengaturan Sistem"));

            navStack.Children.Add(MakeNavSectionHeader("PEMANTAUAN", false));
            navStack.Children.Add(MakeNavItem(TabStatus,     UiIcons.Activity,      "Status & Port"));
            navStack.Children.Add(MakeNavItem(TabLogs,       UiIcons.FileText,      "Log Aktivitas"));

            navStack.Children.Add(MakeNavSectionHeader("PENGATURAN", false));
            navStack.Children.Add(MakeNavItem(TabNetwork,    UiIcons.Globe,         "Jaringan LAN"));
            navStack.Children.Add(MakeNavItem(TabTelegram,   UiIcons.MessageCircle, "Bot Telegram"));
            navStack.Children.Add(MakeNavItem(TabPin,        UiIcons.Key,           "PIN & Akses"));

            ScrollViewer navScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = navStack
            };
            sideDock.Children.Add(navScroll);

            sideBody.Child = sideDock;
            Grid.SetRow(sideBody, 1);
            Grid.SetColumn(sideBody, 0);
            root.Children.Add(sideBody);

            // 4. Main Pages Host
            Grid pageHost = new Grid();
            _pages[TabControl]    = BuildControlPage();
            _pages[TabWhitelist]  = BuildWhitelistPage();
            _pages[TabAutomation] = BuildAutomationPage();
            _pages[TabSystem]     = BuildSystemLockAndGuardPage();
            _pages[TabClients]    = BuildClientsPage();
            _pages[TabStatus]     = BuildStatusPage();
            _pages[TabLogs]       = BuildLogPage();
            _pages[TabNetwork]    = BuildFleetPage();
            _pages[TabTelegram]   = BuildTelegramPage();
            _pages[TabPin]          = BuildPinAndBackupPage();
            _pages[TabAbout]        = BuildAboutPage();
            _pages[TabClientPolicy] = BuildClientPolicyPage();

            for (int i = 0; i < _pages.Length; i++) pageHost.Children.Add(_pages[i]);
            Grid.SetRow(pageHost, 1);
            Grid.SetColumn(pageHost, 1);
            root.Children.Add(pageHost);

            Content = root;
        }

        private static TextBlock MakeNavSectionHeader(string text, bool isFirst)
        {
            return new TextBlock
            {
                Text = text,
                Foreground = UiTheme.TextDim,
                FontSize = 10,
                FontWeight = FontWeights.SemiBold,
                Margin = isFirst ? new Thickness(11, 2, 10, 5) : new Thickness(11, 13, 10, 5)
            };
        }

        private Border MakeNavItem(int idx, string iconData, string label)
        {
            Border card = new Border
            {
                Height = 33,
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                BorderBrush = Brushes.Transparent,
                Background = Brushes.Transparent,
                Margin = new Thickness(0, 0, 0, 2),
                Padding = new Thickness(0),
                Cursor = Cursors.Hand
            };

            Grid itemGrid = new Grid();

            Border activeBar = new Border
            {
                Width = 3,
                Height = 16,
                CornerRadius = new CornerRadius(0, 2, 2, 0),
                Background = UiTheme.TextWhite,
                HorizontalAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            itemGrid.Children.Add(activeBar);

            DockPanel dock = new DockPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(11, 0, 10, 0) };

            System.Windows.Shapes.Path icoPath = new System.Windows.Shapes.Path
            {
                Data = Geometry.Parse(iconData),
                Stroke = UiTheme.TextDim,
                StrokeThickness = 1.85,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                StrokeLineJoin = PenLineJoin.Round
            };
            Canvas c = new Canvas { Width = 24, Height = 24 };
            c.Children.Add(icoPath);
            Viewbox vb = new Viewbox { Width = 14.5, Height = 14.5, Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center, Child = c };
            DockPanel.SetDock(vb, Dock.Left);
            dock.Children.Add(vb);

            if (idx == TabClients)
            {
                _txtNavPending = new TextBlock
                {
                    Text = "0",
                    FontSize = 10.5,
                    FontWeight = FontWeights.Bold,
                    Foreground = UiTheme.AmberFg,
                    VerticalAlignment = VerticalAlignment.Center
                };
                _badgeNavPending = new Border
                {
                    Background = UiTheme.AmberBg,
                    BorderBrush = UiTheme.AmberBd,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(6, 1, 6, 1),
                    VerticalAlignment = VerticalAlignment.Center,
                    Visibility = Visibility.Collapsed,
                    Child = _txtNavPending
                };
                DockPanel.SetDock(_badgeNavPending, Dock.Right);
                dock.Children.Add(_badgeNavPending);
            }

            TextBlock lbl = new TextBlock
            {
                Text = label,
                FontSize = 12.5,
                FontWeight = FontWeights.Medium,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            dock.Children.Add(lbl);

            itemGrid.Children.Add(dock);
            card.Child = itemGrid;
            card.MouseLeftButtonDown += delegate { SwitchTab(idx); };
            card.MouseEnter += delegate
            {
                if (_pages[idx] != null && _pages[idx].Visibility != Visibility.Visible)
                {
                    card.Background = UiTheme.BgCardAlt;
                    lbl.Foreground = UiTheme.TextBody;
                    icoPath.Stroke = UiTheme.TextMuted;
                }
            };
            card.MouseLeave += delegate
            {
                if (_pages[idx] != null && _pages[idx].Visibility != Visibility.Visible)
                {
                    card.Background = Brushes.Transparent;
                    lbl.Foreground = UiTheme.TextMuted;
                    icoPath.Stroke = UiTheme.TextDim;
                }
            };

            _navCards[idx] = card;
            _navActiveBars[idx] = activeBar;
            _navIconPaths[idx] = icoPath;
            _navLabels[idx] = lbl;
            return card;
        }

        private bool RejectIfAgentWithoutPin()
        {
            if (!_isSelfTest && _engine != null && _engine.IsAgentWithoutPin())
            {
                ShowTransientNotice("Pengaturan dikunci Server LAN (PIN Pengaman nonaktif)", UiTheme.AmberFg, true);
                return true;
            }
            return false;
        }

        private void OnTimedUnlockMenuClick(object sender, RoutedEventArgs e)
        {
            if (RejectIfAgentWithoutPin()) return;
            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());

            int[] mins = new int[] { 5, 15, 30, 60 };
            foreach (int m in mins)
            {
                int dur = m;
                MenuItem mi = new MenuItem();
                mi.Header = string.Format("Buka {0} menit (kunci otomatis)", dur);
                mi.Click += delegate
                {
                    RunAsync(
                        string.Format("Membuka {0} menit...", dur),
                        delegate { _engine.StartTimedUnlock(dur); },
                        string.Format("Dibuka sementara {0} menit", dur));
                };
                cm.Items.Add(mi);
            }

            if (_currentState != null && _currentState.TimedUnlockActive)
            {
                cm.Items.Add(new Separator());
                MenuItem miStop = new MenuItem
                {
                    Header = "Kunci kembali sekarang",
                    Foreground = UiTheme.RedFg,
                    FontWeight = FontWeights.SemiBold
                };
                miStop.Click += delegate
                {
                    RunAsync("Mengunci kembali...", delegate { _engine.FinishTimedUnlockNow(); }, "USB dikunci kembali");
                };
                cm.Items.Add(miStop);
            }

            TrackContextMenuSet(_openMiscMenus, cm);
            cm.PlacementTarget = _btnTimedPreset;
            cm.IsOpen = true;
        }

    }
}
