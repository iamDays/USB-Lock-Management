// UI/MainWindow.ClientPolicy.cs - Server Client Policy Page (Default & Per-Group 7 Sub-Tabs)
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
    internal sealed partial class MainWindow
    {
        // ====================================================================
        // TAB 11: KEBIJAKAN KLIEN (KHUSUS MODE SERVER — TERPISAH DARI PC SERVER)
        // ====================================================================

        private UIElement BuildClientPolicyPage()
        {
            DockPanel page = new DockPanel { Margin = new Thickness(24, 14, 24, 16) };

            // 1. Responsive Sub-Tab Bar + Group Scope Selector (single-row on wide monitors, wraps cleanly at 1040px without clipping)
            _btnCpGroupScope = UiTheme.MakeIconButton(UiIcons.Globe, "Target: Default", true, UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd, new Thickness(10, 0, 9, 0));
            _btnCpGroupScope.Height = 32;
            _btnCpGroupScope.FontSize = 12;
            _btnCpGroupScope.MaxWidth = 230;
            _btnCpGroupScope.VerticalAlignment = VerticalAlignment.Center;
            _btnCpGroupScope.ToolTip = "Pilih cakupan kebijakan: Default (semua klien) atau kustom per Grup";
            _btnCpGroupScope.Click += OnCpGroupScopeMenuClick;

            _btnCpSubAccess = UiTheme.MakeSegmentBtn("Kontrol Akses", 82);
            _btnCpSubAccess.Click += delegate { SwitchClientPolicySubView(6); };
            _btnCpSubWl = UiTheme.MakeSegmentBtn("Whitelist & Blacklist", 114);
            _btnCpSubWl.Click += delegate { SwitchClientPolicySubView(1); };
            _btnCpSubSched = UiTheme.MakeSegmentBtn("Jadwal & Auto-Lock", 110);
            _btnCpSubSched.Click += delegate { SwitchClientPolicySubView(2); };
            _btnCpSubPower = UiTheme.MakeSegmentBtn("Daya PC", 56);
            _btnCpSubPower.Click += delegate { SwitchClientPolicySubView(5); };
            _btnCpSubMsg = UiTheme.MakeSegmentBtn("Pesan Layar", 76);
            _btnCpSubMsg.Click += delegate { SwitchClientPolicySubView(7); };
            _btnCpSubSys = UiTheme.MakeSegmentBtn("Pengaturan Sistem", 108);
            _btnCpSubSys.Click += delegate { SwitchClientPolicySubView(3); };
            _btnCpSubTools = UiTheme.MakeSegmentBtn("Kunci Alat Windows", 114);
            _btnCpSubTools.Click += delegate { SwitchClientPolicySubView(4); };
            Button[] cpSubBtns = new Button[] { _btnCpSubAccess, _btnCpSubWl, _btnCpSubSched, _btnCpSubPower, _btnCpSubMsg, _btnCpSubSys, _btnCpSubTools };
            for (int cbi = 0; cbi < cpSubBtns.Length; cbi++) cpSubBtns[cbi].Padding = new Thickness(7, 4.5, 7, 4.5);

            Border cpSeg = UiTheme.WrapSegmentedGroup(_btnCpSubAccess, _btnCpSubWl, _btnCpSubSched, _btnCpSubPower, _btnCpSubMsg, _btnCpSubSys, _btnCpSubTools);
            cpSeg.HorizontalAlignment = HorizontalAlignment.Left;
            ScrollViewer cpSegScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                HorizontalAlignment = HorizontalAlignment.Left,
                Content = cpSeg
            };
            _cpSegBar = cpSegScroll;
            _cpTopBarGrid = BuildResponsiveToolbarGrid(cpSegScroll, _btnCpGroupScope, new Thickness(0, 0, 0, 10));
            DockPanel.SetDock(_cpTopBarGrid, Dock.Top);
            page.Children.Add(_cpTopBarGrid);

            // 1b. Compact Group Scope Status & Action Strip (hidden in Default mode)
            _cpGroupBanner = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderCard,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(14, 6, 10, 6),
                Margin = new Thickness(0, 0, 0, 8),
                Visibility = Visibility.Collapsed
            };
            DockPanel cpBannerDock = new DockPanel();
            _btnCpGroupAction = UiTheme.MakePrimaryButton("Kustomisasi Grup Ini", new Thickness(12, 0, 12, 0));
            _btnCpGroupAction.Height = 26;
            _btnCpGroupAction.FontSize = 11.5;
            _btnCpGroupAction.VerticalAlignment = VerticalAlignment.Center;
            _btnCpGroupAction.Click += OnCpGroupBannerActionClick;
            DockPanel.SetDock(_btnCpGroupAction, Dock.Right);
            cpBannerDock.Children.Add(_btnCpGroupAction);

            _txtCpGroupBanner = new TextBlock
            {
                Text = string.Empty,
                Foreground = UiTheme.TextBody,
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            cpBannerDock.Children.Add(_txtCpGroupBanner);
            _cpGroupBanner.Child = cpBannerDock;
            DockPanel.SetDock(_cpGroupBanner, Dock.Top);
            page.Children.Add(_cpGroupBanner);

            // 2. Sub-Views Host (100% per-group scoped)
            Grid subHost = new Grid();
            _viewCpAccess = BuildClientPolicyAccessSubView();
            _viewCpWl = BuildClientPolicyWlSubView();
            _viewCpSched = BuildClientPolicySchedSubView();
            _viewCpPower = BuildClientPolicyPowerSubView();
            _viewCpMsg = BuildClientPolicyMsgSubView();
            _viewCpSys = BuildClientPolicySysSubView();
            _viewCpTools = BuildClientPolicyToolsSubView();

            subHost.Children.Add(_viewCpAccess);
            subHost.Children.Add(_viewCpWl);
            subHost.Children.Add(_viewCpSched);
            subHost.Children.Add(_viewCpPower);
            subHost.Children.Add(_viewCpMsg);
            subHost.Children.Add(_viewCpSys);
            subHost.Children.Add(_viewCpTools);
            page.Children.Add(subHost);

            SwitchClientPolicySubView(6);
            return page;
        }

        private UIElement BuildClientPolicyAccessSubView()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(0), 660, Visibility.Collapsed);

            // Info strip shown only when ScheduleEnabled is active for the selected target
            _cpAccessSchedNote = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.AmberBd,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 12),
                Visibility = Visibility.Collapsed
            };
            DockPanel schedNoteDock = new DockPanel();
            Border schedNoteIco = new Border { Margin = new Thickness(0, 0, 9, 0), VerticalAlignment = VerticalAlignment.Center, Child = UiIcons.Make(UiIcons.Clock, 13.5, UiTheme.AmberFg, 1.9) };
            DockPanel.SetDock(schedNoteIco, Dock.Left);
            schedNoteDock.Children.Add(schedNoteIco);
            schedNoteDock.Children.Add(new TextBlock
            {
                Text = "Jadwal USB aktif untuk target ini. Mode USB klien mengikuti jam di tab Jadwal & Auto-Lock.",
                Foreground = UiTheme.TextBody,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center
            });
            _cpAccessSchedNote.Child = schedNoteDock;
            main.Children.Add(_cpAccessSchedNote);

            // Identical layout to local Kontrol Akses: Paket Cepat (3 cards) + Atur per Perangkat (6 device rows)
            StackPanel bodyPanel = main;

            DockPanel presetHdr = new DockPanel { Margin = new Thickness(2, 0, 0, 8) };
            _txtCpAccessModeBadge = new TextBlock
            {
                Text = "Belum Diatur",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(12, 0, 2, 0)
            };
            DockPanel.SetDock(_txtCpAccessModeBadge, Dock.Right);
            presetHdr.Children.Add(_txtCpAccessModeBadge);
            presetHdr.Children.Add(new TextBlock { Text = "Paket Cepat", Foreground = UiTheme.TextMuted, FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
            bodyPanel.Children.Add(presetHdr);

            Grid presetGrid = new Grid { Margin = new Thickness(0, 0, 0, 16) };
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _cardCpDefFull = MakePresetCard(
                UiIcons.Lock,
                "Mode Ketat",
                "Total",
                "Mati",  UiTheme.RedFg,   "Flashdisk, SD, CD, HP, Tether & Port kosong",
                "Hidup", UiTheme.GreenFg, "Keyboard, Mouse & Whitelist",
                out _btnCpDefFull,
                delegate { SaveClientPolicyDefaultModeUi("Full", "Mode Ketat"); }
            );
            Grid.SetColumn(_cardCpDefFull, 0);
            presetGrid.Children.Add(_cardCpDefFull);

            _cardCpDefSafe = MakePresetCard(
                UiIcons.ShieldCheck,
                "Mode Kantor / Ujian",
                "Standar",
                "Mati",  UiTheme.RedFg,   "Flashdisk, SD, CD, Transfer HP & Tether",
                "Hidup", UiTheme.GreenFg, "Headset, Webcam, Printer & Cas HP",
                out _btnCpDefSafe,
                delegate { SaveClientPolicyDefaultModeUi("Safe", "Mode Kantor / Ujian"); }
            );
            Grid.SetColumn(_cardCpDefSafe, 2);
            presetGrid.Children.Add(_cardCpDefSafe);

            _cardCpDefPrint = MakePresetCard(
                UiIcons.HardDrive,
                "Mode Tempat Print",
                "Baca Saja",
                "Baca",  UiTheme.AmberFg, "Flashdisk & Kartu SD (tanpa salin keluar)",
                "Mati",  UiTheme.RedFg,   "Transfer HP, Tether & WiFi USB",
                out _btnCpDefPrint,
                delegate { SaveClientPolicyDefaultModeUi("ReadOnly", "Mode Tempat Print"); }
            );
            Grid.SetColumn(_cardCpDefPrint, 4);
            presetGrid.Children.Add(_cardCpDefPrint);

            bodyPanel.Children.Add(presetGrid);
            bodyPanel.Children.Add(MakeSectionHeader("Atur per Perangkat"));

            UIElement[] cpHwRows = new UIElement[]
            {
                MakeCpStorageGroupRow(),
                MakeBinaryGroupRow(
                    UiIcons.Smartphone,
                    "Kabel Data HP (MTP / ADB)",
                    "Transfer file Android, iPhone, dan USB Debugging",
                    "Buka", "Kunci",
                    out _btnCpMtpOpen, out _btnCpMtpLock,
                    delegate { SaveClientPolicyDefaultModuleUi("Mtp", "Open", "Kabel Data HP dibuka"); },
                    delegate { SaveClientPolicyDefaultModuleUi("Mtp", "Locked", "Kabel Data HP dikunci"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Globe,
                    "Internet USB",
                    "Tethering HP, modem MiFi, dan USB LAN",
                    "Buka", "Kunci",
                    out _btnCpTetOpen, out _btnCpTetLock,
                    delegate { SaveClientPolicyDefaultModuleUi("Tether", "Open", "Internet USB dibuka"); },
                    delegate { SaveClientPolicyDefaultModuleUi("Tether", "Locked", "Internet USB dikunci"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Wifi,
                    "WiFi & Bluetooth USB",
                    "Dongle WiFi dan tethering/transfer Bluetooth",
                    "Buka", "Kunci",
                    out _btnCpWifiOpen, out _btnCpWifiLock,
                    delegate { SaveClientPolicyDefaultModuleUi("WifiBt", "Open", "WiFi & Bluetooth dibuka"); },
                    delegate { SaveClientPolicyDefaultModuleUi("WifiBt", "Locked", "WiFi & Bluetooth dikunci"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Disc,
                    "Drive CD / DVD",
                    "Drive optik internal dan eksternal",
                    "Buka", "Kunci",
                    out _btnCpCdOpen, out _btnCpCdLock,
                    delegate { SaveClientPolicyDefaultModuleUi("CdRom", "Open", "Drive CD/DVD dibuka"); },
                    delegate { SaveClientPolicyDefaultModuleUi("CdRom", "Locked", "Drive CD/DVD dikunci"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.UsbPort,
                    "Port USB Kosong",
                    "Tolak perangkat baru di luar Keyboard, Mouse & Whitelist",
                    "Buka", "Kunci",
                    out _btnCpPortOpen, out _btnCpPortLock,
                    delegate { SaveClientPolicyDefaultModuleUi("PortNew", "Open", "Port USB dinyalakan"); },
                    delegate { SaveClientPolicyDefaultModuleUi("PortNew", "Locked", "Port USB kosong dimatikan"); }
                )
            };
            bodyPanel.Children.Add(UiTheme.MakeInsetGroup(cpHwRows, new Thickness(0)));

            sv.Content = main;
            return sv;
        }

        private UIElement MakeCpStorageGroupRow()
        {
            Border row = new Border { Padding = new Thickness(15, 8.5, 15, 8.5), Background = Brushes.Transparent };
            DockPanel dock = new DockPanel();

            Border chip = UiIcons.MakeSubtleChip(UiIcons.HardDrive, 31, 15, UiTheme.TextMuted);
            chip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(chip, Dock.Left);
            dock.Children.Add(chip);

            _btnCpStOpen = UiTheme.MakeSegmentBtn("Buka", 62);
            _btnCpStOpen.Click += delegate { SaveClientPolicyDefaultModuleUi("Storage", "Open", "Penyimpanan USB dibuka"); };

            _btnCpStRo = UiTheme.MakeSegmentBtn("Baca Saja", 76);
            _btnCpStRo.Click += delegate { SaveClientPolicyDefaultModuleUi("Storage", "ReadOnly", "Penyimpanan USB Baca Saja"); };

            _btnCpStLock = UiTheme.MakeSegmentBtn("Kunci", 62);
            _btnCpStLock.Click += delegate { SaveClientPolicyDefaultModuleUi("Storage", "Locked", "Penyimpanan USB dikunci"); };

            Border seg = UiTheme.WrapSegmentedGroup(_btnCpStOpen, _btnCpStRo, _btnCpStLock);
            DockPanel.SetDock(seg, Dock.Right);
            dock.Children.Add(seg);

            StackPanel left = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            left.Children.Add(new TextBlock { Text = "Penyimpanan USB & Kartu SD", Foreground = UiTheme.TextWhite, FontSize = 13, FontWeight = FontWeights.SemiBold });
            left.Children.Add(new TextBlock { Text = "Flashdisk, HDD/SSD eksternal, dan Kartu SD", Foreground = UiTheme.TextMuted, FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis });

            dock.Children.Add(left);
            row.Child = dock;
            return row;
        }

        private void SaveClientPolicyDefaultModeUi(string modeValue, string displayLabel)
        {
            if (IsActiveClientPolicyGroupReadOnly())
            {
                ShowTransientNotice("Klik \"Kustomisasi Grup Ini\" dulu untuk mengubah kebijakan grup", UiTheme.AmberFg, true);
                return;
            }
            string targetGrp = _cpSelectedGroup;
            string scopeTag = string.IsNullOrEmpty(targetGrp) ? "Default" : ("Grup " + targetGrp);
            RunAsync(
                "Menyimpan mode bawaan klien...",
                delegate { _engine.SaveClientPolicyDefaultMode(targetGrp, modeValue, false); },
                string.Format("Mode bawaan ({0}): {1}", scopeTag, displayLabel));
        }

        private void SaveClientPolicyDefaultModuleUi(string module, string targetState, string doneLabel)
        {
            if (IsActiveClientPolicyGroupReadOnly())
            {
                ShowTransientNotice("Klik \"Kustomisasi Grup Ini\" dulu untuk mengubah kebijakan grup", UiTheme.AmberFg, true);
                return;
            }
            string targetGrp = _cpSelectedGroup;
            string scopeTag = string.IsNullOrEmpty(targetGrp) ? "Default" : ("Grup " + targetGrp);
            // V9-M16: If policy is still "Belum Diatur" and user clicks "Buka", confirm before mass-unlocking clients to Open
            bool isCustGrpCp;
            ClientPolicyState activeCp = ResolveActiveClientPolicyForUi(_currentState, out isCustGrpCp);
            string curDm = activeCp != null ? UsbEngine.NormalizeClientDefaultMode(activeCp.ClientDefaultMode) : string.Empty;
            if (string.IsNullOrEmpty(curDm) && string.Equals(targetState, "Open", StringComparison.OrdinalIgnoreCase))
            {
                if (!ModernDialog.Confirm(
                    this,
                    "Atur Mode Bawaan Terbuka",
                    string.Format("Kebijakan ({0}) masih Belum Diatur. Memilih \"Buka\" akan membuka kunci USB pada semua PC Klien di target ini. Lanjutkan?", scopeTag)))
                {
                    return;
                }
            }
            RunAsync(
                "Menyimpan kebijakan akses klien...",
                delegate { _engine.SaveClientPolicyDefaultModule(targetGrp, module, targetState, false); },
                string.Format("Kebijakan ({0}): {1}", scopeTag, doneLabel));
        }

        private void BindClientPolicyAccessState(ClientPolicyState cp)
        {
            if (cp == null || _btnCpDefFull == null) return;
            string dm = UsbEngine.NormalizeClientDefaultMode(cp.ClientDefaultMode);
            bool active = !string.IsNullOrEmpty(dm);

            if (_cpAccessSchedNote != null)
            {
                _cpAccessSchedNote.Visibility = cp.ScheduleEnabled ? Visibility.Visible : Visibility.Collapsed;
            }

            if (_txtCpAccessModeBadge != null)
            {
                if (!active) { _txtCpAccessModeBadge.Text = "Belum Diatur"; _txtCpAccessModeBadge.Foreground = UiTheme.TextMuted; }
                else if (dm == "Full") { _txtCpAccessModeBadge.Text = "Mode Ketat"; _txtCpAccessModeBadge.Foreground = UiTheme.RedFg; }
                else if (dm == "Safe") { _txtCpAccessModeBadge.Text = "Mode Kantor / Ujian"; _txtCpAccessModeBadge.Foreground = UiTheme.AccentText; }
                else if (dm == "ReadOnly") { _txtCpAccessModeBadge.Text = "Mode Tempat Print"; _txtCpAccessModeBadge.Foreground = UiTheme.AmberFg; }
                else if (dm == "Open") { _txtCpAccessModeBadge.Text = "Terbuka"; _txtCpAccessModeBadge.Foreground = UiTheme.GreenFg; }
                else { _txtCpAccessModeBadge.Text = "Manual (Kustom)"; _txtCpAccessModeBadge.Foreground = UiTheme.AmberFg; }
            }

            StylePresetCard(_cardCpDefFull,  _btnCpDefFull,  active && dm == "Full");
            StylePresetCard(_cardCpDefSafe,  _btnCpDefSafe,  active && dm == "Safe");
            StylePresetCard(_cardCpDefPrint, _btnCpDefPrint, active && dm == "ReadOnly");

            string st = cp.ClientDefaultStorage ?? "Open";
            string mtp = cp.ClientDefaultMtp ?? "Open";
            string tet = cp.ClientDefaultTether ?? "Open";
            string wifi = cp.ClientDefaultWifiBt ?? "Open";
            string cd = cp.ClientDefaultCdRom ?? "Open";
            string port = cp.ClientDefaultPortNew ?? "Open";

            // V9-M16: Prefix all 6 switches with `active &&` so "Belum Diatur" renders neutral instead of glowing green "Buka"
            StyleSegmentBtn(_btnCpStOpen, active && st == "Open",     "Green");
            StyleSegmentBtn(_btnCpStRo,   active && st == "ReadOnly", "Amber");
            StyleSegmentBtn(_btnCpStLock, active && st == "Locked",   "Red");

            StyleSegmentBtn(_btnCpMtpOpen, active && mtp == "Open",   "Green");
            StyleSegmentBtn(_btnCpMtpLock, active && mtp == "Locked", "Red");

            StyleSegmentBtn(_btnCpTetOpen, active && tet == "Open",   "Green");
            StyleSegmentBtn(_btnCpTetLock, active && tet == "Locked", "Red");

            StyleSegmentBtn(_btnCpWifiOpen, active && wifi == "Open",   "Green");
            StyleSegmentBtn(_btnCpWifiLock, active && wifi == "Locked", "Red");

            StyleSegmentBtn(_btnCpCdOpen, active && cd == "Open",   "Green");
            StyleSegmentBtn(_btnCpCdLock, active && cd == "Locked", "Red");

            StyleSegmentBtn(_btnCpPortOpen, active && port == "Open",   "Green");
            StyleSegmentBtn(_btnCpPortLock, active && port == "Locked", "Red");
        }

        internal bool VerifyClientPolicyAccessSwitchBindingForTest()
        {
            ClientPolicyState unset = new ClientPolicyState { ClientDefaultMode = "" };
            BindClientPolicyAccessState(unset);
            bool unsetNeutral = !object.Equals(_btnCpStOpen.Background, UiTheme.GreenBg) &&
                                !object.Equals(_btnCpMtpOpen.Background, UiTheme.GreenBg) &&
                                !object.Equals(_btnCpPortOpen.Background, UiTheme.GreenBg);
            ClientPolicyState full = new ClientPolicyState
            {
                ClientDefaultMode = "Full",
                ClientDefaultStorage = "Locked",
                ClientDefaultMtp = "Locked",
                ClientDefaultTether = "Locked",
                ClientDefaultWifiBt = "Locked",
                ClientDefaultCdRom = "Locked",
                ClientDefaultPortNew = "Locked"
            };
            BindClientPolicyAccessState(full);
            bool fullRed = object.Equals(_btnCpStLock.Background, UiTheme.RedBg) &&
                           object.Equals(_btnCpPortLock.Background, UiTheme.RedBg) &&
                           !object.Equals(_btnCpStOpen.Background, UiTheme.GreenBg);
            ClientPolicyState safe = new ClientPolicyState { ClientDefaultMode = "Safe" };
            BindClientPolicyAccessState(safe);
            bool safeContrast = object.Equals(_txtCpAccessModeBadge.Foreground, UiTheme.AccentText);
            return unsetNeutral && fullRed && safeContrast;
        }

        private UIElement BuildClientPolicyWlSubView()
        {
            // Satu kartu dengan filter: USB di PC Server / Whitelist Klien / Blacklist Klien (aksi via klik kanan baris)
            Border card = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            card.Visibility = Visibility.Collapsed;
            DockPanel cardDock = new DockPanel();

            Border hdrBorder = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel.SetDock(hdrBorder, Dock.Top);

            // V19-M10: Responsive header grid — stacks filter pills onto row 1 below 680px so title never clips
            Grid hdr = new Grid();
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            hdr.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            hdr.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            hdr.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            DockPanel titleDock = new DockPanel();
            Border usbChip = UiIcons.MakeSubtleChip(UiIcons.UsbPort, 32, 15.5, UiTheme.TextBody);
            usbChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(usbChip, Dock.Left);
            titleDock.Children.Add(usbChip);

            StackPanel titleStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            titleStack.Children.Add(new TextBlock { Text = "Whitelist & Blacklist Klien", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
            _txtCpWlBlSub = new TextBlock
            {
                Text = "Klik kanan perangkat untuk tambah ke Whitelist atau Blacklist klien.",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(0, 1, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            titleStack.Children.Add(_txtCpWlBlSub);
            titleDock.Children.Add(titleStack);
            Grid.SetRow(titleDock, 0);
            Grid.SetColumn(titleDock, 0);
            hdr.Children.Add(titleDock);

            _btnCpShowConn = UiTheme.MakeSegmentBtn("USB PC Server (0)", 128);
            _btnCpShowConn.Click += delegate { SwitchCpDevFilter(0); };
            _btnCpShowWl = UiTheme.MakeSegmentBtn("Whitelist (0)", 108);
            _btnCpShowWl.Click += delegate { SwitchCpDevFilter(1); };
            _btnCpShowBl = UiTheme.MakeSegmentBtn("Blacklist (0)", 108);
            _btnCpShowBl.Click += delegate { SwitchCpDevFilter(2); };
            Border filterSeg = UiTheme.WrapSegmentedGroup(_btnCpShowConn, _btnCpShowWl, _btnCpShowBl);
            filterSeg.VerticalAlignment = VerticalAlignment.Center;
            filterSeg.HorizontalAlignment = HorizontalAlignment.Right;
            filterSeg.Margin = new Thickness(12, 0, 0, 0);
            Grid.SetRow(filterSeg, 0);
            Grid.SetColumn(filterSeg, 1);
            hdr.Children.Add(filterSeg);

            hdrBorder.SizeChanged += delegate
            {
                bool narrow = hdrBorder.ActualWidth > 10 && hdrBorder.ActualWidth < 680;
                Grid.SetRow(filterSeg, narrow ? 1 : 0);
                Grid.SetColumn(filterSeg, narrow ? 0 : 1);
                Grid.SetColumnSpan(filterSeg, narrow ? 2 : 1);
                filterSeg.HorizontalAlignment = narrow ? HorizontalAlignment.Left : HorizontalAlignment.Right;
                filterSeg.Margin = narrow ? new Thickness(0, 8, 0, 0) : new Thickness(12, 0, 0, 0);
            };
            hdrBorder.Child = hdr;
            cardDock.Children.Add(hdrBorder);

            Border body = new Border { Padding = new Thickness(16, 12, 16, 12) };
            Grid listHost = new Grid();

            // Filter 0: perangkat USB yang tercolok di PC Server (sumber untuk Whitelist/Blacklist klien)
            _lstCpConnectedUsb = MakeModernListBox();
            listHost.Children.Add(_lstCpConnectedUsb);
            _emptyCpConnectedUsb = new TextBlock
            {
                Text = "Tidak ada USB eksternal di PC Server.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            listHost.Children.Add(_emptyCpConnectedUsb);

            // Filter 1: Whitelist Klien (hapus via klik kanan atau tombol Del)
            _lstCpWhitelist = MakeModernListBox();
            _lstCpWhitelist.Visibility = Visibility.Collapsed;
            _lstCpWhitelist.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Delete)
                {
                    if (IsActiveClientPolicyGroupReadOnly()) { ke.Handled = true; return; }
                    ListBoxItem lbi = _lstCpWhitelist.SelectedItem as ListBoxItem;
                    WhitelistItem wi = lbi != null ? (lbi.Tag as WhitelistItem) : null;
                    if (wi != null) { ke.Handled = true; RemoveCpWhitelistItem(wi.InstanceId, wi.Name); }
                }
            };
            listHost.Children.Add(_lstCpWhitelist);
            _emptyCpWhitelist = new TextBlock
            {
                Text = "Belum ada Whitelist Klien.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            listHost.Children.Add(_emptyCpWhitelist);

            // Filter 2: Blacklist Klien (cabut via klik kanan atau tombol Del)
            _lstCpBlacklist = MakeModernListBox();
            _lstCpBlacklist.Visibility = Visibility.Collapsed;
            _lstCpBlacklist.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Delete)
                {
                    if (IsActiveClientPolicyGroupReadOnly()) { ke.Handled = true; return; }
                    ListBoxItem lbi = _lstCpBlacklist.SelectedItem as ListBoxItem;
                    BlacklistItem bi = lbi != null ? (lbi.Tag as BlacklistItem) : null;
                    if (bi != null)
                    {
                        ke.Handled = true;
                        string key = !string.IsNullOrEmpty(bi.InstanceId) ? bi.InstanceId : bi.HardwareId;
                        RemoveCpBlacklistItem(key, bi.Name);
                    }
                }
            };
            listHost.Children.Add(_lstCpBlacklist);
            _emptyCpBlacklist = new TextBlock
            {
                Text = "Belum ada Blacklist Klien.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            listHost.Children.Add(_emptyCpBlacklist);

            body.Child = listHost;
            cardDock.Children.Add(body);
            card.Child = cardDock;
            SwitchCpDevFilter(0);
            return card;
        }

        private UIElement BuildClientPolicySchedSubView()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(0), 684, Visibility.Collapsed);

            // Card 1: Jadwal Kunci Otomatis Klien
            Border scCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel scOuter = new StackPanel();

            Border scTop = new Border { BorderBrush = UiTheme.BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(20, 11, 20, 11) };
            DockPanel scHdr = new DockPanel();
            Border scChip = UiIcons.MakeSubtleChip(UiIcons.Clock, 32, 15.5, UiTheme.TextBody);
            scChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(scChip, Dock.Left);
            scHdr.Children.Add(scChip);

            _btnCpSchedOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnCpSchedOff.Click += delegate
            {
                _cpSchedEnabledDraft = false;
                _cpSchedDirtyByUser = true;
                RefreshCpScheduleDraftControls();
                QueueAutoSaveCpSchedule(180);
            };
            _btnCpSchedOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnCpSchedOn.Click += delegate
            {
                bool anyDay = false;
                for (int di = 0; di < 7; di++) { if (_cpSchedDaySelected[di]) { anyDay = true; break; } }
                if (!anyDay) { for (int di = 0; di < 5; di++) _cpSchedDaySelected[di] = true; }
                _cpSchedEnabledDraft = true;
                _cpSchedDirtyByUser = true;
                RefreshCpScheduleDraftControls();
                QueueAutoSaveCpSchedule(180);
            };
            Border scSeg = UiTheme.WrapSegmentedGroup(_btnCpSchedOff, _btnCpSchedOn);
            _txtCpSchedSavedBadge = new TextBlock
            {
                Text = "Tersimpan & Sinkron",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel scHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            scHdrRight.Children.Add(_txtCpSchedSavedBadge);
            scHdrRight.Children.Add(scSeg);
            DockPanel.SetDock(scHdrRight, Dock.Right);
            scHdr.Children.Add(scHdrRight);

            StackPanel scTitle = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            scTitle.Children.Add(new TextBlock { Text = "Jadwal Kunci Otomatis Klien", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            scTitle.Children.Add(new TextBlock { Text = "Ubah mode USB semua klien sesuai jam operasional.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            scHdr.Children.Add(scTitle);
            scTop.Child = scHdr;
            scOuter.Children.Add(scTop);

            Border scBody = new Border { Padding = new Thickness(20, 12, 20, 12) };
            StackPanel scFields = new StackPanel();
            _pnlCpSchedFields = scFields;

            StackPanel daysPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            string[] dayNames = new string[] { "Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min" };
            for (int d = 0; d < 7; d++)
            {
                int dayIdx = d;
                Button db = UiTheme.MakeButton(dayNames[d], UiTheme.BgCardAlt, UiTheme.TextMuted, UiTheme.BorderCard, new Thickness(0));
                db.Width = 52;
                db.Height = 32;
                if (d > 0) db.Margin = new Thickness(5, 0, 0, 0);
                db.Click += delegate
                {
                    if (_cpSchedDaySelected[dayIdx])
                    {
                        int activeCnt = 0;
                        for (int ci = 0; ci < 7; ci++) { if (_cpSchedDaySelected[ci]) activeCnt++; }
                        if (_cpSchedEnabledDraft && activeCnt <= 1)
                        {
                            ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                            return;
                        }
                    }
                    _cpSchedDaySelected[dayIdx] = !_cpSchedDaySelected[dayIdx];
                    _cpSchedDirtyByUser = true;
                    RefreshCpScheduleDraftControls();
                    QueueAutoSaveCpSchedule(180);
                };
                _btnCpSchedDays[d] = db;
                daysPanel.Children.Add(db);
            }
            scFields.Children.Add(MakeScheduleFormRow("Hari Aktif", "Hari berlakunya jadwal klien", daysPanel, false));

            StackPanel timePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtCpSchedStart = MakeUniformTextBox();
            _txtCpSchedStart.Width = 90;
            _txtCpSchedStart.Height = 32;
            _txtCpSchedStart.FontFamily = UiTheme.MonoFont;
            _txtCpSchedStart.TextAlignment = TextAlignment.Center;
            _txtCpSchedStart.Text = "08:00";
            _txtCpSchedStart.TextChanged += delegate
            {
                if (_suppressCpSchedTextEvents) return;
                _cpSchedDirtyByUser = true;
                if (ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft))
                {
                    QueueAutoSaveCpSchedule(550);
                }
            };
            _txtCpSchedStart.LostFocus += delegate
            {
                if (_cpSchedDirtyByUser && ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft))
                {
                    CommitAutoSaveCpSchedule();
                }
            };
            _txtCpSchedStart.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft))
                {
                    CommitAutoSaveCpSchedule();
                }
            };
            timePanel.Children.Add(_txtCpSchedStart);

            timePanel.Children.Add(new TextBlock { Text = "sampai", Foreground = UiTheme.TextMuted, FontSize = 12, Margin = new Thickness(12, 0, 12, 0), VerticalAlignment = VerticalAlignment.Center });

            _txtCpSchedEnd = MakeUniformTextBox();
            _txtCpSchedEnd.Width = 90;
            _txtCpSchedEnd.Height = 32;
            _txtCpSchedEnd.FontFamily = UiTheme.MonoFont;
            _txtCpSchedEnd.TextAlignment = TextAlignment.Center;
            _txtCpSchedEnd.Text = "17:00";
            _txtCpSchedEnd.TextChanged += delegate
            {
                if (_suppressCpSchedTextEvents) return;
                _cpSchedDirtyByUser = true;
                if (ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft))
                {
                    QueueAutoSaveCpSchedule(550);
                }
            };
            _txtCpSchedEnd.LostFocus += delegate
            {
                if (_cpSchedDirtyByUser && ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft))
                {
                    CommitAutoSaveCpSchedule();
                }
            };
            _txtCpSchedEnd.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft))
                {
                    CommitAutoSaveCpSchedule();
                }
            };
            timePanel.Children.Add(_txtCpSchedEnd);

            _txtCpSchedTimeHint = new TextBlock { Text = "Format 24 jam (HH:mm)", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(14, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            timePanel.Children.Add(_txtCpSchedTimeHint);
            scFields.Children.Add(MakeScheduleFormRow("Rentang Jam", "Jam mulai dan selesai", timePanel, true));

            _btnCpInOpen = UiTheme.MakeSegmentBtn("Terbuka", 96);
            _btnCpInOpen.Click += delegate { _cpSchedInModeDraft = "Open"; _cpSchedDirtyByUser = true; RefreshCpScheduleDraftControls(); QueueAutoSaveCpSchedule(180); };
            _btnCpInSafe = UiTheme.MakeSegmentBtn("Mode Kantor", 97);
            _btnCpInSafe.Click += delegate { _cpSchedInModeDraft = "Safe"; _cpSchedDirtyByUser = true; RefreshCpScheduleDraftControls(); QueueAutoSaveCpSchedule(180); };
            _btnCpInRo = UiTheme.MakeSegmentBtn("Tempat Print", 97);
            _btnCpInRo.Click += delegate { _cpSchedInModeDraft = "ReadOnly"; _cpSchedDirtyByUser = true; RefreshCpScheduleDraftControls(); QueueAutoSaveCpSchedule(180); };
            _btnCpInFull = UiTheme.MakeSegmentBtn("Mode Ketat", 96);
            _btnCpInFull.Click += delegate { _cpSchedInModeDraft = "Full"; _cpSchedDirtyByUser = true; RefreshCpScheduleDraftControls(); QueueAutoSaveCpSchedule(180); };
            Border segIn = UiTheme.WrapSegmentedGroup(_btnCpInOpen, _btnCpInSafe, _btnCpInRo, _btnCpInFull);
            segIn.HorizontalAlignment = HorizontalAlignment.Left;
            scFields.Children.Add(MakeScheduleFormRow("Saat Jam Aktif", "Mode klien selama jam kerja", segIn, true));

            _btnCpOutOpen = UiTheme.MakeSegmentBtn("Terbuka", 96);
            _btnCpOutOpen.Click += delegate { _cpSchedOutModeDraft = "Open"; _cpSchedDirtyByUser = true; RefreshCpScheduleDraftControls(); QueueAutoSaveCpSchedule(180); };
            _btnCpOutSafe = UiTheme.MakeSegmentBtn("Mode Kantor", 97);
            _btnCpOutSafe.Click += delegate { _cpSchedOutModeDraft = "Safe"; _cpSchedDirtyByUser = true; RefreshCpScheduleDraftControls(); QueueAutoSaveCpSchedule(180); };
            _btnCpOutRo = UiTheme.MakeSegmentBtn("Tempat Print", 97);
            _btnCpOutRo.Click += delegate { _cpSchedOutModeDraft = "ReadOnly"; _cpSchedDirtyByUser = true; RefreshCpScheduleDraftControls(); QueueAutoSaveCpSchedule(180); };
            _btnCpOutFull = UiTheme.MakeSegmentBtn("Mode Ketat", 96);
            _btnCpOutFull.Click += delegate { _cpSchedOutModeDraft = "Full"; _cpSchedDirtyByUser = true; RefreshCpScheduleDraftControls(); QueueAutoSaveCpSchedule(180); };
            Border segOut = UiTheme.WrapSegmentedGroup(_btnCpOutOpen, _btnCpOutSafe, _btnCpOutRo, _btnCpOutFull);
            segOut.HorizontalAlignment = HorizontalAlignment.Left;
            scFields.Children.Add(MakeScheduleFormRow("Di Luar Jam Aktif", "Mode klien di luar jam kerja / libur", segOut, true));
            RefreshCpScheduleDraftControls();

            scBody.Child = scFields;
            scOuter.Children.Add(scBody);
            scCard.Child = scOuter;
            main.Children.Add(scCard);

            // Card 2: Kunci USB Otomatis saat Diam / Win+L (Klien)
            Border idCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel idOuter = new StackPanel();

            Border idTop = new Border { BorderBrush = UiTheme.BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(20, 11, 20, 11) };
            DockPanel idHdr = new DockPanel();
            Border idChip = UiIcons.MakeSubtleChip(UiIcons.Lock, 32, 15.5, UiTheme.AmberFg);
            idChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(idChip, Dock.Left);
            idHdr.Children.Add(idChip);

            _btnCpIdleOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnCpIdleOff.Click += delegate { _cpIdleEnabledDraft = false; _cpIdleDirtyByUser = true; RefreshCpIdleDraftControls(); QueueAutoSaveCpIdleLock(180); };
            _btnCpIdleOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnCpIdleOn.Click += delegate { _cpIdleEnabledDraft = true; _cpIdleDirtyByUser = true; RefreshCpIdleDraftControls(); QueueAutoSaveCpIdleLock(180); };
            Border idSeg = UiTheme.WrapSegmentedGroup(_btnCpIdleOff, _btnCpIdleOn);
            _txtCpIdleSavedBadge = new TextBlock
            {
                Text = "Tersimpan & Sinkron",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel idHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            idHdrRight.Children.Add(_txtCpIdleSavedBadge);
            idHdrRight.Children.Add(idSeg);
            DockPanel.SetDock(idHdrRight, Dock.Right);
            idHdr.Children.Add(idHdrRight);

            StackPanel idTitle = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            idTitle.Children.Add(new TextBlock { Text = "Kunci Otomatis saat Diam / Win+L (Klien)", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            idTitle.Children.Add(new TextBlock { Text = "Kunci USB klien saat Win+L, logout, atau PC diam.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            idHdr.Children.Add(idTitle);
            idTop.Child = idHdr;
            idOuter.Children.Add(idTop);

            Border idBody = new Border { Padding = new Thickness(20, 12, 20, 12) };
            StackPanel idFields = new StackPanel();
            _pnlCpIdleControls = idFields;

            string[] idleLbls = new string[] { "Win+L Saja", "5m", "10m", "15m", "30m" };
            double[] idleWidths = new double[] { 102, 71, 71, 71, 71 };
            for (int k = 0; k < _idleMinValues.Length; k++)
            {
                int mv = _idleMinValues[k];
                Button mb = UiTheme.MakeSegmentBtn(idleLbls[k], idleWidths[k]);
                mb.Click += delegate { _cpIdleMinutesDraft = mv; _cpIdleDirtyByUser = true; RefreshCpIdleDraftControls(); QueueAutoSaveCpIdleLock(180); };
                _btnCpIdleMins[k] = mb;
            }
            Border idleMinSeg = UiTheme.WrapSegmentedGroup(_btnCpIdleMins);
            idleMinSeg.HorizontalAlignment = HorizontalAlignment.Left;
            idFields.Children.Add(MakeScheduleFormRow("Pemicu Kunci", "Saat Win+L, logout, atau PC diam", idleMinSeg, false));

            _btnCpIdleSafe = UiTheme.MakeSegmentBtn("Mode Kantor", 129);
            _btnCpIdleSafe.Click += delegate { _cpIdleTargetModeDraft = "Safe"; _cpIdleDirtyByUser = true; RefreshCpIdleDraftControls(); QueueAutoSaveCpIdleLock(180); };
            _btnCpIdleRo = UiTheme.MakeSegmentBtn("Tempat Print", 129);
            _btnCpIdleRo.Click += delegate { _cpIdleTargetModeDraft = "ReadOnly"; _cpIdleDirtyByUser = true; RefreshCpIdleDraftControls(); QueueAutoSaveCpIdleLock(180); };
            _btnCpIdleFull = UiTheme.MakeSegmentBtn("Mode Ketat", 128);
            _btnCpIdleFull.Click += delegate { _cpIdleTargetModeDraft = "Full"; _cpIdleDirtyByUser = true; RefreshCpIdleDraftControls(); QueueAutoSaveCpIdleLock(180); };
            Border idleModeSeg = UiTheme.WrapSegmentedGroup(_btnCpIdleSafe, _btnCpIdleRo, _btnCpIdleFull);
            idleModeSeg.HorizontalAlignment = HorizontalAlignment.Left;
            idFields.Children.Add(MakeScheduleFormRow("Mode Target", "Mode klien saat pemicu terjadi", idleModeSeg, true));

            RefreshCpIdleDraftControls();
            idBody.Child = idFields;
            idOuter.Children.Add(idBody);
            idCard.Child = idOuter;
            main.Children.Add(idCard);

            sv.Content = main;
            return sv;
        }

        private UIElement BuildClientPolicyPowerSubView()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(0), 740, Visibility.Collapsed);
            string[] dayNames = new string[] { "Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min" };

            // Card 1: Jadwal Matikan / Restart Otomatis Klien
            Border pwrCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 10), new Thickness(0));
            StackPanel pwrOuter = new StackPanel();

            Border pwrTop = new Border { BorderBrush = UiTheme.BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(20, 9, 20, 9) };
            DockPanel pwrHdr = new DockPanel();
            Border pwrChip = UiIcons.MakeSubtleChip(UiIcons.Power, 32, 15.5, UiTheme.RedFg);
            pwrChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(pwrChip, Dock.Left);
            pwrHdr.Children.Add(pwrChip);

            _btnCpPwrOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnCpPwrOff.Click += delegate
            {
                _cpPwrEnabledDraft = false;
                _cpPwrDirtyByUser = true;
                RefreshCpPowerScheduleDraftControls();
                QueueAutoSaveCpPowerSchedule(180);
            };
            _btnCpPwrOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnCpPwrOn.Click += delegate
            {
                bool anyDay = false;
                for (int di = 0; di < 7; di++) { if (_cpPwrDaySelected[di]) { anyDay = true; break; } }
                if (!anyDay) { for (int di = 0; di < 5; di++) _cpPwrDaySelected[di] = true; }
                _cpPwrEnabledDraft = true;
                _cpPwrDirtyByUser = true;
                RefreshCpPowerScheduleDraftControls();
                QueueAutoSaveCpPowerSchedule(180);
            };
            Border pwrSeg = UiTheme.WrapSegmentedGroup(_btnCpPwrOff, _btnCpPwrOn);
            _txtCpPwrSavedBadge = new TextBlock
            {
                Text = "Tersimpan & Sinkron",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel pwrHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            pwrHdrRight.Children.Add(_txtCpPwrSavedBadge);
            pwrHdrRight.Children.Add(pwrSeg);
            DockPanel.SetDock(pwrHdrRight, Dock.Right);
            pwrHdr.Children.Add(pwrHdrRight);

            StackPanel pwrTitle = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            pwrTitle.Children.Add(new TextBlock { Text = "Jadwal Daya Klien", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
            pwrTitle.Children.Add(new TextBlock { Text = "Matikan, restart, atau tidurkan PC klien sesuai jadwal.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            pwrHdr.Children.Add(pwrTitle);
            pwrTop.Child = pwrHdr;
            pwrOuter.Children.Add(pwrTop);

            Border pwrBody = new Border { Padding = new Thickness(20, 10, 20, 10) };
            StackPanel pwrFields = new StackPanel();
            _pnlCpPwrControls = pwrFields;

            StackPanel pwrDaysPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            for (int d = 0; d < 7; d++)
            {
                int dayIdx = d;
                Button db = UiTheme.MakeButton(dayNames[d], UiTheme.BgCardAlt, UiTheme.TextMuted, UiTheme.BorderCard, new Thickness(0));
                db.Width = 52;
                db.Height = 32;
                if (d > 0) db.Margin = new Thickness(5, 0, 0, 0);
                db.Click += delegate
                {
                    if (_cpPwrDaySelected[dayIdx])
                    {
                        int activeCnt = 0;
                        for (int ci = 0; ci < 7; ci++) { if (_cpPwrDaySelected[ci]) activeCnt++; }
                        if (_cpPwrEnabledDraft && activeCnt <= 1)
                        {
                            ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                            return;
                        }
                    }
                    _cpPwrDaySelected[dayIdx] = !_cpPwrDaySelected[dayIdx];
                    _cpPwrDirtyByUser = true;
                    RefreshCpPowerScheduleDraftControls();
                    QueueAutoSaveCpPowerSchedule(180);
                };
                _btnCpPwrDays[d] = db;
                pwrDaysPanel.Children.Add(db);
            }
            pwrFields.Children.Add(MakeScheduleFormRow("Hari Aktif", "Hari berlakunya jadwal daya klien", pwrDaysPanel, false));

            _btnCpPwrShutdown = UiTheme.MakeSegmentBtn("Matikan PC", 130);
            _btnCpPwrShutdown.Click += delegate { _cpPwrActionDraft = "Shutdown"; _cpPwrDirtyByUser = true; RefreshCpPowerScheduleDraftControls(); QueueAutoSaveCpPowerSchedule(180); };
            _btnCpPwrRestart = UiTheme.MakeSegmentBtn("Restart PC", 126);
            _btnCpPwrRestart.Click += delegate { _cpPwrActionDraft = "Restart"; _cpPwrDirtyByUser = true; RefreshCpPowerScheduleDraftControls(); QueueAutoSaveCpPowerSchedule(180); };
            _btnCpPwrSleep = UiTheme.MakeSegmentBtn("Tidur (Sleep)", 130);
            _btnCpPwrSleep.Click += delegate { _cpPwrActionDraft = "Sleep"; _cpPwrDirtyByUser = true; RefreshCpPowerScheduleDraftControls(); QueueAutoSaveCpPowerSchedule(180); };
            Border pwrActSeg = UiTheme.WrapSegmentedGroup(_btnCpPwrShutdown, _btnCpPwrRestart, _btnCpPwrSleep);
            pwrActSeg.HorizontalAlignment = HorizontalAlignment.Left;
            pwrFields.Children.Add(MakeScheduleFormRow("Aksi Daya", "Tindakan saat jam tercapai", pwrActSeg, true));

            StackPanel pwrTimePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtCpPwrTime = MakeUniformTextBox();
            _txtCpPwrTime.Width = 90;
            _txtCpPwrTime.Height = 32;
            _txtCpPwrTime.FontFamily = UiTheme.MonoFont;
            _txtCpPwrTime.TextAlignment = TextAlignment.Center;
            _txtCpPwrTime.Text = "17:30";
            _txtCpPwrTime.TextChanged += delegate
            {
                if (_suppressCpPwrTextEvents) return;
                _cpPwrDirtyByUser = true;
                if (ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint)) QueueAutoSaveCpPowerSchedule(550);
            };
            _txtCpPwrTime.LostFocus += delegate
            {
                if (_cpPwrDirtyByUser && ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint)) CommitAutoSaveCpPowerSchedule();
            };
            _txtCpPwrTime.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint)) CommitAutoSaveCpPowerSchedule();
            };
            pwrTimePanel.Children.Add(_txtCpPwrTime);
            _txtCpPwrTimeHint = new TextBlock { Text = "Format 24 jam (HH:mm)", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(14, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            pwrTimePanel.Children.Add(_txtCpPwrTimeHint);
            pwrFields.Children.Add(MakeScheduleFormRow("Jam Eksekusi", "Waktu otomatis dijalankan di klien", pwrTimePanel, true));

            string[] cpWarnLbls = new string[] { "Segera", "30 dtk", "1 mnt", "5 mnt" };
            double[] cpWarnWidths = new double[] { 96, 97, 97, 96 };
            for (int k = 0; k < _pwrWarnValues.Length; k++)
            {
                int wv = _pwrWarnValues[k];
                Button wb = UiTheme.MakeSegmentBtn(cpWarnLbls[k], cpWarnWidths[k]);
                wb.Click += delegate { _cpPwrWarnSecsDraft = wv; _cpPwrDirtyByUser = true; RefreshCpPowerScheduleDraftControls(); QueueAutoSaveCpPowerSchedule(180); };
                _btnCpPwrWarns[k] = wb;
            }
            Border pwrWarnSeg = UiTheme.WrapSegmentedGroup(_btnCpPwrWarns);
            pwrWarnSeg.HorizontalAlignment = HorizontalAlignment.Left;
            pwrFields.Children.Add(MakeScheduleFormRow("Peringatan Awal", "Hitung mundur sebelum dijalankan", pwrWarnSeg, true));

            Grid cpPwrMsgWrap = new Grid { Width = 394, HorizontalAlignment = HorizontalAlignment.Left };
            _txtCpPwrMsg = MakeUniformTextBox();
            _txtCpPwrMsg.Width = 394;
            _txtCpPwrMsg.Height = 32;
            _txtCpPwrMsg.MaxLength = 160;
            _txtCpPwrMsg.Padding = new Thickness(10, 0, 10, 0);
            _txtCpPwrMsgPlaceholder = new TextBlock
            {
                Text = "Opsional · tampil di layar klien sebelum eksekusi",
                Foreground = UiTheme.TextDim,
                FontSize = 11.5,
                Margin = new Thickness(11, 0, 11, 0),
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false
            };
            _txtCpPwrMsg.TextChanged += delegate
            {
                _txtCpPwrMsgPlaceholder.Visibility = string.IsNullOrEmpty(_txtCpPwrMsg.Text) ? Visibility.Visible : Visibility.Collapsed;
                if (_suppressCpPwrTextEvents) return;
                _cpPwrDirtyByUser = true;
                if (ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint)) QueueAutoSaveCpPowerSchedule(650);
            };
            _txtCpPwrMsg.LostFocus += delegate
            {
                if (_cpPwrDirtyByUser && ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint)) CommitAutoSaveCpPowerSchedule();
            };
            _txtCpPwrMsg.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint)) CommitAutoSaveCpPowerSchedule();
            };
            cpPwrMsgWrap.Children.Add(_txtCpPwrMsg);
            cpPwrMsgWrap.Children.Add(_txtCpPwrMsgPlaceholder);
            pwrFields.Children.Add(MakeScheduleFormRow("Pesan Peringatan", "Tampil saat hitung mundur aktif", cpPwrMsgWrap, true));

            RefreshCpPowerScheduleDraftControls();
            pwrBody.Child = pwrFields;
            pwrOuter.Children.Add(pwrBody);
            pwrCard.Child = pwrOuter;
            main.Children.Add(pwrCard);

            // Card 2: Jadwal Hidupkan PC Klien (Wake-on-LAN) — dijalankan dari PC Server
            Border wakeCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel wakeOuter = new StackPanel();

            Border wakeTop = new Border { BorderBrush = UiTheme.BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(20, 9, 20, 9) };
            DockPanel wakeHdr = new DockPanel();
            Border wakeChip = UiIcons.MakeSubtleChip(UiIcons.Power, 32, 15.5, UiTheme.GreenFg);
            wakeChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(wakeChip, Dock.Left);
            wakeHdr.Children.Add(wakeChip);

            _btnCpWakeOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnCpWakeOff.Click += delegate
            {
                _cpWakeEnabledDraft = false;
                _cpWakeDirtyByUser = true;
                RefreshCpWakeScheduleDraftControls();
                QueueAutoSaveCpWakeSchedule(180);
            };
            _btnCpWakeOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnCpWakeOn.Click += delegate
            {
                bool anyDay = false;
                for (int di = 0; di < 7; di++) { if (_cpWakeDaySelected[di]) { anyDay = true; break; } }
                if (!anyDay) { for (int di = 0; di < 5; di++) _cpWakeDaySelected[di] = true; }
                _cpWakeEnabledDraft = true;
                _cpWakeDirtyByUser = true;
                RefreshCpWakeScheduleDraftControls();
                QueueAutoSaveCpWakeSchedule(180);
            };
            Border wakeSeg = UiTheme.WrapSegmentedGroup(_btnCpWakeOff, _btnCpWakeOn);
            _txtCpWakeSavedBadge = new TextBlock
            {
                Text = "Tersimpan",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel wakeHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            wakeHdrRight.Children.Add(_txtCpWakeSavedBadge);
            wakeHdrRight.Children.Add(wakeSeg);
            DockPanel.SetDock(wakeHdrRight, Dock.Right);
            wakeHdr.Children.Add(wakeHdrRight);

            StackPanel wakeTitle = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            wakeTitle.Children.Add(new TextBlock { Text = "Jadwal Hidupkan Klien (Wake-on-LAN)", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
            wakeTitle.Children.Add(new TextBlock { Text = "Nyalakan PC klien offline dari Server sesuai jadwal (LAN & WoL BIOS aktif).", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            wakeHdr.Children.Add(wakeTitle);
            wakeTop.Child = wakeHdr;
            wakeOuter.Children.Add(wakeTop);

            Border wakeBody = new Border { Padding = new Thickness(20, 10, 20, 10) };
            StackPanel wakeFields = new StackPanel();
            _pnlCpWakeControls = wakeFields;

            StackPanel wakeDaysPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            for (int d = 0; d < 7; d++)
            {
                int dayIdx = d;
                Button db = UiTheme.MakeButton(dayNames[d], UiTheme.BgCardAlt, UiTheme.TextMuted, UiTheme.BorderCard, new Thickness(0));
                db.Width = 52;
                db.Height = 32;
                if (d > 0) db.Margin = new Thickness(5, 0, 0, 0);
                db.Click += delegate
                {
                    if (_cpWakeDaySelected[dayIdx])
                    {
                        int activeCnt = 0;
                        for (int ci = 0; ci < 7; ci++) { if (_cpWakeDaySelected[ci]) activeCnt++; }
                        if (_cpWakeEnabledDraft && activeCnt <= 1)
                        {
                            ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                            return;
                        }
                    }
                    _cpWakeDaySelected[dayIdx] = !_cpWakeDaySelected[dayIdx];
                    _cpWakeDirtyByUser = true;
                    RefreshCpWakeScheduleDraftControls();
                    QueueAutoSaveCpWakeSchedule(180);
                };
                _btnCpWakeDays[d] = db;
                wakeDaysPanel.Children.Add(db);
            }
            wakeFields.Children.Add(MakeScheduleFormRow("Hari Aktif", "Hari menyalakan PC Klien", wakeDaysPanel, false));

            StackPanel wakeTimePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtCpWakeTime = MakeUniformTextBox();
            _txtCpWakeTime.Width = 90;
            _txtCpWakeTime.Height = 32;
            _txtCpWakeTime.FontFamily = UiTheme.MonoFont;
            _txtCpWakeTime.TextAlignment = TextAlignment.Center;
            _txtCpWakeTime.Text = "07:30";
            _txtCpWakeTime.TextChanged += delegate
            {
                if (_suppressCpWakeTextEvents) return;
                _cpWakeDirtyByUser = true;
                if (ValidateWakeTimeInputUi(_txtCpWakeTime, _txtCpWakeTimeHint)) QueueAutoSaveCpWakeSchedule(550);
            };
            _txtCpWakeTime.LostFocus += delegate
            {
                if (_cpWakeDirtyByUser && ValidateWakeTimeInputUi(_txtCpWakeTime, _txtCpWakeTimeHint)) CommitAutoSaveCpWakeSchedule();
            };
            _txtCpWakeTime.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && ValidateWakeTimeInputUi(_txtCpWakeTime, _txtCpWakeTimeHint)) CommitAutoSaveCpWakeSchedule();
            };
            wakeTimePanel.Children.Add(_txtCpWakeTime);
            _txtCpWakeTimeHint = new TextBlock { Text = "Format 24 jam (HH:mm) · PC Server harus menyala", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(14, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            wakeTimePanel.Children.Add(_txtCpWakeTimeHint);
            wakeFields.Children.Add(MakeScheduleFormRow("Jam Hidupkan", "Dikirim otomatis dari PC Server", wakeTimePanel, true));

            RefreshCpWakeScheduleDraftControls();
            wakeBody.Child = wakeFields;
            wakeOuter.Children.Add(wakeBody);
            wakeCard.Child = wakeOuter;
            main.Children.Add(wakeCard);

            sv.Content = main;
            return sv;
        }

        private UIElement BuildClientPolicySysSubView()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(0), 660, Visibility.Collapsed);

            UIElement[] shieldRows = new UIElement[]
            {
                MakeBinaryGroupRow(
                    UiIcons.Refresh,
                    "Pembaruan Otomatis dari Server",
                    "Perbarui aplikasi & service klien otomatis lewat LAN (SHA-256)",
                    "Mati", "Aktif",
                    out _btnCpAutoUpdOff, out _btnCpAutoUpdOn,
                    delegate { ToggleClientPolicyFlag("AutoUpdateFromServer", false, "Pembaruan Otomatis Klien"); },
                    delegate { ToggleClientPolicyFlag("AutoUpdateFromServer", true,  "Pembaruan Otomatis Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Activity,
                    "Tutup ke System Tray",
                    "Sembunyikan ke tray saat tombol X diklik di klien",
                    "Mati", "Aktif",
                    out _btnCpTrayOff, out _btnCpTrayOn,
                    delegate { ToggleClientPolicyFlag("MinimizeToTray", false, "Tutup ke Tray Klien"); },
                    delegate { ToggleClientPolicyFlag("MinimizeToTray", true,  "Tutup ke Tray Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Alert,
                    "Alarm Anti-Cabut Periferal",
                    "Bunyikan alarm & kunci ke Mode Ketat jika mouse atau keyboard dicabut",
                    "Mati", "Aktif",
                    out _btnCpUnplugOff, out _btnCpUnplugOn,
                    delegate { ToggleClientPolicyFlag("AntiUnplugEnabled", false, "Alarm Anti-Cabut Klien"); },
                    delegate { ToggleClientPolicyFlag("AntiUnplugEnabled", true,  "Alarm Anti-Cabut Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Shield,
                    "Perisai Virus Flashdisk",
                    "Matikan AutoRun dan karantina autorun.inf serta shortcut (.lnk)",
                    "Mati", "Aktif",
                    out _btnCpMalwareOff, out _btnCpMalwareOn,
                    delegate { ToggleClientPolicyFlag("MalwareShieldEnabled", false, "Perisai Virus Klien"); },
                    delegate { ToggleClientPolicyFlag("MalwareShieldEnabled", true,  "Perisai Virus Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Zap,
                    "Proteksi Anti-BadUSB",
                    "Blokir injeksi perintah/shortcut BadUSB (aman untuk scanner barcode & QR)", 
                    "Mati", "Aktif",
                    out _btnCpBadUsbOff, out _btnCpBadUsbOn,
                    delegate { ToggleClientPolicyFlag("AntiBadUsbEnabled", false, "Anti-BadUSB Klien"); },
                    delegate { ToggleClientPolicyFlag("AntiBadUsbEnabled", true,  "Anti-BadUSB Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.FileText,
                    "Audit File Flashdisk",
                    "Catat salin, ubah, dan hapus file di flashdisk klien",
                    "Mati", "Aktif",
                    out _btnCpAuditOff, out _btnCpAuditOn,
                    delegate { ToggleClientPolicyFlag("FileAuditEnabled", false, "Audit File Klien"); },
                    delegate { ToggleClientPolicyFlag("FileAuditEnabled", true,  "Audit File Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Monitor,
                    "Foto Layar Pelanggaran",
                    "Kirim foto layar saat 3x salah PIN atau pelanggaran",
                    "Mati", "Aktif",
                    out _btnCpShotOff, out _btnCpShotOn,
                    delegate { ToggleClientPolicyFlag("ScreenshotOnViolation", false, "Foto Layar Pelanggaran Klien"); },
                    delegate { ToggleClientPolicyFlag("ScreenshotOnViolation", true,  "Foto Layar Pelanggaran Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Activity,
                    "Foto Webcam Pelanggaran",
                    "Kirim foto webcam tambahan saat pelanggaran terjadi",
                    "Mati", "Aktif",
                    out _btnCpCamOff, out _btnCpCamOn,
                    delegate { ToggleClientPolicyFlag("WebcamOnViolation", false, "Foto Webcam Pelanggaran Klien"); },
                    delegate { ToggleClientPolicyFlag("WebcamOnViolation", true,  "Foto Webcam Pelanggaran Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Alert,
                    "Laporan Boot Normal",
                    "Laporkan boot normal ke Server (Safe Mode selalu melapor otomatis)",
                    "Mati", "Aktif",
                    out _btnCpBootOff, out _btnCpBootOn,
                    delegate { ToggleClientPolicyFlag("BootNotifyEnabled", false, "Laporan Boot/Safe Mode Klien"); },
                    delegate { ToggleClientPolicyFlag("BootNotifyEnabled", true,  "Laporan Boot/Safe Mode Klien"); }
                )
            };
            main.Children.Add(UiTheme.MakeInsetGroup(shieldRows, new Thickness(0)));

            sv.Content = main;
            return sv;
        }

        private UIElement BuildClientPolicyToolsSubView()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(0), 660, Visibility.Collapsed);

            UIElement[] sysRows = new UIElement[]
            {
                MakeBinaryGroupRow(
                    UiIcons.Key,
                    "Registry Editor (regedit)",
                    "Cegah ubah kebijakan USB lewat Regedit di klien",
                    "Buka", "Kunci",
                    out _btnCpSysRegOpen, out _btnCpSysRegLock,
                    delegate { ToggleClientPolicyFlag("LockRegedit", false, "Kunci Regedit Klien"); },
                    delegate { ToggleClientPolicyFlag("LockRegedit", true,  "Kunci Regedit Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Sliders,
                    "Device Manager (devmgmt.msc)",
                    "Cegah aktifkan ulang perangkat USB di klien",
                    "Buka", "Kunci",
                    out _btnCpSysDevOpen, out _btnCpSysDevLock,
                    delegate { ToggleClientPolicyFlag("LockDeviceManager", false, "Kunci Device Manager Klien"); },
                    delegate { ToggleClientPolicyFlag("LockDeviceManager", true,  "Kunci Device Manager Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Cpu,
                    "Task Manager (taskmgr)",
                    "Cegah hentikan proses penjaga di klien",
                    "Buka", "Kunci",
                    out _btnCpSysTaskOpen, out _btnCpSysTaskLock,
                    delegate { ToggleClientPolicyFlag("LockTaskManager", false, "Kunci Task Manager Klien"); },
                    delegate { ToggleClientPolicyFlag("LockTaskManager", true,  "Kunci Task Manager Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Terminal,
                    "CMD & PowerShell",
                    "Blokir terminal dan eksekusi script di klien",
                    "Buka", "Kunci",
                    out _btnCpSysTermOpen, out _btnCpSysTermLock,
                    delegate { ToggleClientPolicyFlag("LockTerminal", false, "Kunci Terminal Klien"); },
                    delegate { ToggleClientPolicyFlag("LockTerminal", true,  "Kunci Terminal Klien"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.HardDrive,
                    "DiskPart",
                    "Cegah lepas mode Baca Saja lewat DiskPart di klien",
                    "Buka", "Kunci",
                    out _btnCpSysDpOpen, out _btnCpSysDpLock,
                    delegate { ToggleClientPolicyFlag("LockDiskPart", false, "Kunci DiskPart Klien"); },
                    delegate { ToggleClientPolicyFlag("LockDiskPart", true,  "Kunci DiskPart Klien"); }
                )
            };
            main.Children.Add(UiTheme.MakeInsetGroup(sysRows, new Thickness(0)));

            sv.Content = main;
            return sv;
        }

        private UIElement BuildClientPolicyMsgSubView()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(0), 684, Visibility.Collapsed);
            string[] dayNames = new string[] { "Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min" };

            Border msgCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel msgOuter = new StackPanel();

            Border msgTop = new Border { BorderBrush = UiTheme.BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(20, 12, 20, 12) };
            DockPanel msgHdr = new DockPanel();
            Border msgChip = UiIcons.MakeSubtleChip(UiIcons.MessageCircle, 32, 15.5, UiTheme.Accent);
            msgChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(msgChip, Dock.Left);
            msgHdr.Children.Add(msgChip);

            _btnCpMsgOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnCpMsgOff.Click += delegate
            {
                _cpMsgEnabledDraft = false;
                _cpMsgDirtyByUser = true;
                RefreshCpMsgScheduleDraftControls();
                QueueAutoSaveCpMsgSchedule(180);
            };
            _btnCpMsgOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnCpMsgOn.Click += delegate
            {
                string curTxt = _txtCpMsgText != null ? (_txtCpMsgText.Text ?? "").Trim() : string.Empty;
                if (curTxt.Length == 0)
                {
                    ValidateMsgTextInputUi(_txtCpMsgText, _txtCpMsgCount, true);
                    ShowTransientNotice("Tulis isi pesan dulu sebelum mengaktifkan jadwal", UiTheme.AmberFg, true);
                    if (_txtCpMsgText != null) _txtCpMsgText.Focus();
                    return;
                }
                bool anyDay = false;
                for (int di = 0; di < 7; di++) { if (_cpMsgDaySelected[di]) { anyDay = true; break; } }
                if (!anyDay) { for (int di = 0; di < 5; di++) _cpMsgDaySelected[di] = true; }
                _cpMsgEnabledDraft = true;
                _cpMsgDirtyByUser = true;
                RefreshCpMsgScheduleDraftControls();
                QueueAutoSaveCpMsgSchedule(180);
            };
            Border msgSeg = UiTheme.WrapSegmentedGroup(_btnCpMsgOff, _btnCpMsgOn);
            Button btnCpMsgPreview = UiTheme.MakeButton("Pratinjau", UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd, new Thickness(12, 0, 12, 0));
            btnCpMsgPreview.Height = 30;
            btnCpMsgPreview.FontSize = 11.5;
            btnCpMsgPreview.Margin = new Thickness(0, 0, 8, 0);
            btnCpMsgPreview.ToolTip = "Uji tampilan popup pesan klien di layar";
            btnCpMsgPreview.Click += delegate
            {
                string previewBody = (_txtCpMsgText != null ? (_txtCpMsgText.Text ?? "").Trim() : string.Empty);
                if (previewBody.Length == 0)
                {
                    previewBody = "Contoh pesan terjadwal untuk PC klien. Pengguna bisa membalas langsung ke Admin.";
                }
                IntrusionCaptureHelper.ShowAdminBroadcastAsync(
                    string.IsNullOrEmpty(_cpSelectedGroup) ? "PC-KLIEN" : ("GRUP-" + _cpSelectedGroup),
                    previewBody,
                    delegate(string simReply)
                    {
                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (!_isClosingOrDisposed)
                                ShowTransientNotice("Simulasi balasan berhasil (tidak masuk log atau Telegram)", UiTheme.GreenFg, true);
                        }));
                        return true;
                    },
                    "PRATINJAU");
                ShowTransientNotice("Pratinjau ditampilkan (mode simulasi)", UiTheme.TextMuted, true);
            };
            _txtCpMsgSavedBadge = new TextBlock
            {
                Text = "Tersimpan & Sinkron",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel msgHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            msgHdrRight.Children.Add(_txtCpMsgSavedBadge);
            msgHdrRight.Children.Add(btnCpMsgPreview);
            msgHdrRight.Children.Add(msgSeg);
            DockPanel.SetDock(msgHdrRight, Dock.Right);
            msgHdr.Children.Add(msgHdrRight);

            StackPanel msgTitle = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            msgTitle.Children.Add(new TextBlock { Text = "Jadwal Pesan Layar", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
            msgTitle.Children.Add(new TextBlock { Text = "Kirim pengumuman ke layar klien sesuai jadwal. Pengguna bisa langsung membalas.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            msgHdr.Children.Add(msgTitle);
            msgTop.Child = msgHdr;
            msgOuter.Children.Add(msgTop);

            Border msgBody = new Border { Padding = new Thickness(20, 14, 20, 14) };
            StackPanel msgFields = new StackPanel();
            _pnlCpMsgControls = msgFields;

            StackPanel msgDaysPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            for (int d = 0; d < 7; d++)
            {
                int dayIdx = d;
                Button db = UiTheme.MakeButton(dayNames[d], UiTheme.BgCardAlt, UiTheme.TextMuted, UiTheme.BorderCard, new Thickness(0));
                db.Width = 52;
                db.Height = 32;
                if (d > 0) db.Margin = new Thickness(5, 0, 0, 0);
                db.Click += delegate
                {
                    if (_cpMsgDaySelected[dayIdx])
                    {
                        int activeCnt = 0;
                        for (int ci = 0; ci < 7; ci++) { if (_cpMsgDaySelected[ci]) activeCnt++; }
                        if (_cpMsgEnabledDraft && activeCnt <= 1)
                        {
                            ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                            return;
                        }
                    }
                    _cpMsgDaySelected[dayIdx] = !_cpMsgDaySelected[dayIdx];
                    _cpMsgDirtyByUser = true;
                    RefreshCpMsgScheduleDraftControls();
                    QueueAutoSaveCpMsgSchedule(180);
                };
                _btnCpMsgDays[d] = db;
                msgDaysPanel.Children.Add(db);
            }
            msgFields.Children.Add(MakeScheduleFormRow("Hari Aktif", "Hari kirim pesan", msgDaysPanel, false));

            StackPanel msgTimePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtCpMsgTime = MakeUniformTextBox();
            _txtCpMsgTime.Width = 176;
            _txtCpMsgTime.Height = 32;
            _txtCpMsgTime.FontFamily = UiTheme.MonoFont;
            _txtCpMsgTime.Padding = new Thickness(10, 0, 10, 0);
            _txtCpMsgTime.Text = "16:50";
            _txtCpMsgTime.TextChanged += delegate
            {
                if (_suppressCpMsgTextEvents) return;
                _cpMsgDirtyByUser = true;
                if (ValidateMultiTimeInputUi(_txtCpMsgTime, _txtCpMsgTimeHint))
                {
                    QueueAutoSaveCpMsgSchedule(550);
                }
                else
                {
                    if (_cpMsgSaveTimer != null) _cpMsgSaveTimer.Stop();
                    Interlocked.Increment(ref _cpMsgSaveGen);
                }
            };
            _txtCpMsgTime.LostFocus += delegate
            {
                if (_cpMsgDirtyByUser && ValidateMultiTimeInputUi(_txtCpMsgTime, _txtCpMsgTimeHint)) CommitAutoSaveCpMsgSchedule();
            };
            _txtCpMsgTime.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && ValidateMultiTimeInputUi(_txtCpMsgTime, _txtCpMsgTimeHint)) CommitAutoSaveCpMsgSchedule();
            };
            msgTimePanel.Children.Add(_txtCpMsgTime);
            _txtCpMsgTimeHint = new TextBlock { Text = "Pisahkan koma, misal 08:00, 16:50", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            msgTimePanel.Children.Add(_txtCpMsgTimeHint);
            msgFields.Children.Add(MakeScheduleFormRow("Jam Kirim", "Format 24 jam, maks. 6 jam", msgTimePanel, true));

            StackPanel msgTextCol = new StackPanel { Width = 394, HorizontalAlignment = HorizontalAlignment.Left };
            Grid msgBoxWrap = new Grid { Width = 394, HorizontalAlignment = HorizontalAlignment.Left };
            _txtCpMsgText = MakeUniformTextBox();
            _txtCpMsgText.Width = 394;
            _txtCpMsgText.Height = 88;
            _txtCpMsgText.MaxLength = 300;
            _txtCpMsgText.AcceptsReturn = true;
            _txtCpMsgText.TextWrapping = TextWrapping.Wrap;
            _txtCpMsgText.VerticalContentAlignment = VerticalAlignment.Top;
            _txtCpMsgText.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            _txtCpMsgText.Padding = new Thickness(10, 8, 10, 8);
            _txtCpMsgPlaceholder = new TextBlock
            {
                Text = "Misal: Simpan dokumen dan matikan PC sebelum pulang.",
                Foreground = UiTheme.TextDim,
                FontSize = 11.5,
                Margin = new Thickness(11, 9, 11, 8),
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Top,
                IsHitTestVisible = false
            };
            _txtCpMsgCount = new TextBlock
            {
                Text = "0 / 300",
                Foreground = UiTheme.TextDim,
                FontSize = 11,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(0, 4, 2, 0)
            };
            _txtCpMsgText.TextChanged += delegate
            {
                string tVal = _txtCpMsgText.Text ?? string.Empty;
                _txtCpMsgPlaceholder.Visibility = string.IsNullOrEmpty(tVal) ? Visibility.Visible : Visibility.Collapsed;
                bool textValid = ValidateMsgTextInputUi(_txtCpMsgText, _txtCpMsgCount, _cpMsgEnabledDraft);
                if (_suppressCpMsgTextEvents) return;
                _cpMsgDirtyByUser = true;
                if (textValid && ValidateMultiTimeInputUi(_txtCpMsgTime, _txtCpMsgTimeHint))
                {
                    QueueAutoSaveCpMsgSchedule(650);
                }
                else
                {
                    if (_cpMsgSaveTimer != null) _cpMsgSaveTimer.Stop();
                    Interlocked.Increment(ref _cpMsgSaveGen);
                }
            };
            _txtCpMsgText.LostFocus += delegate
            {
                if (_cpMsgDirtyByUser && ValidateMultiTimeInputUi(_txtCpMsgTime, _txtCpMsgTimeHint)) CommitAutoSaveCpMsgSchedule();
            };
            msgBoxWrap.Children.Add(_txtCpMsgText);
            msgBoxWrap.Children.Add(_txtCpMsgPlaceholder);
            msgTextCol.Children.Add(msgBoxWrap);
            msgTextCol.Children.Add(_txtCpMsgCount);
            msgFields.Children.Add(MakeScheduleFormRow("Isi Pesan", "Teks yang tampil di layar", msgTextCol, true, true));

            RefreshCpMsgScheduleDraftControls();
            msgBody.Child = msgFields;
            msgOuter.Children.Add(msgBody);
            msgCard.Child = msgOuter;
            main.Children.Add(msgCard);

            sv.Content = main;
            return sv;
        }

        private void SwitchClientPolicySubView(int subIndex)
        {
            if (subIndex < 1 || subIndex > 7) subIndex = 1;
            _cpSubViewIndex = subIndex;
            if (_btnCpSubAccess != null) StyleSegmentBtn(_btnCpSubAccess, subIndex == 6, "Blue");
            if (_btnCpSubWl != null) StyleSegmentBtn(_btnCpSubWl, subIndex == 1, "Blue");
            if (_btnCpSubSched != null) StyleSegmentBtn(_btnCpSubSched, subIndex == 2, "Blue");
            if (_btnCpSubPower != null) StyleSegmentBtn(_btnCpSubPower, subIndex == 5, "Blue");
            if (_btnCpSubMsg != null) StyleSegmentBtn(_btnCpSubMsg, subIndex == 7, "Blue");
            if (_btnCpSubSys != null) StyleSegmentBtn(_btnCpSubSys, subIndex == 3, "Blue");
            if (_btnCpSubTools != null) StyleSegmentBtn(_btnCpSubTools, subIndex == 4, "Blue");

            if (_viewCpAccess != null) _viewCpAccess.Visibility = (subIndex == 6) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewCpWl != null) _viewCpWl.Visibility = (subIndex == 1) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewCpSched != null) _viewCpSched.Visibility = (subIndex == 2) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewCpPower != null) _viewCpPower.Visibility = (subIndex == 5) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewCpMsg != null) _viewCpMsg.Visibility = (subIndex == 7) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewCpSys != null) _viewCpSys.Visibility = (subIndex == 3) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewCpTools != null) _viewCpTools.Visibility = (subIndex == 4) ? Visibility.Visible : Visibility.Collapsed;

            UpdateClientPolicyGroupBannerAndLocks();
        }

        private ClientPolicyState ResolveActiveClientPolicyForUi(DashboardState s, out bool isCustomGroupOut)
        {
            isCustomGroupOut = false;
            if (s == null) return new ClientPolicyState();
            if (!string.IsNullOrEmpty(_cpSelectedGroup) && s.GroupClientPolicies != null)
            {
                ClientPolicyState gp;
                if (s.GroupClientPolicies.TryGetValue(_cpSelectedGroup, out gp) && gp != null)
                {
                    isCustomGroupOut = true;
                    return gp;
                }
            }
            return s.ClientPolicy ?? new ClientPolicyState();
        }

        private bool IsActiveClientPolicyGroupReadOnly()
        {
            if (string.IsNullOrEmpty(_cpSelectedGroup)) return false;
            return _currentState == null ||
                   _currentState.GroupClientPolicies == null ||
                   !_currentState.GroupClientPolicies.ContainsKey(_cpSelectedGroup);
        }

        private void SelectClientPolicyGroupUi(string groupName)
        {
            string norm = UsbEngine.NormalizePcGroupName(groupName);
            string nextGrp = string.IsNullOrEmpty(norm) ? string.Empty : norm.ToUpperInvariant();
            string oldGrp = _cpSelectedGroup;

            // Flush any pending auto-saves against the PREVIOUS group BEFORE switching selection
            if (!string.Equals(oldGrp, nextGrp, StringComparison.OrdinalIgnoreCase))
            {
                FlushPendingClientPolicyAutoSavesSync(oldGrp);
            }

            _cpSelectedGroup = nextGrp;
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
            if ((_txtCpSchedStart != null && _txtCpSchedStart.IsKeyboardFocused) ||
                (_txtCpSchedEnd != null && _txtCpSchedEnd.IsKeyboardFocused) ||
                (_txtCpPwrTime != null && _txtCpPwrTime.IsKeyboardFocused) ||
                (_txtCpPwrMsg != null && _txtCpPwrMsg.IsKeyboardFocused) ||
                (_txtCpWakeTime != null && _txtCpWakeTime.IsKeyboardFocused) ||
                (_txtCpMsgTime != null && _txtCpMsgTime.IsKeyboardFocused) ||
                (_txtCpMsgText != null && _txtCpMsgText.IsKeyboardFocused))
            {
                try { Keyboard.ClearFocus(); } catch { }
            }
            if (_currentState != null) BindClientPolicyState(_currentState);
        }

        private void UpdateClientPolicyGroupBannerAndLocks()
        {
            bool isCustom = false;
            if (!string.IsNullOrEmpty(_cpSelectedGroup) && _currentState != null && _currentState.GroupClientPolicies != null)
            {
                isCustom = _currentState.GroupClientPolicies.ContainsKey(_cpSelectedGroup);
            }

            if (_btnCpGroupScope != null)
            {
                string scopeLbl = string.IsNullOrEmpty(_cpSelectedGroup)
                    ? "Target: Default"
                    : string.Format("Grup: {0} ({1})", _cpSelectedGroup, isCustom ? "Kustom" : "Default");
                SetIconButtonLabel(_btnCpGroupScope, scopeLbl);
                _btnCpGroupScope.ToolTip = string.IsNullOrEmpty(_cpSelectedGroup)
                    ? "Pilih cakupan kebijakan: Default (semua klien) atau kustom per Grup"
                    : scopeLbl;
                ArrangeResponsiveToolbar(_cpTopBarGrid, _cpSegBar, _btnCpGroupScope);
            }

            bool hasGroup = !string.IsNullOrEmpty(_cpSelectedGroup);
            bool lockFiveTabs = hasGroup && !isCustom;

            if (_cpGroupBanner != null && _txtCpGroupBanner != null && _btnCpGroupAction != null)
            {
                if (!hasGroup)
                {
                    _cpGroupBanner.Visibility = Visibility.Collapsed;
                }
                else
                {
                    _cpGroupBanner.Visibility = Visibility.Visible;
                    if (!isCustom)
                    {
                        _cpGroupBanner.Background = UiTheme.BgCardAlt;
                        _cpGroupBanner.BorderBrush = UiTheme.BorderCard;
                        _txtCpGroupBanner.Text = string.Format("Grup {0} mengikuti kebijakan Default.", _cpSelectedGroup);
                        _txtCpGroupBanner.Foreground = UiTheme.TextBody;
                        _btnCpGroupAction.Content = "Kustomisasi Grup Ini";
                        _btnCpGroupAction.Background = UiTheme.PrimaryBg;
                        _btnCpGroupAction.Foreground = UiTheme.PrimaryFg;
                        _btnCpGroupAction.BorderBrush = UiTheme.PrimaryBd;
                        _btnCpGroupAction.Visibility = Visibility.Visible;
                    }
                    else
                    {
                        _cpGroupBanner.Background = UiTheme.AccentSoftBg;
                        _cpGroupBanner.BorderBrush = UiTheme.AccentBorder;
                        _txtCpGroupBanner.Text = string.Format("Kebijakan khusus Grup {0} aktif · hanya berlaku untuk PC di grup {0}.", _cpSelectedGroup);
                        _txtCpGroupBanner.Foreground = UiTheme.TextWhite;
                        _btnCpGroupAction.Content = "Reset ke Default";
                        _btnCpGroupAction.Background = UiTheme.BtnSecBg;
                        _btnCpGroupAction.Foreground = UiTheme.RedFg;
                        _btnCpGroupAction.BorderBrush = UiTheme.RedBd;
                        _btnCpGroupAction.Visibility = Visibility.Visible;
                    }
                }
            }

            // Lock inner content of ScrollViewer tabs so admin can still scroll to inspect inherited Default values
            UIElement[] scrollScopedViews = new UIElement[] { _viewCpAccess, _viewCpSched, _viewCpPower, _viewCpMsg, _viewCpSys, _viewCpTools };
            for (int i = 0; i < scrollScopedViews.Length; i++)
            {
                UIElement v = scrollScopedViews[i];
                if (v == null) continue;
                ScrollViewer sv = v as ScrollViewer;
                UIElement targetEl = (sv != null && sv.Content is UIElement) ? (UIElement)sv.Content : v;
                targetEl.IsEnabled = !lockFiveTabs;
                targetEl.Opacity = lockFiveTabs ? 0.48 : 1.0;
            }
            // Keep Whitelist/Blacklist tab switch buttons & scrolling active even when read-only; dim lists & disable mutations
            if (_viewCpWl != null)
            {
                _viewCpWl.IsEnabled = true;
                _viewCpWl.Opacity = 1.0;
            }
            if (_lstCpConnectedUsb != null) _lstCpConnectedUsb.Opacity = lockFiveTabs ? 0.52 : 1.0;
            if (_lstCpWhitelist != null) _lstCpWhitelist.Opacity = lockFiveTabs ? 0.52 : 1.0;
            if (_lstCpBlacklist != null) _lstCpBlacklist.Opacity = lockFiveTabs ? 0.52 : 1.0;
            SwitchCpDevFilter(_cpDevFilter);
        }

        private void OnCpGroupScopeMenuClick(object sender, RoutedEventArgs e)
        {
            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());

            MenuItem miDef = new MenuItem
            {
                Header = string.IsNullOrEmpty(_cpSelectedGroup) ? "✓ Default (Semua Klien)" : "Default (Semua Klien)",
                FontWeight = string.IsNullOrEmpty(_cpSelectedGroup) ? FontWeights.SemiBold : FontWeights.Normal
            };
            miDef.Click += delegate { SelectClientPolicyGroupUi(string.Empty); };
            cm.Items.Add(miDef);

            SortedSet<string> allGroups = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            if (_currentState != null && _currentState.FleetNodes != null)
            {
                for (int i = 0; i < _currentState.FleetNodes.Count; i++)
                {
                    FleetNodeRecord n = _currentState.FleetNodes[i];
                    if (n == null || n.IsCoordinatorSelf) continue;
                    if (string.Equals(n.Status, "Revoked", StringComparison.OrdinalIgnoreCase)) continue;
                    string g = UsbEngine.NormalizePcGroupName(n.GroupName);
                    if (!string.IsNullOrEmpty(g)) allGroups.Add(g.ToUpperInvariant());
                }
            }
            if (_currentState != null && _currentState.GroupClientPolicies != null)
            {
                foreach (string gk in _currentState.GroupClientPolicies.Keys)
                {
                    string g = UsbEngine.NormalizePcGroupName(gk);
                    if (!string.IsNullOrEmpty(g)) allGroups.Add(g.ToUpperInvariant());
                }
            }

            if (allGroups.Count > 0)
            {
                cm.Items.Add(new Separator());
                foreach (string grp in allGroups)
                {
                    string targetGrp = grp;
                    bool isCustom = _currentState != null && _currentState.GroupClientPolicies != null && _currentState.GroupClientPolicies.ContainsKey(targetGrp);
                    bool isSel = string.Equals(_cpSelectedGroup, targetGrp, StringComparison.OrdinalIgnoreCase);
                    string lbl = string.Format("{0}{1} · {2}", isSel ? "✓ " : "", targetGrp, isCustom ? "Kustom" : "Ikut Default");
                    MenuItem miG = new MenuItem
                    {
                        Header = lbl.Replace("_", "__"),
                        Foreground = isCustom ? UiTheme.AccentText : UiTheme.TextBody,
                        FontWeight = isSel ? FontWeights.SemiBold : FontWeights.Normal
                    };
                    miG.Click += delegate { SelectClientPolicyGroupUi(targetGrp); };
                    cm.Items.Add(miG);
                }
            }

            cm.Items.Add(new Separator());
            MenuItem miNewGrp = new MenuItem { Header = "+ Buat Kebijakan Grup Baru...", Foreground = UiTheme.GreenFg };
            miNewGrp.Click += delegate
            {
                if (_securityLocked || !IsVisible) return;
                PromptInputDialog dlg = new PromptInputDialog(
                    this,
                    "Buat Kebijakan Khusus Grup",
                    "Isi nama grup (contoh: HRD, PURCHASING, KASIR). Pengaturan awal disalin dari Default.",
                    "Nama Grup",
                    "",
                    false,
                    null,
                    null,
                    "Buat & Kustomisasi");
                dlg.ShowDialog();
                if (!dlg.Confirmed) return;
                string gName = UsbEngine.NormalizePcGroupName(dlg.Value1).ToUpperInvariant();
                if (string.IsNullOrEmpty(gName))
                {
                    ShowTransientNotice("Nama grup tidak valid", UiTheme.AmberFg, true);
                    return;
                }
                FlushPendingClientPolicyAutoSavesSync(_cpSelectedGroup);
                RunAsyncWithCallback(
                    "Menyiapkan kebijakan Grup " + gName + "...",
                    delegate { lock (_autoSaveBgLock) { _engine.EnableGroupClientPolicy(gName); } },
                    "Kebijakan khusus Grup " + gName + " aktif",
                    delegate { SelectClientPolicyGroupUi(gName); });
            };
            cm.Items.Add(miNewGrp);

            TrackContextMenuSet(_openMiscMenus, cm);
            cm.PlacementTarget = _btnCpGroupScope;
            cm.IsOpen = true;
        }

        private void OnCpGroupBannerActionClick(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(_cpSelectedGroup)) return;
            string grp = _cpSelectedGroup;
            bool isCustom = _currentState != null && _currentState.GroupClientPolicies != null && _currentState.GroupClientPolicies.ContainsKey(grp);
            if (!isCustom)
            {
                RunAsyncWithCallback(
                    "Menyalin kebijakan Default ke Grup " + grp + "...",
                    delegate
                    {
                        lock (_autoSaveBgLock) { _engine.EnableGroupClientPolicy(grp); }
                    },
                    "Kebijakan khusus Grup " + grp + " aktif",
                    delegate { UpdateClientPolicyGroupBannerAndLocks(); });
            }
            else
            {
                if (!ModernDialog.Confirm(
                    this,
                    "Reset Kebijakan Grup " + grp,
                    string.Format("Kembalikan Grup {0} ke kebijakan Default?\nSemua pengaturan khusus grup ini akan dihapus.", grp)))
                {
                    return;
                }
                // Cancel & invalidate any pending debounced auto-saves AFTER user confirms reset so they can never resurrect the group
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
                RunAsyncWithCallback(
                    "Mengembalikan Grup " + grp + " ke Default...",
                    delegate
                    {
                        lock (_autoSaveBgLock) { _engine.ResetGroupClientPolicyToDefault(grp); }
                    },
                    "Grup " + grp + " dikembalikan ke Default",
                    delegate { SelectClientPolicyGroupUi(grp); });
            }
        }


        private static bool IsConnectedItemInClientWhitelist(ConnectedUsbItem ci, ClientPolicyState cp)
        {
            if (ci == null || cp == null || cp.Whitelist == null) return false;
            for (int i = 0; i < cp.Whitelist.Count; i++)
            {
                if (DoesWhitelistItemMatchConnected(ci, cp.Whitelist[i])) return true;
            }
            return false;
        }

        private static bool IsConnectedItemInClientBlacklist(ConnectedUsbItem ci, ClientPolicyState cp)
        {
            if (ci == null || cp == null || cp.Blacklist == null) return false;
            for (int i = 0; i < cp.Blacklist.Count; i++)
            {
                if (DoesBlacklistItemMatchConnected(ci, cp.Blacklist[i])) return true;
            }
            return false;
        }

        private static bool DoesScopeConflictWithMasterKeyList(ConnectedUsbItem ci, string scope, List<MasterKeyItem> keys)
        {
            if (ci == null || keys == null || keys.Count == 0) return false;
            bool isModel = string.Equals(scope, "Model", StringComparison.OrdinalIgnoreCase);
            for (int i = 0; i < keys.Count; i++)
            {
                MasterKeyItem mk = keys[i];
                if (mk == null) continue;
                if (IsConnectedItemMatchingMasterKeyItem(ci, mk)) return true;
                if (isModel && !string.IsNullOrEmpty(mk.HardwareId) && !string.IsNullOrEmpty(ci.HardwareId) &&
                    string.Equals(mk.HardwareId, ci.HardwareId, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static bool IsConnectedItemMatchingMasterKeyItem(ConnectedUsbItem ci, MasterKeyItem mk)
        {
            if (ci == null || mk == null) return false;
            if (!string.IsNullOrEmpty(mk.InstanceId) &&
                string.Equals(mk.InstanceId, ci.InstanceId, StringComparison.OrdinalIgnoreCase)) return true;
            if (!string.IsNullOrEmpty(mk.Serial) && !string.IsNullOrEmpty(ci.SerialNumber) &&
                string.Equals(mk.Serial, ci.SerialNumber, StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrEmpty(mk.HardwareId) || string.IsNullOrEmpty(ci.HardwareId) ||
                    string.Equals(mk.HardwareId, ci.HardwareId, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static List<MasterKeyItem> GetEffectiveClientMasterKeys(ClientPolicyState cp)
        {
            List<MasterKeyItem> res = new List<MasterKeyItem>();
            if (cp == null) return res;
            if (cp.MasterKeys != null && cp.MasterKeys.Count > 0)
            {
                res.AddRange(cp.MasterKeys);
                return res;
            }
            if (!string.IsNullOrEmpty(cp.MasterKeyHardwareId) || !string.IsNullOrEmpty(cp.MasterKeyInstanceId) || !string.IsNullOrEmpty(cp.MasterKeySerial))
            {
                res.Add(new MasterKeyItem
                {
                    Name = cp.MasterKeyName,
                    HardwareId = cp.MasterKeyHardwareId,
                    Serial = cp.MasterKeySerial,
                    InstanceId = cp.MasterKeyInstanceId
                });
            }
            return res;
        }

        private static bool IsConnectedItemInClientMasterKeyList(ConnectedUsbItem ci, ClientPolicyState cp)
        {
            if (ci == null || cp == null) return false;
            List<MasterKeyItem> keys = GetEffectiveClientMasterKeys(cp);
            for (int i = 0; i < keys.Count; i++)
            {
                if (IsConnectedItemMatchingMasterKeyItem(ci, keys[i])) return true;
            }
            return false;
        }

        private static bool IsConnectedItemClientMasterKey(ConnectedUsbItem ci, ClientPolicyState cp)
        {
            if (ci == null || cp == null || !cp.MasterKeyEnabled) return false;
            return IsConnectedItemInClientMasterKeyList(ci, cp);
        }

        internal static bool DoesWhitelistItemMatchConnected(ConnectedUsbItem ci, WhitelistItem w)
        {
            if (ci == null || w == null) return false;
            if (!string.IsNullOrEmpty(w.InstanceId) && !string.IsNullOrEmpty(ci.InstanceId) &&
                string.Equals(w.InstanceId, ci.InstanceId, StringComparison.OrdinalIgnoreCase)) return true;
            bool isSerial = string.Equals(w.MatchScope, "Serial", StringComparison.OrdinalIgnoreCase);
            if (isSerial)
            {
                if (!string.IsNullOrEmpty(w.SerialNumber) && !string.IsNullOrEmpty(ci.SerialNumber) &&
                    string.Equals(w.SerialNumber, ci.SerialNumber, StringComparison.OrdinalIgnoreCase))
                {
                    if (string.IsNullOrEmpty(w.HardwareId) || string.IsNullOrEmpty(ci.HardwareId) ||
                        string.Equals(w.HardwareId, ci.HardwareId, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                return false;
            }
            if (!string.IsNullOrEmpty(w.HardwareId) && !string.IsNullOrEmpty(ci.HardwareId) &&
                string.Equals(w.HardwareId, ci.HardwareId, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        internal static bool DoesBlacklistItemMatchConnected(ConnectedUsbItem ci, BlacklistItem b)
        {
            if (ci == null || b == null) return false;
            if (!string.IsNullOrEmpty(b.InstanceId) && !string.IsNullOrEmpty(ci.InstanceId) &&
                string.Equals(b.InstanceId, ci.InstanceId, StringComparison.OrdinalIgnoreCase)) return true;
            bool isSerial = string.Equals(b.MatchScope, "Serial", StringComparison.OrdinalIgnoreCase);
            if (isSerial)
            {
                if (!string.IsNullOrEmpty(b.SerialNumber) && !string.IsNullOrEmpty(ci.SerialNumber) &&
                    string.Equals(b.SerialNumber, ci.SerialNumber, StringComparison.OrdinalIgnoreCase))
                {
                    if (string.IsNullOrEmpty(b.HardwareId) || string.IsNullOrEmpty(ci.HardwareId) ||
                        string.Equals(b.HardwareId, ci.HardwareId, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                return false;
            }
            if (!string.IsNullOrEmpty(b.HardwareId) && !string.IsNullOrEmpty(ci.HardwareId) &&
                string.Equals(b.HardwareId, ci.HardwareId, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static WhitelistItem FindMatchingWhitelistItem(ConnectedUsbItem ci, List<WhitelistItem> list, bool onlyLocal)
        {
            if (ci == null || list == null) return null;
            for (int i = 0; i < list.Count; i++)
            {
                WhitelistItem w = list[i];
                if (onlyLocal && w.IsFromServer) continue;
                if (DoesWhitelistItemMatchConnected(ci, w)) return w;
            }
            return null;
        }

        private static bool HasMatchingServerWhitelist(ConnectedUsbItem ci, List<WhitelistItem> list)
        {
            if (ci == null || list == null) return false;
            for (int i = 0; i < list.Count; i++)
            {
                if (list[i].IsFromServer && DoesWhitelistItemMatchConnected(ci, list[i])) return true;
            }
            return false;
        }

        private static BlacklistItem FindMatchingBlacklistItem(ConnectedUsbItem ci, List<BlacklistItem> list, bool onlyLocal)
        {
            if (ci == null || list == null) return null;
            for (int i = 0; i < list.Count; i++)
            {
                BlacklistItem b = list[i];
                if (onlyLocal && b.IsFromServer) continue;
                if (DoesBlacklistItemMatchConnected(ci, b)) return b;
            }
            return null;
        }

        private static bool HasMatchingServerBlacklist(ConnectedUsbItem ci, List<BlacklistItem> list)
        {
            if (ci == null || list == null) return false;
            for (int i = 0; i < list.Count; i++)
            {
                if (list[i].IsFromServer && DoesBlacklistItemMatchConnected(ci, list[i])) return true;
            }
            return false;
        }

        private static string FindMatchingWhitelistKey(ConnectedUsbItem ci, List<WhitelistItem> list)
        {
            WhitelistItem w = FindMatchingWhitelistItem(ci, list, false);
            return w != null ? w.InstanceId : (ci != null ? ci.InstanceId : string.Empty);
        }

        private static string FindMatchingBlacklistKey(ConnectedUsbItem ci, List<BlacklistItem> list)
        {
            BlacklistItem b = FindMatchingBlacklistItem(ci, list, false);
            if (b != null) return !string.IsNullOrEmpty(b.InstanceId) ? b.InstanceId : b.HardwareId;
            if (ci == null) return string.Empty;
            return !string.IsNullOrEmpty(ci.InstanceId) ? ci.InstanceId : ci.HardwareId;
        }

        private ContextMenu BuildConnectedDeviceWlBlMenu(ConnectedUsbItem ci, bool isWl, bool isBl, bool isMk, bool isClientPolicy)
        {
            ContextMenu cm = new ContextMenu();
            cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
            TrackDevContextMenuLifecycle(cm);
            ConnectedUsbItem target = ci;
            string defaultScope = ci.HasUniqueSerial ? "Serial" : "Model";
            bool isAgentLocal = !isClientPolicy && IsClientRoleActive();
            string wlPrefix = isAgentLocal ? "Whitelist Lokal · " : "Whitelist · ";

            if (isAgentLocal)
            {
                List<WhitelistItem> curWl = _currentState != null ? _currentState.Whitelist : null;
                List<BlacklistItem> curBl = _currentState != null ? _currentState.Blacklist : null;
                bool hasServerBl = isBl && HasMatchingServerBlacklist(ci, curBl);
                BlacklistItem localBl = isBl ? FindMatchingBlacklistItem(ci, curBl, true) : null;
                bool hasServerWl = isWl && HasMatchingServerWhitelist(ci, curWl);
                WhitelistItem localWl = isWl ? FindMatchingWhitelistItem(ci, curWl, true) : null;

                if (isBl)
                {
                    if (hasServerBl)
                    {
                        cm.Items.Add(new MenuItem { Header = "Diblokir oleh PC Server", IsEnabled = false });
                    }
                    if (localBl != null)
                    {
                        if (cm.Items.Count > 0) cm.Items.Add(new Separator());
                        string localBlKey = !string.IsNullOrEmpty(localBl.InstanceId) ? localBl.InstanceId : localBl.HardwareId;
                        MenuItem miRemLocalBl = new MenuItem { Header = "Cabut dari Blacklist (Lokal)", Foreground = UiTheme.GreenFg };
                        miRemLocalBl.Click += delegate { RemoveLocalBlacklistItem(localBlKey, target.Name); };
                        cm.Items.Add(miRemLocalBl);
                        if (hasServerWl && !hasServerBl)
                        {
                            cm.Items.Add(new MenuItem { Header = "Whitelist Server aktif kembali setelah dicabut", IsEnabled = false });
                        }
                    }
                    if (cm.Items.Count == 0)
                    {
                        cm.Items.Add(new MenuItem { Header = "Diblokir melalui perangkat induk / kebijakan aktif", IsEnabled = false });
                    }
                    return cm;
                }

                if (!isWl)
                {
                    MenuItem miPerm = new MenuItem { Header = wlPrefix + "Permanen" };
                    miPerm.Click += delegate { AddWlItemDirect(target, defaultScope, 0, false); };
                    cm.Items.Add(miPerm);

                    MenuItem mi1h = new MenuItem { Header = wlPrefix + "1 Jam" };
                    mi1h.Click += delegate { AddWlItemDirect(target, defaultScope, 60, false); };
                    cm.Items.Add(mi1h);

                    MenuItem mi1d = new MenuItem { Header = wlPrefix + "1 Hari" };
                    mi1d.Click += delegate { AddWlItemDirect(target, defaultScope, 1440, false); };
                    cm.Items.Add(mi1d);

                    MenuItem mi7d = new MenuItem { Header = wlPrefix + "7 Hari" };
                    mi7d.Click += delegate { AddWlItemDirect(target, defaultScope, 10080, false); };
                    cm.Items.Add(mi7d);

                    if (ci.HasUniqueSerial)
                    {
                        MenuItem miModel = new MenuItem { Header = wlPrefix + "Semua Tipe (Model)" };
                        miModel.Click += delegate { AddWlItemDirect(target, "Model", 0, false); };
                        cm.Items.Add(miModel);
                    }
                }
                else
                {
                    if (localWl != null)
                    {
                        string localWlKey = localWl.InstanceId;
                        MenuItem miRemLocalWl = new MenuItem { Header = "Hapus dari Whitelist (Lokal)", Foreground = UiTheme.RedFg };
                        miRemLocalWl.Click += delegate { RemoveLocalWhitelistItem(localWlKey, target.Name); };
                        cm.Items.Add(miRemLocalWl);
                    }
                    if (hasServerWl)
                    {
                        cm.Items.Add(new MenuItem { Header = "Whitelist dari PC Server", IsEnabled = false });
                    }
                    if (localWl == null && !hasServerWl)
                    {
                        cm.Items.Add(new MenuItem { Header = "Diizinkan melalui perangkat induk / kebijakan aktif", IsEnabled = false });
                    }
                }

                if (!isMk)
                {
                    if (cm.Items.Count > 0) cm.Items.Add(new Separator());
                    MenuItem miBl = new MenuItem { Header = "Blacklist Perangkat (Lokal)", Foreground = UiTheme.RedFg };
                    miBl.Click += delegate { AddBlItemDirect(target, defaultScope, false); };
                    cm.Items.Add(miBl);

                    if (ci.HasUniqueSerial)
                    {
                        MenuItem miBlModel = new MenuItem { Header = "Blacklist Lokal · Semua Tipe (Model)", Foreground = UiTheme.RedFg };
                        miBlModel.Click += delegate { AddBlItemDirect(target, "Model", false); };
                        cm.Items.Add(miBlModel);
                    }
                }

                return cm;
            }

            if (!isWl && !isBl)
            {
                MenuItem miPerm = new MenuItem { Header = wlPrefix + "Permanen" };
                miPerm.Click += delegate { AddWlItemDirect(target, defaultScope, 0, isClientPolicy); };
                cm.Items.Add(miPerm);

                MenuItem mi1h = new MenuItem { Header = wlPrefix + "1 Jam" };
                mi1h.Click += delegate { AddWlItemDirect(target, defaultScope, 60, isClientPolicy); };
                cm.Items.Add(mi1h);

                MenuItem mi1d = new MenuItem { Header = wlPrefix + "1 Hari" };
                mi1d.Click += delegate { AddWlItemDirect(target, defaultScope, 1440, isClientPolicy); };
                cm.Items.Add(mi1d);

                MenuItem mi7d = new MenuItem { Header = wlPrefix + "7 Hari" };
                mi7d.Click += delegate { AddWlItemDirect(target, defaultScope, 10080, isClientPolicy); };
                cm.Items.Add(mi7d);

                if (ci.HasUniqueSerial)
                {
                    MenuItem miModel = new MenuItem { Header = wlPrefix + "Semua Tipe (Model)" };
                    miModel.Click += delegate { AddWlItemDirect(target, "Model", 0, isClientPolicy); };
                    cm.Items.Add(miModel);
                }
            }
            else if (isWl)
            {
                MenuItem miRemWl = new MenuItem { Header = "Hapus dari Whitelist", Foreground = UiTheme.RedFg };
                miRemWl.Click += delegate
                {
                    if (isClientPolicy)
                    {
                        bool dummyCustom;
                        ClientPolicyState actCp = ResolveActiveClientPolicyForUi(_currentState, out dummyCustom);
                        List<WhitelistItem> wl = actCp != null ? actCp.Whitelist : null;
                        RemoveCpWhitelistItem(FindMatchingWhitelistKey(target, wl), target.Name);
                    }
                    else
                    {
                        List<WhitelistItem> wl = _currentState != null ? _currentState.Whitelist : null;
                        RemoveLocalWhitelistItem(FindMatchingWhitelistKey(target, wl), target.Name);
                    }
                };
                cm.Items.Add(miRemWl);
            }

            // Perangkat Kunci Admin dikelola terpusat di menu Pengaturan -> PIN & Akses

            if (isBl)
            {
                if (cm.Items.Count > 0) cm.Items.Add(new Separator());
                MenuItem miRemBl = new MenuItem { Header = "Cabut dari Blacklist", Foreground = UiTheme.GreenFg };
                miRemBl.Click += delegate
                {
                    if (isClientPolicy)
                    {
                        bool dummyCustom;
                        ClientPolicyState actCp = ResolveActiveClientPolicyForUi(_currentState, out dummyCustom);
                        List<BlacklistItem> bl = actCp != null ? actCp.Blacklist : null;
                        RemoveCpBlacklistItem(FindMatchingBlacklistKey(target, bl), target.Name);
                    }
                    else
                    {
                        List<BlacklistItem> bl = _currentState != null ? _currentState.Blacklist : null;
                        RemoveLocalBlacklistItem(FindMatchingBlacklistKey(target, bl), target.Name);
                    }
                };
                cm.Items.Add(miRemBl);
            }
            else if (!isMk)
            {
                if (cm.Items.Count > 0) cm.Items.Add(new Separator());
                MenuItem miBl = new MenuItem { Header = "Blacklist Perangkat", Foreground = UiTheme.RedFg };
                miBl.Click += delegate { AddBlItemDirect(target, defaultScope, isClientPolicy); };
                cm.Items.Add(miBl);

                if (ci.HasUniqueSerial)
                {
                    MenuItem miBlModel = new MenuItem { Header = "Blacklist · Semua Tipe (Model)", Foreground = UiTheme.RedFg };
                    miBlModel.Click += delegate { AddBlItemDirect(target, "Model", isClientPolicy); };
                    cm.Items.Add(miBlModel);
                }
            }

            return cm;
        }

        private ListBoxItem MakeCpConnectedListItem(ConnectedUsbItem ci, ClientPolicyState cp, ClientPolicyState globalCp)
        {
            bool isMk = IsConnectedItemInClientMasterKeyList(ci, globalCp ?? cp);
            bool isBl = IsConnectedItemInClientBlacklist(ci, cp);
            bool isWl = IsConnectedItemInClientWhitelist(ci, cp);

            DockPanel dock = new DockPanel();
            string rightNote = isMk ? "Kunci Admin" : (isBl ? "Blacklist" : (isWl ? "Whitelist" : (ci.Protected ? "Dilindungi" : string.Empty)));
            Brush rightFg = isMk ? UiTheme.AmberFg : (isBl ? UiTheme.RedFg : (isWl ? UiTheme.AccentText : UiTheme.GreenFg));
            if (!string.IsNullOrEmpty(rightNote))
            {
                TextBlock tag = new TextBlock { Text = rightNote, Foreground = rightFg, FontSize = 11.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
                DockPanel.SetDock(tag, Dock.Right);
                dock.Children.Add(tag);
            }

            string icoPath = isMk ? UiIcons.Key : (isBl ? UiIcons.Alert : (isWl ? UiIcons.ShieldCheck : UiIcons.UsbPort));
            Brush icoBrush = isMk ? UiTheme.AmberFg : (isBl ? UiTheme.RedFg : (isWl ? UiTheme.AccentText : UiTheme.TextDim));
            StackPanel left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(UiIcons.Make(icoPath, 14, icoBrush, 1.9));
            left.Children.Add(MakeMasterKeyCategoryChip(ci));
            left.Children.Add(new TextBlock { Text = ci.Name, Foreground = UiTheme.TextWhite, FontSize = 12.5, FontWeight = FontWeights.Medium, Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center });
            string idInfo = ci.HasUniqueSerial ? ("SN:" + ci.SerialNumber) : ci.HardwareId;
            left.Children.Add(new TextBlock { Text = idInfo, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center });
            dock.Children.Add(left);

            ListBoxItem lbi = new ListBoxItem { Tag = ci, Content = dock };
            if (!IsActiveClientPolicyGroupReadOnly())
            {
                lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };
                lbi.ContextMenu = BuildConnectedDeviceWlBlMenu(ci, isWl, isBl, isMk, true);
            }
            return lbi;
        }

        private ListBoxItem MakeGlobalMasterKeyCandidateItem(ConnectedUsbItem ci, List<MasterKeyItem> regMks, bool mkEnabled)
        {
            bool isReg = false;
            if (regMks != null)
            {
                for (int i = 0; i < regMks.Count; i++)
                {
                    if (IsConnectedItemMatchingMasterKeyItem(ci, regMks[i])) { isReg = true; break; }
                }
            }
            bool isActiveKey = isReg && mkEnabled;
            DockPanel dock = new DockPanel();
            if (isReg || !ci.HasUniqueSerial)
            {
                TextBlock tag = new TextBlock
                {
                    Text = isActiveKey ? "Kunci Aktif" : (isReg ? "Terdaftar" : "Tanpa Serial"),
                    Foreground = isActiveKey ? UiTheme.GreenFg : UiTheme.TextDim,
                    FontSize = 11.5,
                    FontWeight = isActiveKey ? FontWeights.SemiBold : FontWeights.Normal,
                    VerticalAlignment = VerticalAlignment.Center
                };
                DockPanel.SetDock(tag, Dock.Right);
                dock.Children.Add(tag);
            }

            StackPanel left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(UiIcons.Make(isReg ? UiIcons.Key : UiIcons.UsbPort, 14, isActiveKey ? UiTheme.AccentText : UiTheme.TextDim, 1.9));
            left.Children.Add(MakeMasterKeyCategoryChip(ci));
            left.Children.Add(new TextBlock { Text = ci.Name, Foreground = UiTheme.TextWhite, FontSize = 12.5, FontWeight = FontWeights.Medium, Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center });
            string idInfo = IsClientRoleActive() ? "Terverifikasi Server" : (ci.HasUniqueSerial ? ("SN:" + ci.SerialNumber) : ci.HardwareId);
            left.Children.Add(new TextBlock { Text = idInfo, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center });
            dock.Children.Add(left);

            ListBoxItem lbi = new ListBoxItem { Tag = ci, Content = dock };
            lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };

            if (!IsClientRoleActive())
            {
                ContextMenu cm = new ContextMenu();
                cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
                TrackDevContextMenuLifecycle(cm);
                if (isReg)
                {
                    string remName = ci.Name;
                    string remInst = ci.InstanceId;
                    string remHw = ci.HardwareId;
                    string remSer = ci.SerialNumber;
                    MenuItem miClear = new MenuItem { Header = "Hapus Kunci Admin", Foreground = UiTheme.RedFg };
                    miClear.Click += delegate { RemoveLocalMasterKeyItem(remName, remInst, remHw, remSer); };
                    cm.Items.Add(miClear);
                }
                else
                {
                    ConnectedUsbItem targetItem = ci;
                    MenuItem miReg = new MenuItem { Header = "Jadikan Kunci Admin" };
                    miReg.Click += delegate { RegisterLocalMasterKeyItem(targetItem); };
                    cm.Items.Add(miReg);
                }
                lbi.ContextMenu = cm;
            }
            return lbi;
        }

        private ListBoxItem MakeGlobalOfflineMasterKeyItem(MasterKeyItem mk, bool mkEnabled)
        {
            DockPanel dock = new DockPanel();
            TextBlock tag = new TextBlock
            {
                Text = mkEnabled ? "Kunci Aktif" : "Terdaftar",
                Foreground = mkEnabled ? UiTheme.GreenFg : UiTheme.TextDim,
                FontSize = 11.5,
                FontWeight = mkEnabled ? FontWeights.SemiBold : FontWeights.Normal,
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(tag, Dock.Right);
            dock.Children.Add(tag);

            string dispName = string.IsNullOrEmpty(mk.Name) ? "Perangkat Kunci Admin" : mk.Name;
            StackPanel left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(UiIcons.Make(UiIcons.Key, 14, mkEnabled ? UiTheme.AccentText : UiTheme.TextDim, 1.9));
            left.Children.Add(new TextBlock
            {
                Text = dispName,
                Foreground = UiTheme.TextWhite,
                FontSize = 12.5,
                FontWeight = FontWeights.Medium,
                Margin = new Thickness(9, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center
            });
            string idInfo = IsClientRoleActive() ? "Terverifikasi Server" : (!string.IsNullOrEmpty(mk.Serial) ? ("SN:" + mk.Serial) : mk.HardwareId);
            if (!string.IsNullOrEmpty(idInfo))
            {
                left.Children.Add(new TextBlock { Text = idInfo, Foreground = UiTheme.TextDim, FontFamily = UiTheme.MonoFont, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center });
            }
            dock.Children.Add(left);

            ListBoxItem lbi = new ListBoxItem { Tag = mk, Content = dock };
            lbi.PreviewMouseRightButtonDown += delegate { lbi.IsSelected = true; };

            if (!IsClientRoleActive())
            {
                ContextMenu cm = new ContextMenu();
                cm.Resources.MergedDictionaries.Add(UiTheme.GetGlobalResources());
                TrackDevContextMenuLifecycle(cm);
                string remName = dispName;
                string remInst = mk.InstanceId;
                string remHw = mk.HardwareId;
                string remSer = mk.Serial;
                MenuItem miClear = new MenuItem { Header = "Hapus Kunci Admin", Foreground = UiTheme.RedFg };
                miClear.Click += delegate { RemoveLocalMasterKeyItem(remName, remInst, remHw, remSer); };
                cm.Items.Add(miClear);
                lbi.ContextMenu = cm;
            }
            return lbi;
        }

        private void BindClientPolicyState(DashboardState s)
        {
            if (s == null || _btnCpSubWl == null) return;
            bool forceRebindFromRemovedGroup = false;
            if (!string.IsNullOrEmpty(_cpSelectedGroup))
            {
                bool grpExists = (s.GroupClientPolicies != null && s.GroupClientPolicies.ContainsKey(_cpSelectedGroup));
                if (!grpExists && s.FleetNodes != null)
                {
                    for (int gi = 0; gi < s.FleetNodes.Count; gi++)
                    {
                        FleetNodeRecord gn = s.FleetNodes[gi];
                        if (gn != null && !string.Equals(gn.Status, "Revoked", StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(gn.GroupName ?? string.Empty, _cpSelectedGroup, StringComparison.OrdinalIgnoreCase))
                        {
                            grpExists = true;
                            break;
                        }
                    }
                }
                if (!grpExists)
                {
                    CancelClientPolicyPendingAutoSaves();
                    _cpSelectedGroup = string.Empty;
                    forceRebindFromRemovedGroup = true;
                    // V13-H11: Clear keyboard focus from any CP TextBox so deleted group values can never overwrite Default
                    if ((_txtCpSchedStart != null && _txtCpSchedStart.IsKeyboardFocused) ||
                        (_txtCpSchedEnd != null && _txtCpSchedEnd.IsKeyboardFocused) ||
                        (_txtCpPwrTime != null && _txtCpPwrTime.IsKeyboardFocused) ||
                        (_txtCpPwrMsg != null && _txtCpPwrMsg.IsKeyboardFocused) ||
                        (_txtCpWakeTime != null && _txtCpWakeTime.IsKeyboardFocused) ||
                        (_txtCpMsgTime != null && _txtCpMsgTime.IsKeyboardFocused) ||
                        (_txtCpMsgText != null && _txtCpMsgText.IsKeyboardFocused))
                    {
                        try { Keyboard.ClearFocus(); } catch { }
                    }
                }
            }
            ClientPolicyState globalCp = s.ClientPolicy ?? new ClientPolicyState();
            bool activeIsCustom;
            ClientPolicyState cp = ResolveActiveClientPolicyForUi(s, out activeIsCustom);
            UpdateClientPolicyGroupBannerAndLocks();
            BindClientPolicyAccessState(cp);

            List<MasterKeyItem> regMks = GetEffectiveClientMasterKeys(globalCp);
            bool mkOn = globalCp.MasterKeyEnabled && regMks.Count > 0;
            string cpDevSig = BuildCpDevListsSignature(s.Connected, cp, globalCp, _cpSelectedGroup, IsActiveClientPolicyGroupReadOnly(), mkOn, regMks);
            if (!IsDevContextMenuOpen && !string.Equals(cpDevSig, _lastCpDevListSig, StringComparison.Ordinal))
            {
                ScrollViewer svConn = FindVisualScrollViewer(_lstCpConnectedUsb);
                double offConn = svConn != null ? svConn.VerticalOffset : 0;
                ScrollViewer svWl = FindVisualScrollViewer(_lstCpWhitelist);
                double offWl = svWl != null ? svWl.VerticalOffset : 0;
                ScrollViewer svBl = FindVisualScrollViewer(_lstCpBlacklist);
                double offBl = svBl != null ? svBl.VerticalOffset : 0;

                // Sub-Tab 1: Whitelist & Blacklist Klien
                _lstCpConnectedUsb.Items.Clear();
                foreach (ConnectedUsbItem ci in s.Connected) _lstCpConnectedUsb.Items.Add(MakeCpConnectedListItem(ci, cp, globalCp));

                _lstCpWhitelist.Items.Clear();
                foreach (WhitelistItem wi in cp.Whitelist) _lstCpWhitelist.Items.Add(MakeWhitelistListItem(wi, true));
                _lstCpBlacklist.Items.Clear();
                foreach (BlacklistItem bi in cp.Blacklist) _lstCpBlacklist.Items.Add(MakeBlacklistListItem(bi, true));

                RestoreScrollOffsetDeferred(svConn, offConn);
                RestoreScrollOffsetDeferred(svWl, offWl);
                RestoreScrollOffsetDeferred(svBl, offBl);
                _lastCpDevListSig = cpDevSig;
            }

            if (_btnCpShowConn != null) _btnCpShowConn.Content = string.Format("USB PC Server ({0})", s.Connected.Count);
            if (_btnCpShowWl != null) _btnCpShowWl.Content = string.Format("Whitelist ({0})", cp.Whitelist.Count);
            if (_btnCpShowBl != null) _btnCpShowBl.Content = string.Format("Blacklist ({0})", cp.Blacklist.Count);
            SwitchCpDevFilter(_cpDevFilter);

            // Sub-Tab 2: Jadwal & Auto-Lock Klien
            if (forceRebindFromRemovedGroup || (!_cpSchedDirtyByUser && !_txtCpSchedStart.IsKeyboardFocused && !_txtCpSchedEnd.IsKeyboardFocused))
            {
                _suppressCpSchedTextEvents = true;
                try
                {
                    _cpSchedEnabledDraft = cp.ScheduleEnabled;
                    _txtCpSchedStart.Text = cp.ScheduleStart;
                    _txtCpSchedEnd.Text = cp.ScheduleEnd;
                    _cpSchedInModeDraft = cp.ScheduleInsideMode;
                    _cpSchedOutModeDraft = cp.ScheduleOutsideMode;
                    for (int d = 0; d < 7; d++) _cpSchedDaySelected[d] = false;
                    foreach (string tok in (cp.ScheduleDays ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int dn;
                        if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) _cpSchedDaySelected[dn - 1] = true;
                    }
                    RefreshCpScheduleDraftControls();
                }
                finally { _suppressCpSchedTextEvents = false; }
            }

            if (forceRebindFromRemovedGroup || !_cpIdleDirtyByUser)
            {
                _cpIdleEnabledDraft = cp.IdleLockEnabled;
                _cpIdleMinutesDraft = cp.IdleLockMinutes;
                _cpIdleTargetModeDraft = cp.IdleLockTargetMode;
                RefreshCpIdleDraftControls();
            }

            if (_txtCpPwrTime != null && (forceRebindFromRemovedGroup || (!_cpPwrDirtyByUser && !_txtCpPwrTime.IsKeyboardFocused && (_txtCpPwrMsg == null || !_txtCpPwrMsg.IsKeyboardFocused))))
            {
                _suppressCpPwrTextEvents = true;
                try
                {
                    _cpPwrEnabledDraft = cp.PowerScheduleEnabled;
                    _cpPwrActionDraft = UsbEngine.NormalizePowerScheduleAction(cp.PowerScheduleAction);
                    _txtCpPwrTime.Text = string.IsNullOrEmpty(cp.PowerScheduleTime) ? "17:30" : cp.PowerScheduleTime;
                    _cpPwrWarnSecsDraft = UsbEngine.NormalizePowerWarnSeconds(cp.PowerScheduleWarnSeconds);
                    if (_txtCpPwrMsg != null) _txtCpPwrMsg.Text = cp.PowerScheduleMessage ?? string.Empty;
                    for (int d = 0; d < 7; d++) _cpPwrDaySelected[d] = false;
                    foreach (string tok in (cp.PowerScheduleDays ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int dn;
                        if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) _cpPwrDaySelected[dn - 1] = true;
                    }
                    RefreshCpPowerScheduleDraftControls();
                }
                finally { _suppressCpPwrTextEvents = false; }
            }

            if (_txtCpWakeTime != null && (forceRebindFromRemovedGroup || (!_cpWakeDirtyByUser && !_txtCpWakeTime.IsKeyboardFocused)))
            {
                _suppressCpWakeTextEvents = true;
                try
                {
                    _cpWakeEnabledDraft = cp.WakeScheduleEnabled;
                    _txtCpWakeTime.Text = string.IsNullOrEmpty(cp.WakeScheduleTime) ? "07:30" : cp.WakeScheduleTime;
                    for (int d = 0; d < 7; d++) _cpWakeDaySelected[d] = false;
                    foreach (string tok in (cp.WakeScheduleDays ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int dn;
                        if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) _cpWakeDaySelected[dn - 1] = true;
                    }
                    RefreshCpWakeScheduleDraftControls();
                }
                finally { _suppressCpWakeTextEvents = false; }
            }

            if (_txtCpMsgTime != null && (forceRebindFromRemovedGroup || (!_cpMsgDirtyByUser && !_txtCpMsgTime.IsKeyboardFocused && (_txtCpMsgText == null || !_txtCpMsgText.IsKeyboardFocused))))
            {
                _suppressCpMsgTextEvents = true;
                try
                {
                    _cpMsgEnabledDraft = cp.MsgScheduleEnabled;
                    _txtCpMsgTime.Text = string.IsNullOrEmpty(cp.MsgScheduleTime) ? "16:50" : cp.MsgScheduleTime;
                    if (_txtCpMsgText != null) _txtCpMsgText.Text = cp.MsgScheduleText ?? string.Empty;
                    for (int d = 0; d < 7; d++) _cpMsgDaySelected[d] = false;
                    foreach (string tok in (cp.MsgScheduleDays ?? "").Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int dn;
                        if (int.TryParse(tok.Trim(), out dn) && dn >= 1 && dn <= 7) _cpMsgDaySelected[dn - 1] = true;
                    }
                    RefreshCpMsgScheduleDraftControls();
                }
                finally { _suppressCpMsgTextEvents = false; }
            }

            // Sub-Tab 3: Perisai, Sistem, Bukti & Kunci Alat Windows Klien
            StyleSegmentBtn(_btnCpAutoUpdOff, !cp.AutoUpdateFromServer, "Neutral");
            StyleSegmentBtn(_btnCpAutoUpdOn,   cp.AutoUpdateFromServer, "Blue");
            StyleSegmentBtn(_btnCpTrayOff,    !cp.MinimizeToTray, "Neutral");
            StyleSegmentBtn(_btnCpTrayOn,      cp.MinimizeToTray, "Blue");
            StyleSegmentBtn(_btnCpUnplugOff,  !cp.AntiUnplugEnabled, "Neutral");
            StyleSegmentBtn(_btnCpUnplugOn,    cp.AntiUnplugEnabled, "Blue");
            StyleSegmentBtn(_btnCpMalwareOff, !cp.MalwareShieldEnabled, "Neutral");
            StyleSegmentBtn(_btnCpMalwareOn,   cp.MalwareShieldEnabled, "Blue");
            StyleSegmentBtn(_btnCpBadUsbOff,  !cp.AntiBadUsbEnabled, "Neutral");
            StyleSegmentBtn(_btnCpBadUsbOn,    cp.AntiBadUsbEnabled, "Blue");
            StyleSegmentBtn(_btnCpAuditOff,   !cp.FileAuditEnabled, "Neutral");
            StyleSegmentBtn(_btnCpAuditOn,     cp.FileAuditEnabled, "Blue");
            StyleSegmentBtn(_btnCpShotOff,    !cp.ScreenshotOnViolation, "Neutral");
            StyleSegmentBtn(_btnCpShotOn,      cp.ScreenshotOnViolation, "Blue");
            StyleSegmentBtn(_btnCpCamOff,     !cp.WebcamOnViolation, "Neutral");
            StyleSegmentBtn(_btnCpCamOn,       cp.WebcamOnViolation, "Blue");
            StyleSegmentBtn(_btnCpBootOff,    !cp.BootNotifyEnabled, "Neutral");
            StyleSegmentBtn(_btnCpBootOn,      cp.BootNotifyEnabled, "Blue");

            StyleSegmentBtn(_btnCpSysRegOpen,  !cp.LockRegedit, "Green");
            StyleSegmentBtn(_btnCpSysRegLock,   cp.LockRegedit, "Red");
            StyleSegmentBtn(_btnCpSysDevOpen,  !cp.LockDeviceManager, "Green");
            StyleSegmentBtn(_btnCpSysDevLock,   cp.LockDeviceManager, "Red");
            StyleSegmentBtn(_btnCpSysTaskOpen, !cp.LockTaskManager, "Green");
            StyleSegmentBtn(_btnCpSysTaskLock,  cp.LockTaskManager, "Red");
            StyleSegmentBtn(_btnCpSysTermOpen, !cp.LockTerminal, "Green");
            StyleSegmentBtn(_btnCpSysTermLock,  cp.LockTerminal, "Red");
            StyleSegmentBtn(_btnCpSysDpOpen,   !cp.LockDiskPart, "Green");
            StyleSegmentBtn(_btnCpSysDpLock,    cp.LockDiskPart, "Red");
        }

        internal static string BuildLocalDevListsSignature(DashboardState s, List<MasterKeyItem> localMks, bool localMkOn, bool isClientRole)
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder(512);
            bool canMutateLocalDev = !isClientRole || (s != null && s.PinEnabled && s.HasPinHash);
            sb.Append(isClientRole ? "A|" : "S|").Append(canMutateLocalDev ? "RW|" : "RO|").Append(localMkOn ? "1|" : "0|");
            if (s != null && s.Connected != null)
            {
                for (int i = 0; i < s.Connected.Count; i++)
                {
                    ConnectedUsbItem c = s.Connected[i];
                    sb.Append(c.InstanceId).Append('|').Append(c.Name).Append('|').Append(c.ClassName).Append('|')
                      .Append(c.HardwareId).Append('|').Append(c.SerialNumber).Append(':')
                      .Append(c.Active ? '1' : '0').Append(c.Protected ? 'P' : '-')
                      .Append(c.Whitelisted ? 'W' : '-').Append(c.Blacklisted ? 'B' : '-').Append(c.IsMasterKey ? 'M' : '-').Append(';');
                }
            }
            sb.Append('#');
            if (s != null && s.Whitelist != null)
            {
                for (int i = 0; i < s.Whitelist.Count; i++)
                {
                    WhitelistItem w = s.Whitelist[i];
                    sb.Append(w.InstanceId).Append('|').Append(w.Name).Append('|').Append(w.HardwareId).Append('|')
                      .Append(w.SerialNumber).Append(':').Append(w.MatchScope).Append(':').Append(w.ExpiresLabel).Append(':')
                      .Append(w.IsFromServer ? 'S' : 'L').Append(';');
                }
            }
            sb.Append('#');
            if (s != null && s.Blacklist != null)
            {
                for (int i = 0; i < s.Blacklist.Count; i++)
                {
                    BlacklistItem b = s.Blacklist[i];
                    sb.Append(b.InstanceId).Append('|').Append(b.Name).Append('|').Append(b.HardwareId).Append('|')
                      .Append(b.SerialNumber).Append(':').Append(b.MatchScope).Append(':')
                      .Append(b.IsFromServer ? 'S' : 'L').Append(';');
                }
            }
            sb.Append('#');
            if (localMks != null)
            {
                for (int i = 0; i < localMks.Count; i++)
                {
                    MasterKeyItem m = localMks[i];
                    sb.Append(m.InstanceId).Append('|').Append(m.Name).Append(':').Append(m.Serial).Append(':').Append(m.HardwareId).Append(';');
                }
            }
            return sb.ToString();
        }

        internal static string BuildCpDevListsSignature(List<ConnectedUsbItem> conn, ClientPolicyState cp, ClientPolicyState globalCp, string selGrp, bool readOnlyGrp, bool mkOn, List<MasterKeyItem> regMks)
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder(512);
            sb.Append(selGrp ?? "").Append('|').Append(readOnlyGrp ? "RO|" : "RW|").Append(mkOn ? "1|" : "0|");
            if (conn != null)
            {
                for (int i = 0; i < conn.Count; i++)
                {
                    ConnectedUsbItem c = conn[i];
                    sb.Append(c.InstanceId).Append('|').Append(c.Name).Append('|').Append(c.ClassName).Append('|')
                      .Append(c.HardwareId).Append('|').Append(c.SerialNumber).Append(':')
                      .Append(c.Active ? '1' : '0').Append(c.Protected ? 'P' : '-').Append(c.HasUniqueSerial ? 'S' : '-').Append(';');
                }
            }
            sb.Append('#');
            if (cp != null && cp.Whitelist != null)
            {
                for (int i = 0; i < cp.Whitelist.Count; i++)
                {
                    WhitelistItem w = cp.Whitelist[i];
                    sb.Append(w.InstanceId).Append('|').Append(w.Name).Append('|').Append(w.HardwareId).Append('|')
                      .Append(w.SerialNumber).Append(':').Append(w.MatchScope).Append(':').Append(w.ExpiresLabel).Append(';');
                }
            }
            sb.Append('#');
            if (cp != null && cp.Blacklist != null)
            {
                for (int i = 0; i < cp.Blacklist.Count; i++)
                {
                    BlacklistItem b = cp.Blacklist[i];
                    sb.Append(b.InstanceId).Append('|').Append(b.Name).Append('|').Append(b.HardwareId).Append('|')
                      .Append(b.SerialNumber).Append(':').Append(b.MatchScope).Append(';');
                }
            }
            sb.Append('#');
            if (regMks != null)
            {
                for (int i = 0; i < regMks.Count; i++)
                {
                    MasterKeyItem m = regMks[i];
                    sb.Append(m.InstanceId).Append('|').Append(m.Name).Append(':').Append(m.Serial).Append(':').Append(m.HardwareId).Append(';');
                }
            }
            return sb.ToString();
        }

        internal static string BuildStatusConnectedSignature(List<ConnectedUsbItem> conn)
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder(256);
            if (conn != null)
            {
                for (int i = 0; i < conn.Count; i++)
                {
                    ConnectedUsbItem c = conn[i];
                    sb.Append(c.InstanceId).Append('|').Append(c.Name).Append('|').Append(c.ClassName).Append('|')
                      .Append(c.HardwareId).Append('|').Append(c.SerialNumber).Append(':').Append(c.Active ? '1' : '0')
                      .Append(c.Protected ? 'P' : '-').Append(c.Whitelisted ? 'W' : '-').Append(c.Blacklisted ? 'B' : '-').Append(c.IsMasterKey ? 'M' : '-').Append(';');
                }
            }
            return sb.ToString();
        }

        private void SwitchCpWlBlSubTab(bool showBlacklist)
        {
            SwitchCpDevFilter(showBlacklist ? 2 : 1);
        }

        private void SwitchCpDevFilter(int filterIdx)
        {
            if (filterIdx < 0 || filterIdx > 2) filterIdx = 0;
            _cpDevFilter = filterIdx;
            if (_btnCpShowConn != null) StyleSegmentBtn(_btnCpShowConn, filterIdx == 0, "Blue");
            if (_btnCpShowWl != null) StyleSegmentBtn(_btnCpShowWl, filterIdx == 1, "Blue");
            if (_btnCpShowBl != null) StyleSegmentBtn(_btnCpShowBl, filterIdx == 2, "Blue");
            if (_txtCpWlBlSub != null)
            {
                bool roGrp = IsActiveClientPolicyGroupReadOnly();
                if (filterIdx == 0)
                    _txtCpWlBlSub.Text = roGrp ? "Perangkat USB di PC Server (warisan Default · baca saja)." : "Klik kanan perangkat USB di PC Server untuk tambah ke Whitelist atau Blacklist klien.";
                else if (filterIdx == 1)
                    _txtCpWlBlSub.Text = roGrp ? "Tetap diizinkan saat USB dikunci (warisan Default · baca saja)." : "Tetap diizinkan di PC Klien saat USB dikunci · klik kanan untuk hapus.";
                else
                    _txtCpWlBlSub.Text = roGrp ? "Diblokir permanen (warisan Default · baca saja)." : "Diblokir permanen di semua PC Klien · klik kanan untuk cabut.";
            }
            if (_lstCpConnectedUsb != null) _lstCpConnectedUsb.Visibility = (filterIdx == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_lstCpWhitelist != null) _lstCpWhitelist.Visibility = (filterIdx == 1) ? Visibility.Visible : Visibility.Collapsed;
            if (_lstCpBlacklist != null) _lstCpBlacklist.Visibility = (filterIdx == 2) ? Visibility.Visible : Visibility.Collapsed;
            bool dummyCustom;
            ClientPolicyState cp = ResolveActiveClientPolicyForUi(_currentState, out dummyCustom);
            int connCnt = (_currentState != null && _currentState.Connected != null) ? _currentState.Connected.Count : 0;
            int wlCnt = (cp != null && cp.Whitelist != null) ? cp.Whitelist.Count : 0;
            int blCnt = (cp != null && cp.Blacklist != null) ? cp.Blacklist.Count : 0;
            if (_emptyCpConnectedUsb != null) _emptyCpConnectedUsb.Visibility = (filterIdx == 0 && connCnt == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_emptyCpWhitelist != null) _emptyCpWhitelist.Visibility = (filterIdx == 1 && wlCnt == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_emptyCpBlacklist != null) _emptyCpBlacklist.Visibility = (filterIdx == 2 && blCnt == 0) ? Visibility.Visible : Visibility.Collapsed;
        }


        private void RefreshCpScheduleDraftControls()
        {
            if (_btnCpSchedOff == null) return;
            StyleSegmentBtn(_btnCpSchedOff, !_cpSchedEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnCpSchedOn,   _cpSchedEnabledDraft, "Blue");

            for (int d = 0; d < 7; d++)
            {
                Button b = _btnCpSchedDays[d];
                if (b == null) continue;
                bool sel = _cpSchedDaySelected[d];
                b.Background = sel ? UiTheme.BgNeutralOn : UiTheme.BgCardAlt;
                b.BorderBrush = sel ? UiTheme.BorderStrong : UiTheme.BorderSubtle;
                b.Foreground = sel ? UiTheme.TextWhite : UiTheme.TextDim;
            }

            StyleSegmentBtn(_btnCpInOpen, _cpSchedInModeDraft == "Open",     "Green");
            StyleSegmentBtn(_btnCpInSafe, _cpSchedInModeDraft == "Safe",     "Blue");
            StyleSegmentBtn(_btnCpInRo,   _cpSchedInModeDraft == "ReadOnly", "Amber");
            StyleSegmentBtn(_btnCpInFull, _cpSchedInModeDraft == "Full",     "Red");

            StyleSegmentBtn(_btnCpOutFull, _cpSchedOutModeDraft == "Full",     "Red");
            StyleSegmentBtn(_btnCpOutSafe, _cpSchedOutModeDraft == "Safe",     "Blue");
            StyleSegmentBtn(_btnCpOutRo,   _cpSchedOutModeDraft == "ReadOnly", "Amber");
            StyleSegmentBtn(_btnCpOutOpen, _cpSchedOutModeDraft == "Open",     "Green");
            if (_pnlCpSchedFields != null)
            {
                _pnlCpSchedFields.Opacity = _cpSchedEnabledDraft ? 1.0 : 0.65;
            }
            ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft);
        }

        private void RefreshCpIdleDraftControls()
        {
            if (_btnCpIdleOff == null) return;
            StyleSegmentBtn(_btnCpIdleOff, !_cpIdleEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnCpIdleOn,   _cpIdleEnabledDraft, "Blue");
            for (int i = 0; i < _idleMinValues.Length; i++)
            {
                if (_btnCpIdleMins[i] != null)
                {
                    StyleSegmentBtn(_btnCpIdleMins[i], _cpIdleMinutesDraft == _idleMinValues[i], "Blue");
                }
            }
            StyleSegmentBtn(_btnCpIdleFull, _cpIdleTargetModeDraft == "Full",     "Red");
            StyleSegmentBtn(_btnCpIdleSafe, _cpIdleTargetModeDraft == "Safe",     "Blue");
            StyleSegmentBtn(_btnCpIdleRo,   _cpIdleTargetModeDraft == "ReadOnly", "Amber");
            if (_pnlCpIdleControls != null)
            {
                _pnlCpIdleControls.Opacity = _cpIdleEnabledDraft ? 1.0 : 0.65;
            }
        }

        private void RefreshCpPowerScheduleDraftControls()
        {
            if (_btnCpPwrOff == null) return;
            StyleSegmentBtn(_btnCpPwrOff, !_cpPwrEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnCpPwrOn,   _cpPwrEnabledDraft, "Blue");
            for (int d = 0; d < 7; d++)
            {
                if (_btnCpPwrDays[d] == null) continue;
                bool sel = _cpPwrDaySelected[d];
                _btnCpPwrDays[d].Background = sel ? UiTheme.BgNeutralOn : UiTheme.BgCardAlt;
                _btnCpPwrDays[d].BorderBrush = sel ? UiTheme.BorderStrong : UiTheme.BorderSubtle;
                _btnCpPwrDays[d].Foreground = sel ? UiTheme.TextWhite : UiTheme.TextDim;
            }
            StyleSegmentBtn(_btnCpPwrShutdown, _cpPwrActionDraft != "Restart" && _cpPwrActionDraft != "Sleep", "Red");
            StyleSegmentBtn(_btnCpPwrRestart,  _cpPwrActionDraft == "Restart", "Amber");
            if (_btnCpPwrSleep != null) StyleSegmentBtn(_btnCpPwrSleep, _cpPwrActionDraft == "Sleep", "Blue");
            for (int i = 0; i < _pwrWarnValues.Length; i++)
            {
                if (_btnCpPwrWarns[i] != null) StyleSegmentBtn(_btnCpPwrWarns[i], _cpPwrWarnSecsDraft == _pwrWarnValues[i], "Blue");
            }
            if (_txtCpPwrMsg != null)
            {
                _txtCpPwrMsg.IsEnabled = _cpPwrWarnSecsDraft > 0;
                _txtCpPwrMsg.Opacity = _cpPwrWarnSecsDraft > 0 ? 1.0 : 0.45;
            }
            if (_pnlCpPwrControls != null)
            {
                _pnlCpPwrControls.Opacity = _cpPwrEnabledDraft ? 1.0 : 0.65;
            }
            ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint);
        }

        private static bool ValidateWakeTimeInputUi(TextBox txtTime, TextBlock hintTb)
        {
            if (txtTime == null) return false;
            int mins;
            bool ok = UsbEngine.TryParseHmMinutes((txtTime.Text ?? "").Trim(), out mins);
            txtTime.BorderBrush = ok ? UiTheme.BorderCard : UiTheme.RedBd;
            if (hintTb != null)
            {
                hintTb.Text = ok ? "Format 24 jam (HH:mm) · PC Server harus menyala" : "Format jam harus HH:mm (contoh 07:30)";
                hintTb.Foreground = ok ? UiTheme.TextDim : UiTheme.AmberFg;
            }
            return ok;
        }

        private void RefreshCpWakeScheduleDraftControls()
        {
            if (_btnCpWakeOff == null) return;
            StyleSegmentBtn(_btnCpWakeOff, !_cpWakeEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnCpWakeOn,   _cpWakeEnabledDraft, "Blue");
            for (int d = 0; d < 7; d++)
            {
                if (_btnCpWakeDays[d] == null) continue;
                bool sel = _cpWakeDaySelected[d];
                _btnCpWakeDays[d].Background = sel ? UiTheme.BgNeutralOn : UiTheme.BgCardAlt;
                _btnCpWakeDays[d].BorderBrush = sel ? UiTheme.BorderStrong : UiTheme.BorderSubtle;
                _btnCpWakeDays[d].Foreground = sel ? UiTheme.TextWhite : UiTheme.TextDim;
            }
            if (_pnlCpWakeControls != null)
            {
                _pnlCpWakeControls.Opacity = _cpWakeEnabledDraft ? 1.0 : 0.65;
            }
            ValidateWakeTimeInputUi(_txtCpWakeTime, _txtCpWakeTimeHint);
        }

        private void RefreshCpMsgScheduleDraftControls()
        {
            if (_btnCpMsgOff == null) return;
            StyleSegmentBtn(_btnCpMsgOff, !_cpMsgEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnCpMsgOn,   _cpMsgEnabledDraft, "Blue");
            for (int d = 0; d < 7; d++)
            {
                if (_btnCpMsgDays[d] == null) continue;
                bool sel = _cpMsgDaySelected[d];
                _btnCpMsgDays[d].Background = sel ? UiTheme.BgNeutralOn : UiTheme.BgCardAlt;
                _btnCpMsgDays[d].BorderBrush = sel ? UiTheme.BorderStrong : UiTheme.BorderSubtle;
                _btnCpMsgDays[d].Foreground = sel ? UiTheme.TextWhite : UiTheme.TextDim;
            }
            if (_pnlCpMsgControls != null)
            {
                _pnlCpMsgControls.Opacity = _cpMsgEnabledDraft ? 1.0 : 0.84;
            }
            ValidateMultiTimeInputUi(_txtCpMsgTime, _txtCpMsgTimeHint);
            ValidateMsgTextInputUi(_txtCpMsgText, _txtCpMsgCount, _cpMsgEnabledDraft);
        }


        private void AddWlItemDirect(ConnectedUsbItem sel, string scope, int expMins, bool isClientPolicy)
        {
            if (sel == null) return;
            if (!isClientPolicy && !CanMutateLocalDevicesInCurrentRole()) return;
            string instId = sel.InstanceId;
            string nm = sel.Name;
            if (isClientPolicy)
            {
                if (IsActiveClientPolicyGroupReadOnly())
                {
                    ShowTransientNotice("Klik \"Kustomisasi Grup Ini\" dulu untuk mengubah Whitelist grup", UiTheme.AmberFg, true);
                    return;
                }
                string targetGrp = _cpSelectedGroup;
                string scopeTag = string.IsNullOrEmpty(targetGrp) ? "Klien" : ("Grup " + targetGrp);
                bool addedCpWl = false;
                RunAsyncWithCallback(
                    "Menambah Whitelist " + scopeTag + "...",
                    delegate { addedCpWl = _engine.AddClientPolicyWhitelist(targetGrp, instId, scope, expMins); },
                    string.Empty,
                    delegate
                    {
                        if (addedCpWl) ShowTransientNotice("Whitelist " + scopeTag + " ditambah: " + nm, UiTheme.GreenFg, true);
                        else ShowTransientNotice("Perangkat sudah ada di Whitelist atau tidak lagi terhubung", UiTheme.AmberFg, true);
                    });
            }
            else
            {
                bool isCli = IsClientRoleActive();
                bool addedLocalWl = false;
                RunAsyncWithCallback(
                    isCli ? "Menambah Whitelist lokal..." : "Menambahkan ke Whitelist...",
                    delegate { addedLocalWl = _engine.AddWhitelistEx(instId, scope, expMins); },
                    string.Empty,
                    delegate
                    {
                        if (addedLocalWl) ShowTransientNotice((isCli ? "Whitelist lokal ditambah: " : "Ditambahkan ke Whitelist: ") + nm, UiTheme.GreenFg, true);
                        else ShowTransientNotice("Perangkat sudah tercakup di Whitelist atau tidak lagi terhubung", UiTheme.AmberFg, true);
                    });
            }
        }

        private void AddBlItemDirect(ConnectedUsbItem sel, string scope, bool isClientPolicy)
        {
            if (sel == null) return;
            if (!isClientPolicy && !CanMutateLocalDevicesInCurrentRole()) return;
            string scopeDesc = scope == "Model" ? "Semua Tipe (Model)" : "Serial Unik";
            string instId = sel.InstanceId;
            string nm = sel.Name;
            if (isClientPolicy)
            {
                if (IsActiveClientPolicyGroupReadOnly())
                {
                    ShowTransientNotice("Klik \"Kustomisasi Grup Ini\" dulu untuk mengubah Blacklist grup", UiTheme.AmberFg, true);
                    return;
                }
                ClientPolicyState cp = _currentState != null ? _currentState.ClientPolicy : null;
                if (DoesScopeConflictWithMasterKeyList(sel, scope, GetEffectiveClientMasterKeys(cp)))
                {
                    ModernDialog.ShowWarn(this, "Kunci Admin Klien", "Perangkat ini terdaftar sebagai Kunci Admin Klien. Hapus dulu sebelum dimasukkan ke Blacklist.");
                    return;
                }
                string targetGrp = _cpSelectedGroup;
                string scopeTag = string.IsNullOrEmpty(targetGrp) ? "Semua Klien" : ("Grup " + targetGrp);
                string scopeDescTarget = string.IsNullOrEmpty(targetGrp) ? "semua PC Klien" : ("PC Klien di Grup " + targetGrp);
                if (!ModernDialog.Confirm(
                    this,
                    "Blacklist Permanen (" + scopeTag + ")",
                    string.Format("Blokir permanen '{0}' ({1}) pada {2}?\n\nPerangkat ini tetap bisa digunakan di PC Server jika tidak masuk Blacklist lokal.", nm, scopeDesc, scopeDescTarget)))
                {
                    return;
                }
                bool addedCpBl = false;
                RunAsyncWithCallback(
                    "Menambah Blacklist " + scopeTag + "...",
                    delegate { addedCpBl = _engine.AddClientPolicyBlacklist(targetGrp, instId, scope, "Kebijakan Blacklist " + scopeTag); },
                    string.Empty,
                    delegate
                    {
                        if (addedCpBl) ShowTransientNotice("Blacklist " + scopeTag + " ditambah: " + nm, UiTheme.GreenFg, true);
                        else ShowTransientNotice("Perangkat sudah ada di Blacklist atau tidak lagi terhubung", UiTheme.AmberFg, true);
                    });
            }
            else
            {
                if (IsConnectedItemInLocalMasterKeyList(sel) ||
                    DoesScopeConflictWithMasterKeyList(sel, scope, GetEffectiveLocalMasterKeys(_currentState)))
                {
                    ModernDialog.ShowWarn(this, "Kunci Admin", "Perangkat ini terdaftar sebagai Kunci Admin. Hapus dulu sebelum dimasukkan ke Blacklist.");
                    return;
                }
                bool isCli = IsClientRoleActive();
                string msg;
                if (sel.Protected)
                {
                    msg = isCli
                        ? string.Format("'{0}' terdeteksi sebagai perangkat input/sistem (keyboard/mouse/hub).\r\n\r\nYakin blokir permanen perangkat ini ({1}) lokal di PC ini?", nm, scopeDesc)
                        : string.Format("'{0}' terdeteksi sebagai perangkat input/sistem (keyboard/mouse/hub).\r\n\r\nYakin blokir permanen perangkat ini ({1})?", nm, scopeDesc);
                }
                else
                {
                    msg = isCli
                        ? string.Format("Blokir permanen '{0}' ({1}) lokal di PC ini?\r\n\r\nPerangkat langsung diputus dan tetap diblokir meski mode PC Terbuka atau masuk Whitelist Server.", nm, scopeDesc)
                        : string.Format("Blokir permanen '{0}' ({1})?\r\n\r\nPerangkat ini akan langsung diputus dan tetap diblokir meskipun mode PC Terbuka.", nm, scopeDesc);
                }
                if (!ModernDialog.Confirm(this, isCli ? "Masukkan ke Blacklist Lokal" : "Masukkan ke Blacklist Permanen", msg)) return;
                string reason = isCli ? "Diblokir lokal dari PC Klien" : "Diblokir dari Perangkat Terhubung";
                bool addedLocalBl = false;
                RunAsyncWithCallback(
                    isCli ? "Memblokir permanen (lokal)..." : "Memblokir permanen...",
                    delegate { addedLocalBl = _engine.AddBlacklistEx(instId, scope, reason); },
                    string.Empty,
                    delegate
                    {
                        if (addedLocalBl) ShowTransientNotice((isCli ? "Blacklist lokal ditambah: " : "Masuk Blacklist: ") + nm, UiTheme.GreenFg, true);
                        else ShowTransientNotice("Perangkat sudah tercakup di Blacklist atau tidak lagi terhubung", UiTheme.AmberFg, true);
                    });
            }
        }

        private void RemoveCpWhitelistItem(string instId, string nm)
        {
            if (string.IsNullOrEmpty(instId) || IsActiveClientPolicyGroupReadOnly()) return;
            string targetGrp = _cpSelectedGroup;
            string scopeTag = string.IsNullOrEmpty(targetGrp) ? "Klien" : ("Grup " + targetGrp);
            bool remCpWl = false;
            RunAsyncWithCallback(
                "Menghapus Whitelist " + scopeTag + "...",
                delegate { remCpWl = _engine.RemoveClientPolicyWhitelist(targetGrp, instId); },
                string.Empty,
                delegate
                {
                    if (remCpWl) ShowTransientNotice("Whitelist " + scopeTag + " dihapus: " + nm, UiTheme.GreenFg, true);
                    else ShowTransientNotice("Entri Whitelist sudah tidak ada", UiTheme.AmberFg, true);
                });
        }

        private void RemoveCpBlacklistItem(string key, string nm)
        {
            if (string.IsNullOrEmpty(key) || IsActiveClientPolicyGroupReadOnly()) return;
            string targetGrp = _cpSelectedGroup;
            string scopeTag = string.IsNullOrEmpty(targetGrp) ? "Klien" : ("Grup " + targetGrp);
            bool remCpBl = false;
            RunAsyncWithCallback(
                "Mencabut Blacklist " + scopeTag + "...",
                delegate { remCpBl = _engine.RemoveClientPolicyBlacklist(targetGrp, key); },
                string.Empty,
                delegate
                {
                    if (remCpBl) ShowTransientNotice("Blacklist " + scopeTag + " dicabut: " + nm, UiTheme.GreenFg, true);
                    else ShowTransientNotice("Entri Blacklist sudah tidak ada", UiTheme.AmberFg, true);
                });
        }

        private void RemoveLocalWhitelistItem(string instId, string nm)
        {
            if (!CanMutateLocalDevicesInCurrentRole() || string.IsNullOrEmpty(instId)) return;
            bool isCli = IsClientRoleActive();
            bool remWl = false;
            RunAsyncWithCallback(
                isCli ? "Menghapus Whitelist lokal..." : "Menghapus Whitelist...",
                delegate { remWl = _engine.RemoveWhitelist(instId); },
                string.Empty,
                delegate
                {
                    if (remWl) ShowTransientNotice((isCli ? "Whitelist lokal dihapus: " : "Dihapus dari Whitelist: ") + nm, UiTheme.GreenFg, true);
                    else ShowTransientNotice("Entri Whitelist sudah tidak ada atau kedaluwarsa", UiTheme.AmberFg, true);
                });
        }

        private void RemoveLocalBlacklistItem(string key, string nm)
        {
            if (!CanMutateLocalDevicesInCurrentRole() || string.IsNullOrEmpty(key)) return;
            bool isCli = IsClientRoleActive();
            bool remBl = false;
            RunAsyncWithCallback(
                isCli ? "Mencabut Blacklist lokal..." : "Mencabut Blacklist...",
                delegate { remBl = _engine.RemoveBlacklist(key); },
                string.Empty,
                delegate
                {
                    if (remBl) ShowTransientNotice((isCli ? "Blacklist lokal dicabut: " : "Blacklist dicabut: ") + nm, UiTheme.GreenFg, true);
                    else ShowTransientNotice("Entri Blacklist sudah tidak ada", UiTheme.AmberFg, true);
                });
        }

        private void QueueAutoSaveCpSchedule(int delayMs)
        {
            if (IsActiveClientPolicyGroupReadOnly()) return;
            Interlocked.Increment(ref _cpSchedSaveGen);
            if (_cpSchedSaveTimer == null)
            {
                _cpSchedSaveTimer = new DispatcherTimer();
                _cpSchedSaveTimer.Tick += delegate
                {
                    _cpSchedSaveTimer.Stop();
                    CommitAutoSaveCpSchedule();
                };
            }
            _cpSchedSaveTimer.Stop();
            _cpSchedSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _cpSchedSaveTimer.Start();
        }

        private void CommitAutoSaveCpSchedule()
        {
            if (_cpSchedSaveTimer != null) _cpSchedSaveTimer.Stop();
            if (_isClosingOrDisposed || _currentState == null || _currentState.FleetRole != "Coordinator") return;
            if (IsActiveClientPolicyGroupReadOnly()) return;
            if (!ValidateScheduleTimeInputsUi(_txtCpSchedStart, _txtCpSchedEnd, _txtCpSchedTimeHint, _cpSchedEnabledDraft))
            {
                return;
            }
            bool enabled = _cpSchedEnabledDraft;
            List<string> days = new List<string>();
            for (int d = 0; d < 7; d++)
            {
                if (_cpSchedDaySelected[d]) days.Add((d + 1).ToString());
            }
            if (enabled && days.Count == 0)
            {
                ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                return;
            }
            string daysCsv = string.Join(",", days.ToArray());
            string stHm = (_txtCpSchedStart.Text ?? "").Trim();
            string enHm = (_txtCpSchedEnd.Text ?? "").Trim();
            string inMode = _cpSchedInModeDraft;
            string outMode = _cpSchedOutModeDraft;
            string targetGrp = _cpSelectedGroup;
            int gen = Interlocked.Increment(ref _cpSchedSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _cpSchedSaveGen)) return;
                    try
                    {
                        _engine.SaveClientPolicySchedule(targetGrp, enabled, daysCsv, stHm, enHm, inMode, outMode, false);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _cpSchedSaveGen) || !string.Equals(targetGrp, _cpSelectedGroup, StringComparison.OrdinalIgnoreCase)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan jadwal klien", UiTheme.RedFg, true);
                        return;
                    }
                    _cpSchedDirtyByUser = false;
                    if (fresh != null && !_isBusy && !_txtCpSchedStart.IsKeyboardFocused && !_txtCpSchedEnd.IsKeyboardFocused)
                    {
                        BindDashboardState(fresh);
                    }
                    else if (fresh != null)
                    {
                        _currentState = fresh;
                    }
                    FlashSavedBadge(_txtCpSchedSavedBadge);
                    ShowTransientNotice(enabled ? "Jadwal Klien aktif & disinkronkan" : "Jadwal Klien disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void QueueAutoSaveCpPowerSchedule(int delayMs)
        {
            if (IsActiveClientPolicyGroupReadOnly()) return;
            Interlocked.Increment(ref _cpPwrSaveGen);
            if (_cpPwrSaveTimer == null)
            {
                _cpPwrSaveTimer = new DispatcherTimer();
                _cpPwrSaveTimer.Tick += delegate
                {
                    _cpPwrSaveTimer.Stop();
                    CommitAutoSaveCpPowerSchedule();
                };
            }
            _cpPwrSaveTimer.Stop();
            _cpPwrSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _cpPwrSaveTimer.Start();
        }

        private void CommitAutoSaveCpPowerSchedule()
        {
            if (_cpPwrSaveTimer != null) _cpPwrSaveTimer.Stop();
            if (_isClosingOrDisposed || _currentState == null || _currentState.FleetRole != "Coordinator") return;
            if (IsActiveClientPolicyGroupReadOnly()) return;
            if (!ValidateSingleTimeInputUi(_txtCpPwrTime, _txtCpPwrTimeHint)) return;
            bool enabled = _cpPwrEnabledDraft;
            List<string> days = new List<string>();
            for (int d = 0; d < 7; d++) { if (_cpPwrDaySelected[d]) days.Add((d + 1).ToString()); }
            if (enabled && days.Count == 0)
            {
                ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                return;
            }
            string daysCsv = string.Join(",", days.ToArray());
            string timeHm = (_txtCpPwrTime.Text ?? "").Trim();
            string act = _cpPwrActionDraft;
            int warn = _cpPwrWarnSecsDraft;
            string pwrMsg = _txtCpPwrMsg != null ? (_txtCpPwrMsg.Text ?? "").Trim() : string.Empty;
            string targetGrp = _cpSelectedGroup;
            int gen = Interlocked.Increment(ref _cpPwrSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _cpPwrSaveGen)) return;
                    try
                    {
                        _engine.SaveClientPolicyPowerSchedule(targetGrp, enabled, act, daysCsv, timeHm, warn, pwrMsg, false);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _cpPwrSaveGen) || !string.Equals(targetGrp, _cpSelectedGroup, StringComparison.OrdinalIgnoreCase)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan jadwal daya klien", UiTheme.RedFg, true);
                        return;
                    }
                    _cpPwrDirtyByUser = false;
                    if (fresh != null && !_isBusy && !_txtCpPwrTime.IsKeyboardFocused && (_txtCpPwrMsg == null || !_txtCpPwrMsg.IsKeyboardFocused)) BindDashboardState(fresh);
                    else if (fresh != null) _currentState = fresh;
                    FlashSavedBadge(_txtCpPwrSavedBadge);
                    ShowTransientNotice(enabled ? "Jadwal Daya Klien aktif & disinkronkan" : "Jadwal Daya Klien disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void QueueAutoSaveCpMsgSchedule(int delayMs)
        {
            if (IsActiveClientPolicyGroupReadOnly()) return;
            Interlocked.Increment(ref _cpMsgSaveGen);
            if (_cpMsgSaveTimer == null)
            {
                _cpMsgSaveTimer = new DispatcherTimer();
                _cpMsgSaveTimer.Tick += delegate
                {
                    _cpMsgSaveTimer.Stop();
                    CommitAutoSaveCpMsgSchedule();
                };
            }
            _cpMsgSaveTimer.Stop();
            _cpMsgSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _cpMsgSaveTimer.Start();
        }

        private void CommitAutoSaveCpMsgSchedule()
        {
            if (_cpMsgSaveTimer != null) _cpMsgSaveTimer.Stop();
            if (_isClosingOrDisposed || _currentState == null || _currentState.FleetRole != "Coordinator") return;
            if (IsActiveClientPolicyGroupReadOnly()) return;
            if (!ValidateMultiTimeInputUi(_txtCpMsgTime, _txtCpMsgTimeHint)) return;
            bool enabled = _cpMsgEnabledDraft;
            List<string> days = new List<string>();
            for (int d = 0; d < 7; d++) { if (_cpMsgDaySelected[d]) days.Add((d + 1).ToString()); }
            if (enabled && days.Count == 0)
            {
                ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                return;
            }
            string mText = _txtCpMsgText != null ? (_txtCpMsgText.Text ?? "").Trim() : string.Empty;
            if (enabled && mText.Length == 0)
            {
                ShowTransientNotice("Isi pesan layar klien wajib diisi", UiTheme.AmberFg, true);
                return;
            }
            string daysCsv = string.Join(",", days.ToArray());
            string timeCsv = (_txtCpMsgTime.Text ?? "").Trim();
            string targetGrp = _cpSelectedGroup;
            int gen = Interlocked.Increment(ref _cpMsgSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _cpMsgSaveGen)) return;
                    try
                    {
                        _engine.SaveClientPolicyMsgSchedule(targetGrp, enabled, daysCsv, timeCsv, mText, false);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _cpMsgSaveGen) || !string.Equals(targetGrp, _cpSelectedGroup, StringComparison.OrdinalIgnoreCase)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan jadwal pesan klien", UiTheme.RedFg, true);
                        return;
                    }
                    _cpMsgDirtyByUser = false;
                    if (fresh != null && !_isBusy && !_txtCpMsgTime.IsKeyboardFocused && (_txtCpMsgText == null || !_txtCpMsgText.IsKeyboardFocused)) BindDashboardState(fresh);
                    else if (fresh != null) _currentState = fresh;
                    FlashSavedBadge(_txtCpMsgSavedBadge);
                    ShowTransientNotice(enabled ? "Jadwal Pesan Klien aktif & disinkronkan" : "Jadwal Pesan Klien disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void QueueAutoSaveCpWakeSchedule(int delayMs)
        {
            if (IsActiveClientPolicyGroupReadOnly()) return;
            Interlocked.Increment(ref _cpWakeSaveGen);
            if (_cpWakeSaveTimer == null)
            {
                _cpWakeSaveTimer = new DispatcherTimer();
                _cpWakeSaveTimer.Tick += delegate
                {
                    _cpWakeSaveTimer.Stop();
                    CommitAutoSaveCpWakeSchedule();
                };
            }
            _cpWakeSaveTimer.Stop();
            _cpWakeSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _cpWakeSaveTimer.Start();
        }

        private void CommitAutoSaveCpWakeSchedule()
        {
            if (_cpWakeSaveTimer != null) _cpWakeSaveTimer.Stop();
            if (_isClosingOrDisposed || _currentState == null || _currentState.FleetRole != "Coordinator") return;
            if (IsActiveClientPolicyGroupReadOnly()) return;
            if (!ValidateWakeTimeInputUi(_txtCpWakeTime, _txtCpWakeTimeHint)) return;
            bool enabled = _cpWakeEnabledDraft;
            List<string> days = new List<string>();
            for (int d = 0; d < 7; d++) { if (_cpWakeDaySelected[d]) days.Add((d + 1).ToString()); }
            if (enabled && days.Count == 0)
            {
                ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                return;
            }
            string daysCsv = string.Join(",", days.ToArray());
            string timeHm = (_txtCpWakeTime.Text ?? "").Trim();
            string targetGrp = _cpSelectedGroup;
            int gen = Interlocked.Increment(ref _cpWakeSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _cpWakeSaveGen)) return;
                    try
                    {
                        _engine.SaveClientPolicyWakeSchedule(targetGrp, enabled, daysCsv, timeHm, false);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _cpWakeSaveGen) || !string.Equals(targetGrp, _cpSelectedGroup, StringComparison.OrdinalIgnoreCase)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan jadwal Wake-on-LAN", UiTheme.RedFg, true);
                        return;
                    }
                    _cpWakeDirtyByUser = false;
                    if (fresh != null && !_isBusy && !_txtCpWakeTime.IsKeyboardFocused) BindDashboardState(fresh);
                    else if (fresh != null) _currentState = fresh;
                    FlashSavedBadge(_txtCpWakeSavedBadge);
                    ShowTransientNotice(enabled ? "Jadwal Hidupkan PC (WoL) aktif" : "Jadwal Hidupkan PC (WoL) disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void QueueAutoSaveCpIdleLock(int delayMs)
        {
            if (IsActiveClientPolicyGroupReadOnly()) return;
            Interlocked.Increment(ref _cpIdleSaveGen);
            if (_cpIdleSaveTimer == null)
            {
                _cpIdleSaveTimer = new DispatcherTimer();
                _cpIdleSaveTimer.Tick += delegate
                {
                    _cpIdleSaveTimer.Stop();
                    CommitAutoSaveCpIdleLock();
                };
            }
            _cpIdleSaveTimer.Stop();
            _cpIdleSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _cpIdleSaveTimer.Start();
        }

        private void CommitAutoSaveCpIdleLock()
        {
            if (_cpIdleSaveTimer != null) _cpIdleSaveTimer.Stop();
            if (_isClosingOrDisposed || _currentState == null || _currentState.FleetRole != "Coordinator") return;
            if (IsActiveClientPolicyGroupReadOnly()) return;
            bool enabled = _cpIdleEnabledDraft;
            int mins = _cpIdleMinutesDraft;
            string mode = _cpIdleTargetModeDraft;
            string targetGrp = _cpSelectedGroup;
            int gen = Interlocked.Increment(ref _cpIdleSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _cpIdleSaveGen)) return;
                    try
                    {
                        _engine.SaveClientPolicyIdleLock(targetGrp, enabled, mins, mode, false);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _cpIdleSaveGen) || !string.Equals(targetGrp, _cpSelectedGroup, StringComparison.OrdinalIgnoreCase)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan Auto-Lock klien", UiTheme.RedFg, true);
                        return;
                    }
                    _cpIdleDirtyByUser = false;
                    if (fresh != null && !_isBusy) BindDashboardState(fresh);
                    else if (fresh != null) _currentState = fresh;
                    FlashSavedBadge(_txtCpIdleSavedBadge);
                    ShowTransientNotice(enabled ? "Auto-Lock Klien aktif & disinkronkan" : "Auto-Lock Klien disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void ToggleClientPolicyFlag(string key, bool val, string label)
        {
            if (IsActiveClientPolicyGroupReadOnly()) return;
            string targetGrp = _cpSelectedGroup;
            string scopeTag = string.IsNullOrEmpty(targetGrp) ? "Kebijakan Klien" : ("Grup " + targetGrp);
            RunAsync(
                "Memperbarui " + scopeTag + "...",
                delegate
                {
                    lock (_autoSaveBgLock) { _engine.SetClientPolicyBoolFlag(targetGrp, key, val, label, false); }
                },
                scopeTag + ": " + label + (val ? " diaktifkan" : " dimatikan"));
        }

    }
}
