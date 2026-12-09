// UI/MainWindow.LocalPages.cs - Local Access Control, Connected Devices, Automation Schedule & System Lock Pages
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
        // TAB 0: KONTROL AKSES
        // ====================================================================

        private UIElement BuildControlPage()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(24, 14, 24, 16), 660, Visibility.Visible);

            DockPanel presetHdr = new DockPanel { Margin = new Thickness(2, 0, 0, 8) };
            _btnTimedPreset = UiTheme.MakeIconButton(UiIcons.Clock, "Buka Sementara", true, UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd, new Thickness(11, 5, 10, 5));
            _btnTimedPreset.FontSize = 12;
            _btnTimedPreset.Click += OnTimedUnlockMenuClick;
            DockPanel.SetDock(_btnTimedPreset, Dock.Right);
            presetHdr.Children.Add(_btnTimedPreset);
            presetHdr.Children.Add(new TextBlock { Text = "Paket Cepat", Foreground = UiTheme.TextMuted, FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
            main.Children.Add(presetHdr);

            Grid presetGrid = new Grid { Margin = new Thickness(0, 0, 0, 16) };
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            presetGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _cardPreFull = MakePresetCard(
                UiIcons.Lock,
                "Mode Ketat",
                "Total",
                "Mati",  UiTheme.RedFg,   "Flashdisk, SD, CD, HP, Tether & Port kosong",
                "Hidup", UiTheme.GreenFg, "Keyboard, Mouse & Whitelist",
                out _btnPresetFull,
                delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Menerapkan Mode Ketat...", delegate { _engine.ApplyPreset("Full"); }, "Mode Ketat aktif"); }
            );
            Grid.SetColumn(_cardPreFull, 0);
            presetGrid.Children.Add(_cardPreFull);

            _cardPreSafe = MakePresetCard(
                UiIcons.ShieldCheck,
                "Mode Kantor / Ujian",
                "Standar",
                "Mati",  UiTheme.RedFg,   "Flashdisk, SD, CD, Transfer HP & Tether",
                "Hidup", UiTheme.GreenFg, "Headset, Webcam, Printer & Cas HP",
                out _btnPresetSafe,
                delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Menerapkan Mode Kantor...", delegate { _engine.ApplyPreset("Safe"); }, "Mode Kantor / Ujian aktif"); }
            );
            Grid.SetColumn(_cardPreSafe, 2);
            presetGrid.Children.Add(_cardPreSafe);

            _cardPrePrint = MakePresetCard(
                UiIcons.HardDrive,
                "Mode Tempat Print",
                "Baca Saja",
                "Baca",  UiTheme.AmberFg, "Flashdisk & Kartu SD (tanpa salin keluar)",
                "Mati",  UiTheme.RedFg,   "Transfer HP, Tether & WiFi USB",
                out _btnPresetPrint,
                delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Menerapkan Tempat Print...", delegate { _engine.ApplyPreset("ReadOnly"); }, "Mode Tempat Print aktif"); }
            );
            Grid.SetColumn(_cardPrePrint, 4);
            presetGrid.Children.Add(_cardPrePrint);

            main.Children.Add(presetGrid);
            main.Children.Add(MakeSectionHeader("Atur per Perangkat"));

            UIElement[] hwRows = new UIElement[]
            {
                MakeStorageGroupRow(),
                MakeBinaryGroupRow(
                    UiIcons.Smartphone,
                    "Kabel Data HP (MTP / ADB)",
                    "Transfer file Android, iPhone, dan USB Debugging",
                    "Buka", "Kunci",
                    out _btnMtpOpen, out _btnMtpLock,
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Membuka Kabel Data HP...", delegate { _engine.SetModule("Mtp", "Open"); }, "Kabel Data HP dibuka"); },
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Mengunci Kabel Data HP...", delegate { _engine.SetModule("Mtp", "Locked"); }, "Kabel Data HP dikunci"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Globe,
                    "Internet USB",
                    "Tethering HP, modem MiFi, dan USB LAN",
                    "Buka", "Kunci",
                    out _btnTetOpen, out _btnTetLock,
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Membuka Internet USB...", delegate { _engine.SetModule("Tether", "Open"); }, "Internet USB dibuka"); },
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Mengunci Internet USB...", delegate { _engine.SetModule("Tether", "Locked"); }, "Internet USB dikunci"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Wifi,
                    "WiFi & Bluetooth USB",
                    "Dongle WiFi dan tethering/transfer Bluetooth",
                    "Buka", "Kunci",
                    out _btnWifiOpen, out _btnWifiLock,
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Membuka Dongle WiFi & BT...", delegate { _engine.SetModule("WifiBt", "Open"); }, "Dongle WiFi & Bluetooth dibuka"); },
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Mengunci Dongle WiFi & BT...", delegate { _engine.SetModule("WifiBt", "Locked"); }, "Dongle WiFi & Bluetooth dikunci"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Disc,
                    "Drive CD / DVD",
                    "Drive optik internal dan eksternal",
                    "Buka", "Kunci",
                    out _btnCdOpen, out _btnCdLock,
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Membuka Drive CD/DVD...", delegate { _engine.SetModule("CdRom", "Open"); }, "Drive CD/DVD dibuka"); },
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Mengunci Drive CD/DVD...", delegate { _engine.SetModule("CdRom", "Locked"); }, "Drive CD/DVD dikunci"); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.UsbPort,
                    "Port USB Kosong",
                    "Tolak perangkat baru di luar Keyboard, Mouse & Whitelist",
                    "Buka", "Kunci",
                    out _btnPortOpen, out _btnPortLock,
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Menyalakan Port USB...", delegate { _engine.SetModule("PortNew", "Open"); }, "Port USB dinyalakan"); },
                    delegate { if (RejectIfAgentWithoutPin()) return; RunAsync("Mematikan Port USB kosong...", delegate { _engine.SetModule("PortNew", "Locked"); }, "Port USB kosong dimatikan"); }
                )
            };

            main.Children.Add(UiTheme.MakeInsetGroup(hwRows, new Thickness(0)));
            sv.Content = main;
            return sv;
        }

        private UIElement MakeManagedByServerBanner(string detailText)
        {
            Border dummyIcon;
            TextBlock dummyText;
            return MakeManagedByServerBanner(detailText, out dummyIcon, out dummyText);
        }

        private UIElement MakeManagedByServerBanner(string detailText, out Border iconHost, out TextBlock textHost)
        {
            Border b = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderCard,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(7),
                Padding = new Thickness(12, 8, 14, 8),
                Margin = new Thickness(0, 0, 0, 12),
                Visibility = Visibility.Collapsed
            };
            DockPanel dp = new DockPanel();
            Border ico = new Border
            {
                Margin = new Thickness(0, 0, 9, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = UiIcons.Make(UiIcons.Lock, 13.5, UiTheme.AmberFg, 1.9)
            };
            DockPanel.SetDock(ico, Dock.Left);
            dp.Children.Add(ico);

            TextBlock tb = new TextBlock
            {
                Text = detailText,
                Foreground = UiTheme.TextBody,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center
            };
            dp.Children.Add(tb);
            b.Child = dp;
            _clientManagedBanners.Add(b);
            iconHost = ico;
            textHost = tb;
            return b;
        }

        // ====================================================================
        // TAB 1: PERANGKAT TERHUBUNG (WHITELIST, BLACKLIST & KUNCI ADMIN)
        // ====================================================================

        private UIElement BuildWhitelistPage()
        {
            DockPanel pageWrap = new DockPanel { Margin = new Thickness(24, 14, 24, 16) };
            UIElement wlBanner = MakeManagedByServerBanner("Mode Klien · Aktifkan PIN Pengaman di PC Server untuk mengelola Whitelist/Blacklist lokal di PC ini.", out _wlClientBannerIcon, out _wlClientBannerText);
            DockPanel.SetDock(wlBanner, Dock.Top);
            pageWrap.Children.Add(wlBanner);

            // Satu kartu "Perangkat Terhubung" dengan filter Terhubung / Whitelist / Blacklist (aksi via klik kanan baris)
            Border card = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            DockPanel cardDock = new DockPanel();

            Border hdrBorder = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel.SetDock(hdrBorder, Dock.Top);

            // V19-M10: Responsive header grid — stacks filter pills onto row 1 below 680px so title never clips at 760px window width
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
            titleStack.Children.Add(new TextBlock { Text = "Perangkat Terhubung", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
            _txtConnectedWlSub = new TextBlock
            {
                Text = "Klik kanan perangkat untuk atur Whitelist atau Blacklist.",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(0, 1, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            titleStack.Children.Add(_txtConnectedWlSub);
            titleDock.Children.Add(titleStack);
            Grid.SetRow(titleDock, 0);
            Grid.SetColumn(titleDock, 0);
            hdr.Children.Add(titleDock);

            _btnShowConnTab = UiTheme.MakeSegmentBtn("Terhubung (0)", 112);
            _btnShowConnTab.Click += delegate { SwitchConnectedDeviceSubTab(0); };
            _btnShowWlTab = UiTheme.MakeSegmentBtn("Whitelist (0)", 108);
            _btnShowWlTab.Click += delegate { SwitchConnectedDeviceSubTab(1); };
            _btnShowBlTab = UiTheme.MakeSegmentBtn("Blacklist (0)", 108);
            _btnShowBlTab.Click += delegate { SwitchConnectedDeviceSubTab(2); };
            Border filterSeg = UiTheme.WrapSegmentedGroup(_btnShowConnTab, _btnShowWlTab, _btnShowBlTab);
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

            // Filter 0: perangkat USB yang sedang terhubung
            _lstConnectedWl = MakeModernListBox();
            listHost.Children.Add(_lstConnectedWl);
            _emptyConnectedWl = new TextBlock
            {
                Text = "Tidak ada perangkat USB eksternal.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            listHost.Children.Add(_emptyConnectedWl);

            // Filter 1: daftar Whitelist (hapus via klik kanan atau tombol Del)
            _lstWhitelist = MakeModernListBox();
            _lstWhitelist.Visibility = Visibility.Collapsed;
            _lstWhitelist.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Delete && CanMutateLocalDevicesInCurrentRole())
                {
                    ListBoxItem lbi = _lstWhitelist.SelectedItem as ListBoxItem;
                    WhitelistItem wi = lbi != null ? (lbi.Tag as WhitelistItem) : null;
                    if (wi != null && (!IsClientRoleActive() || !wi.IsFromServer))
                    {
                        ke.Handled = true;
                        RemoveLocalWhitelistItem(wi.InstanceId, wi.Name);
                    }
                }
            };
            listHost.Children.Add(_lstWhitelist);
            _emptyWhitelist = new TextBlock
            {
                Text = "Belum ada Whitelist.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            listHost.Children.Add(_emptyWhitelist);

            // Filter 2: daftar Blacklist (cabut via klik kanan atau tombol Del)
            _lstBlacklist = MakeModernListBox();
            _lstBlacklist.Visibility = Visibility.Collapsed;
            _lstBlacklist.KeyDown += delegate(object s, KeyEventArgs ke)
            {
                if (ke.Key == Key.Delete && CanMutateLocalDevicesInCurrentRole())
                {
                    ListBoxItem lbi = _lstBlacklist.SelectedItem as ListBoxItem;
                    BlacklistItem bi = lbi != null ? (lbi.Tag as BlacklistItem) : null;
                    if (bi != null && (!IsClientRoleActive() || !bi.IsFromServer))
                    {
                        ke.Handled = true;
                        string key = !string.IsNullOrEmpty(bi.InstanceId) ? bi.InstanceId : bi.HardwareId;
                        RemoveLocalBlacklistItem(key, bi.Name);
                    }
                }
            };
            listHost.Children.Add(_lstBlacklist);
            _emptyBlacklist = new TextBlock
            {
                Text = "Belum ada Blacklist.",
                Foreground = UiTheme.TextDim,
                FontSize = 12,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false,
                Visibility = Visibility.Collapsed
            };
            listHost.Children.Add(_emptyBlacklist);

            body.Child = listHost;
            cardDock.Children.Add(body);
            card.Child = cardDock;
            pageWrap.Children.Add(card);

            SwitchConnectedDeviceSubTab(0);
            return pageWrap;
        }

        private void SwitchWhitelistBlacklistSubTab(bool showBlacklist)
        {
            SwitchConnectedDeviceSubTab(showBlacklist ? 2 : 0);
        }

        // 0 = Terhubung, 1 = Whitelist, 2 = Blacklist
        private void SwitchConnectedDeviceSubTab(int tabIdx)
        {
            if (tabIdx < 0 || tabIdx > 2) tabIdx = 0;
            _activeLocalDevSubTab = tabIdx;
            if (_btnShowConnTab != null) StyleSegmentBtn(_btnShowConnTab, tabIdx == 0, "Blue");
            if (_btnShowWlTab != null) StyleSegmentBtn(_btnShowWlTab, tabIdx == 1, "Blue");
            if (_btnShowBlTab != null) StyleSegmentBtn(_btnShowBlTab, tabIdx == 2, "Blue");

            bool isCli = IsClientRoleActive();
            bool canEdit = CanMutateLocalDevicesInCurrentRole();
            if (_txtConnectedWlSub != null)
            {
                if (tabIdx == 0)
                {
                    if (!isCli) _txtConnectedWlSub.Text = "Klik kanan perangkat untuk atur Whitelist atau Blacklist.";
                    else if (canEdit) _txtConnectedWlSub.Text = "Klik kanan perangkat untuk atur Whitelist atau Blacklist lokal khusus PC ini.";
                    else _txtConnectedWlSub.Text = "Daftar perangkat USB yang sedang terhubung di PC ini (baca saja).";
                }
                else if (tabIdx == 1)
                {
                    if (!isCli) _txtConnectedWlSub.Text = "Tetap diizinkan saat USB dikunci · klik kanan untuk hapus.";
                    else if (canEdit) _txtConnectedWlSub.Text = "Tetap diizinkan saat USB dikunci · klik kanan entri Lokal untuk hapus.";
                    else _txtConnectedWlSub.Text = "Tetap diizinkan saat USB dikunci.";
                }
                else
                {
                    if (!isCli) _txtConnectedWlSub.Text = "Diblokir permanen di semua mode · klik kanan untuk cabut.";
                    else if (canEdit) _txtConnectedWlSub.Text = "Diblokir permanen di semua mode · klik kanan entri Lokal untuk cabut.";
                    else _txtConnectedWlSub.Text = "Diblokir permanen di semua mode.";
                }
            }

            if (_lstConnectedWl != null) _lstConnectedWl.Visibility = (tabIdx == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_lstWhitelist != null) _lstWhitelist.Visibility = (tabIdx == 1) ? Visibility.Visible : Visibility.Collapsed;
            if (_lstBlacklist != null) _lstBlacklist.Visibility = (tabIdx == 2) ? Visibility.Visible : Visibility.Collapsed;

            int connCnt = _lstConnectedWl != null ? _lstConnectedWl.Items.Count : (_currentState != null ? _currentState.Connected.Count : 0);
            int wlCnt = _lstWhitelist != null ? _lstWhitelist.Items.Count : (_currentState != null ? _currentState.Whitelist.Count : 0);
            int blCnt = _lstBlacklist != null ? _lstBlacklist.Items.Count : (_currentState != null ? _currentState.Blacklist.Count : 0);
            if (_emptyConnectedWl != null) _emptyConnectedWl.Visibility = (tabIdx == 0 && connCnt == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_emptyWhitelist != null) _emptyWhitelist.Visibility = (tabIdx == 1 && wlCnt == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_emptyBlacklist != null) _emptyBlacklist.Visibility = (tabIdx == 2 && blCnt == 0) ? Visibility.Visible : Visibility.Collapsed;
        }

        // ====================================================================
        // TAB 2: PENJADWALAN OTOMATIS (JADWAL & AUTO-LOCK)
        // ====================================================================

        private static UIElement MakeScheduleFormRow(string label, string hint, FrameworkElement rightElement, bool addTopDivider)
        {
            return MakeScheduleFormRow(label, hint, rightElement, addTopDivider, false);
        }

        private static UIElement MakeScheduleFormRow(string label, string hint, FrameworkElement rightElement, bool addTopDivider, bool alignTop)
        {
            StackPanel wrap = new StackPanel();
            if (addTopDivider)
            {
                wrap.Children.Add(new Border { Height = 1, Background = UiTheme.BorderSubtle, Margin = new Thickness(0, 10, 0, 10) });
            }
            Grid row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(216) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel left = new StackPanel
            {
                VerticalAlignment = alignTop ? VerticalAlignment.Top : VerticalAlignment.Center,
                Margin = alignTop ? new Thickness(0, 6, 0, 0) : new Thickness(0)
            };
            left.Children.Add(new TextBlock { Text = label, Foreground = UiTheme.TextBody, FontSize = 12.5, FontWeight = FontWeights.SemiBold });
            left.Children.Add(new TextBlock { Text = hint, Foreground = UiTheme.TextDim, FontSize = 11 });
            Grid.SetColumn(left, 0);
            row.Children.Add(left);

            rightElement.VerticalAlignment = alignTop ? VerticalAlignment.Top : VerticalAlignment.Center;
            Grid.SetColumn(rightElement, 2);
            row.Children.Add(rightElement);

            wrap.Children.Add(row);
            return wrap;
        }

        private UIElement BuildAutomationPage()
        {
            DockPanel page = new DockPanel { Margin = new Thickness(24, 14, 24, 16) };

            UIElement cliBanner = MakeManagedByServerBanner("Mode Klien · Penjadwalan Otomatis dikelola dari PC Server.");
            DockPanel.SetDock(cliBanner, Dock.Top);
            page.Children.Add(cliBanner);

            _btnAutoSubUsb = UiTheme.MakeSegmentBtn("Jadwal USB & Auto-Lock", 158);
            _btnAutoSubUsb.Click += delegate { SwitchAutomationSubView(0); };
            _btnAutoSubPower = UiTheme.MakeSegmentBtn("Daya PC", 86);
            _btnAutoSubPower.Click += delegate { SwitchAutomationSubView(1); };
            _btnAutoSubMsg = UiTheme.MakeSegmentBtn("Pesan Layar", 98);
            _btnAutoSubMsg.Click += delegate { SwitchAutomationSubView(2); };
            Border autoSeg = UiTheme.WrapSegmentedGroup(_btnAutoSubUsb, _btnAutoSubPower, _btnAutoSubMsg);
            autoSeg.HorizontalAlignment = HorizontalAlignment.Left;
            autoSeg.Margin = new Thickness(0, 0, 0, 12);
            DockPanel.SetDock(autoSeg, Dock.Top);
            page.Children.Add(autoSeg);

            StackPanel main = new StackPanel();
            ScrollViewer svUsb = MakeAdaptivePageScrollViewer(main, new Thickness(0), 684, Visibility.Visible);

            // 1. Card: Jadwal Kunci Otomatis
            Border scCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel scOuter = new StackPanel();

            Border scTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel scHdr = new DockPanel();

            Border scChip = UiIcons.MakeSubtleChip(UiIcons.Clock, 32, 15.5, UiTheme.TextBody);
            scChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(scChip, Dock.Left);
            scHdr.Children.Add(scChip);

            _btnSchedOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnSchedOff.Click += delegate
            {
                if (IsClientRoleActive()) return;
                _schedEnabledDraft = false;
                _schedDirtyByUser = true;
                RefreshScheduleDraftControls();
                QueueAutoSaveSchedule(180);
            };
            _btnSchedOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnSchedOn.Click += delegate
            {
                if (IsClientRoleActive()) return;
                bool anyDay = false;
                for (int di = 0; di < 7; di++) { if (_schedDaySelected[di]) { anyDay = true; break; } }
                if (!anyDay) { for (int di = 0; di < 5; di++) _schedDaySelected[di] = true; }
                _schedEnabledDraft = true;
                _schedDirtyByUser = true;
                RefreshScheduleDraftControls();
                QueueAutoSaveSchedule(180);
            };
            Border scSeg = UiTheme.WrapSegmentedGroup(_btnSchedOff, _btnSchedOn);
            _clientReadOnlyTargets.Add(scSeg);
            _txtSchedSavedBadge = new TextBlock
            {
                Text = "Tersimpan",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel scHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            scHdrRight.Children.Add(_txtSchedSavedBadge);
            scHdrRight.Children.Add(scSeg);
            DockPanel.SetDock(scHdrRight, Dock.Right);
            scHdr.Children.Add(scHdrRight);

            StackPanel scTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            scTitleCol.Children.Add(new TextBlock { Text = "Jadwal Kunci Otomatis", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            scTitleCol.Children.Add(new TextBlock { Text = "Ubah mode USB otomatis sesuai jam operasional.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            scHdr.Children.Add(scTitleCol);
            scTop.Child = scHdr;
            scOuter.Children.Add(scTop);

            Border scBody = new Border { Padding = new Thickness(20, 12, 20, 12) };
            StackPanel scFields = new StackPanel();
            _pnlSchedFields = scFields;

            // Row 1: Hari Aktif (7 × 52 + 6 × 5 = 394px)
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
                    if (IsClientRoleActive()) return;
                    if (_schedDaySelected[dayIdx])
                    {
                        int activeCnt = 0;
                        for (int ci = 0; ci < 7; ci++) { if (_schedDaySelected[ci]) activeCnt++; }
                        if (_schedEnabledDraft && activeCnt <= 1)
                        {
                            ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                            return;
                        }
                    }
                    _schedDaySelected[dayIdx] = !_schedDaySelected[dayIdx];
                    _schedDirtyByUser = true;
                    RefreshScheduleDraftControls();
                    QueueAutoSaveSchedule(180);
                };
                _btnSchedDays[d] = db;
                daysPanel.Children.Add(db);
            }
            scFields.Children.Add(MakeScheduleFormRow("Hari Aktif", "Hari berlakunya jadwal", daysPanel, false));

            // Row 2: Rentang Jam
            StackPanel timePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtSchedStart = MakeUniformTextBox();
            _txtSchedStart.Width = 90;
            _txtSchedStart.Height = 32;
            _txtSchedStart.FontFamily = UiTheme.MonoFont;
            _txtSchedStart.TextAlignment = TextAlignment.Center;
            _txtSchedStart.Text = "08:00";
            _txtSchedStart.TextChanged += delegate
            {
                if (_suppressSchedTextEvents || IsClientRoleActive()) return;
                _schedDirtyByUser = true;
                if (ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft))
                {
                    QueueAutoSaveSchedule(550);
                }
            };
            _txtSchedStart.LostFocus += delegate
            {
                if (_schedDirtyByUser && !IsClientRoleActive() && ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft))
                {
                    CommitAutoSaveSchedule();
                }
            };
            _txtSchedStart.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && !IsClientRoleActive() && ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft))
                {
                    CommitAutoSaveSchedule();
                }
            };
            timePanel.Children.Add(_txtSchedStart);

            timePanel.Children.Add(new TextBlock { Text = "sampai", Foreground = UiTheme.TextMuted, FontSize = 12, Margin = new Thickness(12, 0, 12, 0), VerticalAlignment = VerticalAlignment.Center });

            _txtSchedEnd = MakeUniformTextBox();
            _txtSchedEnd.Width = 90;
            _txtSchedEnd.Height = 32;
            _txtSchedEnd.FontFamily = UiTheme.MonoFont;
            _txtSchedEnd.TextAlignment = TextAlignment.Center;
            _txtSchedEnd.Text = "17:00";
            _txtSchedEnd.TextChanged += delegate
            {
                if (_suppressSchedTextEvents || IsClientRoleActive()) return;
                _schedDirtyByUser = true;
                if (ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft))
                {
                    QueueAutoSaveSchedule(550);
                }
            };
            _txtSchedEnd.LostFocus += delegate
            {
                if (_schedDirtyByUser && !IsClientRoleActive() && ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft))
                {
                    CommitAutoSaveSchedule();
                }
            };
            _txtSchedEnd.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && !IsClientRoleActive() && ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft))
                {
                    CommitAutoSaveSchedule();
                }
            };
            timePanel.Children.Add(_txtSchedEnd);

            _txtSchedTimeHint = new TextBlock { Text = "Format 24 jam (HH:mm)", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(14, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            timePanel.Children.Add(_txtSchedTimeHint);
            scFields.Children.Add(MakeScheduleFormRow("Rentang Jam", "Jam mulai dan selesai", timePanel, true));

            // Row 3: Saat Jam Aktif (394px total width)
            _btnInOpen = UiTheme.MakeSegmentBtn("Terbuka", 96);
            _btnInOpen.Click += delegate { if (IsClientRoleActive()) return; _schedInModeDraft = "Open"; _schedDirtyByUser = true; RefreshScheduleDraftControls(); QueueAutoSaveSchedule(180); };
            _btnInSafe = UiTheme.MakeSegmentBtn("Mode Kantor", 97);
            _btnInSafe.Click += delegate { if (IsClientRoleActive()) return; _schedInModeDraft = "Safe"; _schedDirtyByUser = true; RefreshScheduleDraftControls(); QueueAutoSaveSchedule(180); };
            _btnInRo = UiTheme.MakeSegmentBtn("Tempat Print", 97);
            _btnInRo.Click += delegate { if (IsClientRoleActive()) return; _schedInModeDraft = "ReadOnly"; _schedDirtyByUser = true; RefreshScheduleDraftControls(); QueueAutoSaveSchedule(180); };
            _btnInFull = UiTheme.MakeSegmentBtn("Mode Ketat", 96);
            _btnInFull.Click += delegate { if (IsClientRoleActive()) return; _schedInModeDraft = "Full"; _schedDirtyByUser = true; RefreshScheduleDraftControls(); QueueAutoSaveSchedule(180); };
            Border segIn = UiTheme.WrapSegmentedGroup(_btnInOpen, _btnInSafe, _btnInRo, _btnInFull);
            segIn.HorizontalAlignment = HorizontalAlignment.Left;
            scFields.Children.Add(MakeScheduleFormRow("Saat Jam Aktif", "Mode selama jam kerja", segIn, true));

            // Row 4: Di Luar Jam Aktif (same consistent mode order, 394px total width)
            _btnOutOpen = UiTheme.MakeSegmentBtn("Terbuka", 96);
            _btnOutOpen.Click += delegate { if (IsClientRoleActive()) return; _schedOutModeDraft = "Open"; _schedDirtyByUser = true; RefreshScheduleDraftControls(); QueueAutoSaveSchedule(180); };
            _btnOutSafe = UiTheme.MakeSegmentBtn("Mode Kantor", 97);
            _btnOutSafe.Click += delegate { if (IsClientRoleActive()) return; _schedOutModeDraft = "Safe"; _schedDirtyByUser = true; RefreshScheduleDraftControls(); QueueAutoSaveSchedule(180); };
            _btnOutRo = UiTheme.MakeSegmentBtn("Tempat Print", 97);
            _btnOutRo.Click += delegate { if (IsClientRoleActive()) return; _schedOutModeDraft = "ReadOnly"; _schedDirtyByUser = true; RefreshScheduleDraftControls(); QueueAutoSaveSchedule(180); };
            _btnOutFull = UiTheme.MakeSegmentBtn("Mode Ketat", 96);
            _btnOutFull.Click += delegate { if (IsClientRoleActive()) return; _schedOutModeDraft = "Full"; _schedDirtyByUser = true; RefreshScheduleDraftControls(); QueueAutoSaveSchedule(180); };
            Border segOut = UiTheme.WrapSegmentedGroup(_btnOutOpen, _btnOutSafe, _btnOutRo, _btnOutFull);
            segOut.HorizontalAlignment = HorizontalAlignment.Left;
            scFields.Children.Add(MakeScheduleFormRow("Di Luar Jam Aktif", "Mode di luar jam kerja / libur", segOut, true));

            RefreshScheduleDraftControls();

            _clientReadOnlyTargets.Add(scFields);
            scBody.Child = scFields;
            scOuter.Children.Add(scBody);
            scCard.Child = scOuter;
            main.Children.Add(scCard);

            // 2. Card: Kunci Otomatis saat Diam / Win+L (aligned 2-row form grid matching Card 1)
            Border idCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel idOuter = new StackPanel();

            Border idTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel idHdr = new DockPanel();

            Border idChip = UiIcons.MakeSubtleChip(UiIcons.Lock, 32, 15.5, UiTheme.AmberFg);
            idChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(idChip, Dock.Left);
            idHdr.Children.Add(idChip);

            _btnIdleOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnIdleOff.Click += delegate { if (IsClientRoleActive()) return; _idleEnabledDraft = false; _idleDirtyByUser = true; RefreshIdleLockDraftControls(); QueueAutoSaveIdleLock(180); };
            _btnIdleOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnIdleOn.Click += delegate { if (IsClientRoleActive()) return; _idleEnabledDraft = true; _idleDirtyByUser = true; RefreshIdleLockDraftControls(); QueueAutoSaveIdleLock(180); };
            Border idSeg = UiTheme.WrapSegmentedGroup(_btnIdleOff, _btnIdleOn);
            _clientReadOnlyTargets.Add(idSeg);
            _txtIdleSavedBadge = new TextBlock
            {
                Text = "Tersimpan",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel idHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            idHdrRight.Children.Add(_txtIdleSavedBadge);
            idHdrRight.Children.Add(idSeg);
            DockPanel.SetDock(idHdrRight, Dock.Right);
            idHdr.Children.Add(idHdrRight);

            StackPanel idTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            idTitleCol.Children.Add(new TextBlock { Text = "Kunci Otomatis saat Diam / Win+L", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            idTitleCol.Children.Add(new TextBlock { Text = "Kunci USB otomatis saat Win+L, logout, atau PC diam.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            idHdr.Children.Add(idTitleCol);
            idTop.Child = idHdr;
            idOuter.Children.Add(idTop);

            Border idBody = new Border { Padding = new Thickness(20, 12, 20, 12) };
            StackPanel idFields = new StackPanel();
            _pnlIdleControls = idFields;

            string[] idleLbls = new string[] { "Win+L Saja", "5m", "10m", "15m", "30m" };
            double[] idleWidths = new double[] { 102, 71, 71, 71, 71 };
            for (int k = 0; k < _idleMinValues.Length; k++)
            {
                int mv = _idleMinValues[k];
                Button mb = UiTheme.MakeSegmentBtn(idleLbls[k], idleWidths[k]);
                mb.ToolTip = mv == 0
                    ? "Kunci USB hanya saat layar dikunci (Win+L) atau pengguna logout"
                    : string.Format("Kunci USB saat Win+L/logout atau setelah PC diam {0} menit", mv);
                mb.Click += delegate { if (IsClientRoleActive()) return; _idleMinutesDraft = mv; _idleDirtyByUser = true; RefreshIdleLockDraftControls(); QueueAutoSaveIdleLock(180); };
                _btnIdleMins[k] = mb;
            }
            Border idleMinSeg = UiTheme.WrapSegmentedGroup(_btnIdleMins);
            idleMinSeg.HorizontalAlignment = HorizontalAlignment.Left;
            idFields.Children.Add(MakeScheduleFormRow("Pemicu Kunci", "Saat Win+L, logout, atau PC diam", idleMinSeg, false));

            _btnIdleSafe = UiTheme.MakeSegmentBtn("Mode Kantor", 129);
            _btnIdleSafe.Click += delegate { if (IsClientRoleActive()) return; _idleTargetModeDraft = "Safe"; _idleDirtyByUser = true; RefreshIdleLockDraftControls(); QueueAutoSaveIdleLock(180); };
            _btnIdleRo = UiTheme.MakeSegmentBtn("Tempat Print", 129);
            _btnIdleRo.Click += delegate { if (IsClientRoleActive()) return; _idleTargetModeDraft = "ReadOnly"; _idleDirtyByUser = true; RefreshIdleLockDraftControls(); QueueAutoSaveIdleLock(180); };
            _btnIdleFull = UiTheme.MakeSegmentBtn("Mode Ketat", 128);
            _btnIdleFull.Click += delegate { if (IsClientRoleActive()) return; _idleTargetModeDraft = "Full"; _idleDirtyByUser = true; RefreshIdleLockDraftControls(); QueueAutoSaveIdleLock(180); };
            Border idleModeSeg = UiTheme.WrapSegmentedGroup(_btnIdleSafe, _btnIdleRo, _btnIdleFull);
            idleModeSeg.HorizontalAlignment = HorizontalAlignment.Left;
            idFields.Children.Add(MakeScheduleFormRow("Mode Target", "Mode aktif saat pemicu terjadi", idleModeSeg, true));

            RefreshIdleLockDraftControls();

            _clientReadOnlyTargets.Add(idFields);
            idBody.Child = idFields;
            idOuter.Children.Add(idBody);
            idCard.Child = idOuter;
            main.Children.Add(idCard);
            svUsb.Content = main;
            _viewAutoUsb = svUsb;

            StackPanel pwrPage = new StackPanel();
            ScrollViewer svPwr = MakeAdaptivePageScrollViewer(pwrPage, new Thickness(0), 740, Visibility.Collapsed);

            // 3. Card: Jadwal Matikan / Restart / Tidur Otomatis (local + read-only synced preview in Mode Klien)
            Border pwrCard = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(0));
            StackPanel pwrOuter = new StackPanel();

            Border pwrTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel pwrHdr = new DockPanel();

            Border pwrChip = UiIcons.MakeSubtleChip(UiIcons.Power, 32, 15.5, UiTheme.RedFg);
            pwrChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(pwrChip, Dock.Left);
            pwrHdr.Children.Add(pwrChip);

            _btnPwrOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnPwrOff.Click += delegate
            {
                if (IsClientRoleActive()) return;
                _pwrEnabledDraft = false;
                _pwrDirtyByUser = true;
                RefreshPowerScheduleDraftControls();
                QueueAutoSavePowerSchedule(180);
            };
            _btnPwrOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnPwrOn.Click += delegate
            {
                if (IsClientRoleActive()) return;
                bool anyDay = false;
                for (int di = 0; di < 7; di++) { if (_pwrDaySelected[di]) { anyDay = true; break; } }
                if (!anyDay) { for (int di = 0; di < 5; di++) _pwrDaySelected[di] = true; }
                _pwrEnabledDraft = true;
                _pwrDirtyByUser = true;
                RefreshPowerScheduleDraftControls();
                QueueAutoSavePowerSchedule(180);
            };
            Border pwrSeg = UiTheme.WrapSegmentedGroup(_btnPwrOff, _btnPwrOn);
            _clientReadOnlyTargets.Add(pwrSeg);
            _txtPwrSavedBadge = new TextBlock
            {
                Text = "Tersimpan",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel pwrHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            pwrHdrRight.Children.Add(_txtPwrSavedBadge);
            pwrHdrRight.Children.Add(pwrSeg);
            DockPanel.SetDock(pwrHdrRight, Dock.Right);
            pwrHdr.Children.Add(pwrHdrRight);

            StackPanel pwrTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            pwrTitleCol.Children.Add(new TextBlock { Text = "Jadwal Daya PC", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            pwrTitleCol.Children.Add(new TextBlock { Text = "Matikan, restart, atau tidurkan PC ini sesuai jadwal.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            pwrHdr.Children.Add(pwrTitleCol);
            pwrTop.Child = pwrHdr;
            pwrOuter.Children.Add(pwrTop);

            Border pwrBody = new Border { Padding = new Thickness(20, 12, 20, 12) };
            StackPanel pwrFields = new StackPanel();
            _pnlPwrControls = pwrFields;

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
                    if (IsClientRoleActive()) return;
                    if (_pwrDaySelected[dayIdx])
                    {
                        int activeCnt = 0;
                        for (int ci = 0; ci < 7; ci++) { if (_pwrDaySelected[ci]) activeCnt++; }
                        if (_pwrEnabledDraft && activeCnt <= 1)
                        {
                            ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                            return;
                        }
                    }
                    _pwrDaySelected[dayIdx] = !_pwrDaySelected[dayIdx];
                    _pwrDirtyByUser = true;
                    RefreshPowerScheduleDraftControls();
                    QueueAutoSavePowerSchedule(180);
                };
                _btnPwrDays[d] = db;
                pwrDaysPanel.Children.Add(db);
            }
            pwrFields.Children.Add(MakeScheduleFormRow("Hari Aktif", "Hari berlakunya jadwal daya", pwrDaysPanel, false));

            _btnPwrShutdown = UiTheme.MakeSegmentBtn("Matikan PC", 129);
            _btnPwrShutdown.Click += delegate { if (IsClientRoleActive()) return; _pwrActionDraft = "Shutdown"; _pwrDirtyByUser = true; RefreshPowerScheduleDraftControls(); QueueAutoSavePowerSchedule(180); };
            _btnPwrRestart = UiTheme.MakeSegmentBtn("Restart PC", 129);
            _btnPwrRestart.Click += delegate { if (IsClientRoleActive()) return; _pwrActionDraft = "Restart"; _pwrDirtyByUser = true; RefreshPowerScheduleDraftControls(); QueueAutoSavePowerSchedule(180); };
            _btnPwrSleep = UiTheme.MakeSegmentBtn("Tidur (Sleep)", 128);
            _btnPwrSleep.Click += delegate { if (IsClientRoleActive()) return; _pwrActionDraft = "Sleep"; _pwrDirtyByUser = true; RefreshPowerScheduleDraftControls(); QueueAutoSavePowerSchedule(180); };
            Border pwrActSeg = UiTheme.WrapSegmentedGroup(_btnPwrShutdown, _btnPwrRestart, _btnPwrSleep);
            pwrActSeg.HorizontalAlignment = HorizontalAlignment.Left;
            pwrFields.Children.Add(MakeScheduleFormRow("Aksi Daya", "Tindakan saat jam tercapai", pwrActSeg, true));

            StackPanel pwrTimePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtPwrTime = MakeUniformTextBox();
            _txtPwrTime.Width = 90;
            _txtPwrTime.Height = 32;
            _txtPwrTime.FontFamily = UiTheme.MonoFont;
            _txtPwrTime.TextAlignment = TextAlignment.Center;
            _txtPwrTime.Text = "17:30";
            _txtPwrTime.TextChanged += delegate
            {
                if (_suppressPwrTextEvents || IsClientRoleActive()) return;
                _pwrDirtyByUser = true;
                if (ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint)) QueueAutoSavePowerSchedule(550);
            };
            _txtPwrTime.LostFocus += delegate
            {
                if (_pwrDirtyByUser && !IsClientRoleActive() && ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint)) CommitAutoSavePowerSchedule();
            };
            _txtPwrTime.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && !IsClientRoleActive() && ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint)) CommitAutoSavePowerSchedule();
            };
            pwrTimePanel.Children.Add(_txtPwrTime);
            _txtPwrTimeHint = new TextBlock { Text = "Format 24 jam (HH:mm)", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(14, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            pwrTimePanel.Children.Add(_txtPwrTimeHint);
            pwrFields.Children.Add(MakeScheduleFormRow("Jam Eksekusi", "Waktu otomatis dijalankan", pwrTimePanel, true));

            string[] warnLbls = new string[] { "Segera", "30 dtk", "1 mnt", "5 mnt" };
            double[] warnWidths = new double[] { 96, 97, 97, 96 };
            for (int k = 0; k < _pwrWarnValues.Length; k++)
            {
                int wv = _pwrWarnValues[k];
                Button wb = UiTheme.MakeSegmentBtn(warnLbls[k], warnWidths[k]);
                wb.Click += delegate { if (IsClientRoleActive()) return; _pwrWarnSecsDraft = wv; _pwrDirtyByUser = true; RefreshPowerScheduleDraftControls(); QueueAutoSavePowerSchedule(180); };
                _btnPwrWarns[k] = wb;
            }
            Border pwrWarnSeg = UiTheme.WrapSegmentedGroup(_btnPwrWarns);
            pwrWarnSeg.HorizontalAlignment = HorizontalAlignment.Left;
            pwrFields.Children.Add(MakeScheduleFormRow("Peringatan Awal", "Hitung mundur sebelum dijalankan", pwrWarnSeg, true));

            Grid pwrMsgWrap = new Grid { Width = 394, HorizontalAlignment = HorizontalAlignment.Left };
            _txtPwrMsg = MakeUniformTextBox();
            _txtPwrMsg.Width = 394;
            _txtPwrMsg.Height = 32;
            _txtPwrMsg.MaxLength = 160;
            _txtPwrMsg.Padding = new Thickness(10, 0, 10, 0);
            _txtPwrMsgPlaceholder = new TextBlock
            {
                Text = "Opsional · tampil di layar sebelum eksekusi",
                Foreground = UiTheme.TextDim,
                FontSize = 11.5,
                Margin = new Thickness(11, 0, 11, 0),
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false
            };
            _txtPwrMsg.TextChanged += delegate
            {
                _txtPwrMsgPlaceholder.Visibility = string.IsNullOrEmpty(_txtPwrMsg.Text) ? Visibility.Visible : Visibility.Collapsed;
                if (_suppressPwrTextEvents || IsClientRoleActive()) return;
                _pwrDirtyByUser = true;
                if (ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint)) QueueAutoSavePowerSchedule(650);
            };
            _txtPwrMsg.LostFocus += delegate
            {
                if (_pwrDirtyByUser && !IsClientRoleActive() && ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint)) CommitAutoSavePowerSchedule();
            };
            _txtPwrMsg.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && !IsClientRoleActive() && ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint)) CommitAutoSavePowerSchedule();
            };
            pwrMsgWrap.Children.Add(_txtPwrMsg);
            pwrMsgWrap.Children.Add(_txtPwrMsgPlaceholder);
            pwrFields.Children.Add(MakeScheduleFormRow("Pesan Peringatan", "Tampil saat hitung mundur aktif", pwrMsgWrap, true));

            RefreshPowerScheduleDraftControls();
            _clientReadOnlyTargets.Add(pwrFields);
            pwrBody.Child = pwrFields;
            pwrOuter.Children.Add(pwrBody);
            pwrCard.Child = pwrOuter;
            pwrPage.Children.Add(pwrCard);

            // 4. Card: Jadwal Bangun Otomatis PC Lokal (Windows Wake Timer — dari mode Tidur / Sleep)
            Border lwCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel lwOuter = new StackPanel();

            Border lwTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel lwHdr = new DockPanel();

            Border lwChip = UiIcons.MakeSubtleChip(UiIcons.Power, 32, 15.5, UiTheme.GreenFg);
            lwChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(lwChip, Dock.Left);
            lwHdr.Children.Add(lwChip);

            _btnLocalWakeOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnLocalWakeOff.Click += delegate
            {
                if (IsClientRoleActive()) return;
                _localWakeEnabledDraft = false;
                _localWakeDirtyByUser = true;
                RefreshLocalWakeScheduleDraftControls();
                QueueAutoSaveLocalWakeSchedule(180);
            };
            _btnLocalWakeOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnLocalWakeOn.Click += delegate
            {
                if (IsClientRoleActive()) return;
                bool anyDay = false;
                for (int di = 0; di < 7; di++) { if (_localWakeDaySelected[di]) { anyDay = true; break; } }
                if (!anyDay) { for (int di = 0; di < 5; di++) _localWakeDaySelected[di] = true; }
                _localWakeEnabledDraft = true;
                _localWakeDirtyByUser = true;
                RefreshLocalWakeScheduleDraftControls();
                QueueAutoSaveLocalWakeSchedule(180);
            };
            Border lwSeg = UiTheme.WrapSegmentedGroup(_btnLocalWakeOff, _btnLocalWakeOn);
            _clientReadOnlyTargets.Add(lwSeg);
            _txtLocalWakeSavedBadge = new TextBlock
            {
                Text = "Tersimpan",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel lwHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            lwHdrRight.Children.Add(_txtLocalWakeSavedBadge);
            lwHdrRight.Children.Add(lwSeg);
            DockPanel.SetDock(lwHdrRight, Dock.Right);
            lwHdr.Children.Add(lwHdrRight);

            StackPanel lwTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            lwTitleCol.Children.Add(new TextBlock { Text = "Jadwal Bangun (Wake Timer)", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
            lwTitleCol.Children.Add(new TextBlock { Text = "Bangunkan PC ini dari mode Tidur / Hibernasi lewat Windows Wake Timer.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            lwHdr.Children.Add(lwTitleCol);
            lwTop.Child = lwHdr;
            lwOuter.Children.Add(lwTop);

            Border lwBody = new Border { Padding = new Thickness(20, 12, 20, 12) };
            StackPanel lwFields = new StackPanel();
            _pnlLocalWakeControls = lwFields;

            StackPanel lwDaysPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            for (int d = 0; d < 7; d++)
            {
                int dayIdx = d;
                Button db = UiTheme.MakeButton(dayNames[d], UiTheme.BgCardAlt, UiTheme.TextMuted, UiTheme.BorderCard, new Thickness(0));
                db.Width = 52;
                db.Height = 32;
                if (d > 0) db.Margin = new Thickness(5, 0, 0, 0);
                db.Click += delegate
                {
                    if (IsClientRoleActive()) return;
                    if (_localWakeDaySelected[dayIdx])
                    {
                        int activeCnt = 0;
                        for (int ci = 0; ci < 7; ci++) { if (_localWakeDaySelected[ci]) activeCnt++; }
                        if (_localWakeEnabledDraft && activeCnt <= 1)
                        {
                            ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                            return;
                        }
                    }
                    _localWakeDaySelected[dayIdx] = !_localWakeDaySelected[dayIdx];
                    _localWakeDirtyByUser = true;
                    RefreshLocalWakeScheduleDraftControls();
                    QueueAutoSaveLocalWakeSchedule(180);
                };
                _btnLocalWakeDays[d] = db;
                lwDaysPanel.Children.Add(db);
            }
            lwFields.Children.Add(MakeScheduleFormRow("Hari Aktif", "Hari membangunkan PC ini", lwDaysPanel, false));

            StackPanel lwTimePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtLocalWakeTime = MakeUniformTextBox();
            _txtLocalWakeTime.Width = 90;
            _txtLocalWakeTime.Height = 32;
            _txtLocalWakeTime.FontFamily = UiTheme.MonoFont;
            _txtLocalWakeTime.TextAlignment = TextAlignment.Center;
            _txtLocalWakeTime.Text = "07:25";
            _txtLocalWakeTime.TextChanged += delegate
            {
                if (_suppressLocalWakeTextEvents || IsClientRoleActive()) return;
                _localWakeDirtyByUser = true;
                if (ValidateLocalWakeTimeInputUi(_txtLocalWakeTime, _txtLocalWakeTimeHint)) QueueAutoSaveLocalWakeSchedule(550);
            };
            _txtLocalWakeTime.LostFocus += delegate
            {
                if (_localWakeDirtyByUser && !IsClientRoleActive() && ValidateLocalWakeTimeInputUi(_txtLocalWakeTime, _txtLocalWakeTimeHint)) CommitAutoSaveLocalWakeSchedule();
            };
            _txtLocalWakeTime.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && !IsClientRoleActive() && ValidateLocalWakeTimeInputUi(_txtLocalWakeTime, _txtLocalWakeTimeHint)) CommitAutoSaveLocalWakeSchedule();
            };
            lwTimePanel.Children.Add(_txtLocalWakeTime);
            _txtLocalWakeTimeHint = new TextBlock { Text = "Format 24 jam (HH:mm) · gunakan aksi Tidur (Sleep) di atas", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(14, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            lwTimePanel.Children.Add(_txtLocalWakeTimeHint);
            lwFields.Children.Add(MakeScheduleFormRow("Jam Bangun", "Hanya berlaku dari mode Tidur / Sleep", lwTimePanel, true));

            RefreshLocalWakeScheduleDraftControls();
            _clientReadOnlyTargets.Add(lwFields);
            lwBody.Child = lwFields;
            lwOuter.Children.Add(lwBody);
            lwCard.Child = lwOuter;
            pwrPage.Children.Add(lwCard);

            svPwr.Content = pwrPage;
            _viewAutoPower = svPwr;

            // Sub-view 2: Pesan Layar Otomatis (PC Lokal / Server)
            StackPanel msgPage = new StackPanel();
            ScrollViewer svMsg = MakeAdaptivePageScrollViewer(msgPage, new Thickness(0), 684, Visibility.Collapsed);

            Border msgCard = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel msgOuter = new StackPanel();

            Border msgTop = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 12, 20, 12)
            };
            DockPanel msgHdr = new DockPanel();
            Border msgChip = UiIcons.MakeSubtleChip(UiIcons.MessageCircle, 32, 15.5, UiTheme.Accent);
            msgChip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(msgChip, Dock.Left);
            msgHdr.Children.Add(msgChip);

            _btnMsgOff = UiTheme.MakeSegmentBtn("Mati", 54);
            _btnMsgOff.Click += delegate
            {
                if (IsClientRoleActive()) return;
                _msgEnabledDraft = false;
                _msgDirtyByUser = true;
                RefreshMsgScheduleDraftControls();
                QueueAutoSaveMsgSchedule(180);
            };
            _btnMsgOn = UiTheme.MakeSegmentBtn("Aktif", 58);
            _btnMsgOn.Click += delegate
            {
                if (IsClientRoleActive()) return;
                string curTxt = _txtMsgText != null ? (_txtMsgText.Text ?? "").Trim() : string.Empty;
                if (curTxt.Length == 0)
                {
                    ValidateMsgTextInputUi(_txtMsgText, _txtMsgCount, true);
                    ShowTransientNotice("Tulis isi pesan dulu sebelum mengaktifkan jadwal", UiTheme.AmberFg, true);
                    if (_txtMsgText != null) _txtMsgText.Focus();
                    return;
                }
                bool anyDay = false;
                for (int di = 0; di < 7; di++) { if (_msgDaySelected[di]) { anyDay = true; break; } }
                if (!anyDay) { for (int di = 0; di < 5; di++) _msgDaySelected[di] = true; }
                _msgEnabledDraft = true;
                _msgDirtyByUser = true;
                RefreshMsgScheduleDraftControls();
                QueueAutoSaveMsgSchedule(180);
            };
            Border msgSeg = UiTheme.WrapSegmentedGroup(_btnMsgOff, _btnMsgOn);
            _clientReadOnlyTargets.Add(msgSeg);
            Button btnMsgPreview = UiTheme.MakeButton("Pratinjau", UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd, new Thickness(12, 0, 12, 0));
            btnMsgPreview.Height = 30;
            btnMsgPreview.FontSize = 11.5;
            btnMsgPreview.Margin = new Thickness(0, 0, 8, 0);
            btnMsgPreview.ToolTip = "Uji tampilan popup pesan di layar";
            btnMsgPreview.Click += delegate
            {
                string previewBody = (_txtMsgText != null ? (_txtMsgText.Text ?? "").Trim() : string.Empty);
                if (previewBody.Length == 0)
                {
                    previewBody = "Contoh pesan terjadwal dari Admin IT. Anda bisa membalas langsung di bawah.";
                }
                IntrusionCaptureHelper.ShowAdminBroadcastAsync(
                    Environment.MachineName,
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
            _txtMsgSavedBadge = new TextBlock
            {
                Text = "Tersimpan",
                Foreground = UiTheme.GreenFg,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0),
                Visibility = Visibility.Collapsed
            };
            StackPanel msgHdrRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            msgHdrRight.Children.Add(_txtMsgSavedBadge);
            msgHdrRight.Children.Add(btnMsgPreview);
            msgHdrRight.Children.Add(msgSeg);
            DockPanel.SetDock(msgHdrRight, Dock.Right);
            msgHdr.Children.Add(msgHdrRight);

            StackPanel msgTitleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            msgTitleCol.Children.Add(new TextBlock { Text = "Jadwal Pesan Layar", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            msgTitleCol.Children.Add(new TextBlock { Text = "Kirim pengumuman ke layar PC ini sesuai jadwal. Pengguna bisa langsung membalas.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            msgHdr.Children.Add(msgTitleCol);
            msgTop.Child = msgHdr;
            msgOuter.Children.Add(msgTop);

            Border msgBody = new Border { Padding = new Thickness(20, 14, 20, 14) };
            StackPanel msgFields = new StackPanel();
            _pnlMsgControls = msgFields;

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
                    if (IsClientRoleActive()) return;
                    if (_msgDaySelected[dayIdx])
                    {
                        int activeCnt = 0;
                        for (int ci = 0; ci < 7; ci++) { if (_msgDaySelected[ci]) activeCnt++; }
                        if (_msgEnabledDraft && activeCnt <= 1)
                        {
                            ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                            return;
                        }
                    }
                    _msgDaySelected[dayIdx] = !_msgDaySelected[dayIdx];
                    _msgDirtyByUser = true;
                    RefreshMsgScheduleDraftControls();
                    QueueAutoSaveMsgSchedule(180);
                };
                _btnMsgDays[d] = db;
                msgDaysPanel.Children.Add(db);
            }
            msgFields.Children.Add(MakeScheduleFormRow("Hari Aktif", "Hari kirim pesan", msgDaysPanel, false));

            StackPanel msgTimePanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtMsgTime = MakeUniformTextBox();
            _txtMsgTime.Width = 176;
            _txtMsgTime.Height = 32;
            _txtMsgTime.FontFamily = UiTheme.MonoFont;
            _txtMsgTime.Padding = new Thickness(10, 0, 10, 0);
            _txtMsgTime.Text = "16:50";
            _txtMsgTime.TextChanged += delegate
            {
                if (_suppressMsgTextEvents || IsClientRoleActive()) return;
                _msgDirtyByUser = true;
                if (ValidateMultiTimeInputUi(_txtMsgTime, _txtMsgTimeHint))
                {
                    QueueAutoSaveMsgSchedule(550);
                }
                else
                {
                    if (_msgSaveTimer != null) _msgSaveTimer.Stop();
                    Interlocked.Increment(ref _msgSaveGen);
                }
            };
            _txtMsgTime.LostFocus += delegate
            {
                if (_msgDirtyByUser && !IsClientRoleActive() && ValidateMultiTimeInputUi(_txtMsgTime, _txtMsgTimeHint)) CommitAutoSaveMsgSchedule();
            };
            _txtMsgTime.KeyDown += delegate(object sk, KeyEventArgs ke)
            {
                if (ke.Key == Key.Enter && !IsClientRoleActive() && ValidateMultiTimeInputUi(_txtMsgTime, _txtMsgTimeHint)) CommitAutoSaveMsgSchedule();
            };
            msgTimePanel.Children.Add(_txtMsgTime);
            _txtMsgTimeHint = new TextBlock { Text = "Pisahkan koma, misal 08:00, 16:50", Foreground = UiTheme.TextDim, FontSize = 11.5, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            msgTimePanel.Children.Add(_txtMsgTimeHint);
            msgFields.Children.Add(MakeScheduleFormRow("Jam Kirim", "Format 24 jam, maks. 6 jam", msgTimePanel, true));

            StackPanel msgTextCol = new StackPanel { Width = 394, HorizontalAlignment = HorizontalAlignment.Left };
            Grid msgBoxWrap = new Grid { Width = 394, HorizontalAlignment = HorizontalAlignment.Left };
            _txtMsgText = MakeUniformTextBox();
            _txtMsgText.Width = 394;
            _txtMsgText.Height = 88;
            _txtMsgText.MaxLength = 300;
            _txtMsgText.AcceptsReturn = true;
            _txtMsgText.TextWrapping = TextWrapping.Wrap;
            _txtMsgText.VerticalContentAlignment = VerticalAlignment.Top;
            _txtMsgText.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            _txtMsgText.Padding = new Thickness(10, 8, 10, 8);
            _txtMsgPlaceholder = new TextBlock
            {
                Text = "Misal: Simpan dokumen sebelum meninggalkan ruangan.",
                Foreground = UiTheme.TextDim,
                FontSize = 11.5,
                Margin = new Thickness(11, 9, 11, 8),
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Top,
                IsHitTestVisible = false
            };
            _txtMsgCount = new TextBlock
            {
                Text = "0 / 300",
                Foreground = UiTheme.TextDim,
                FontSize = 11,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(0, 4, 2, 0)
            };
            _txtMsgText.TextChanged += delegate
            {
                string tVal = _txtMsgText.Text ?? string.Empty;
                _txtMsgPlaceholder.Visibility = string.IsNullOrEmpty(tVal) ? Visibility.Visible : Visibility.Collapsed;
                bool textValid = ValidateMsgTextInputUi(_txtMsgText, _txtMsgCount, _msgEnabledDraft);
                if (_suppressMsgTextEvents || IsClientRoleActive()) return;
                _msgDirtyByUser = true;
                if (textValid && ValidateMultiTimeInputUi(_txtMsgTime, _txtMsgTimeHint))
                {
                    QueueAutoSaveMsgSchedule(650);
                }
                else
                {
                    if (_msgSaveTimer != null) _msgSaveTimer.Stop();
                    Interlocked.Increment(ref _msgSaveGen);
                }
            };
            _txtMsgText.LostFocus += delegate
            {
                if (_msgDirtyByUser && !IsClientRoleActive() && ValidateMultiTimeInputUi(_txtMsgTime, _txtMsgTimeHint)) CommitAutoSaveMsgSchedule();
            };
            msgBoxWrap.Children.Add(_txtMsgText);
            msgBoxWrap.Children.Add(_txtMsgPlaceholder);
            msgTextCol.Children.Add(msgBoxWrap);
            msgTextCol.Children.Add(_txtMsgCount);
            msgFields.Children.Add(MakeScheduleFormRow("Isi Pesan", "Teks yang tampil di layar", msgTextCol, true, true));

            RefreshMsgScheduleDraftControls();
            _clientReadOnlyTargets.Add(msgFields);
            msgBody.Child = msgFields;
            msgOuter.Children.Add(msgBody);
            msgCard.Child = msgOuter;
            msgPage.Children.Add(msgCard);
            svMsg.Content = msgPage;
            _viewAutoMsg = svMsg;

            Grid subHost = new Grid();
            subHost.Children.Add(_viewAutoUsb);
            subHost.Children.Add(_viewAutoPower);
            subHost.Children.Add(_viewAutoMsg);
            page.Children.Add(subHost);

            SwitchAutomationSubView(0);
            return page;
        }

        private void SwitchAutomationSubView(int subIndex)
        {
            if (subIndex < 0 || subIndex > 2) subIndex = 0;
            if (_btnAutoSubUsb != null) StyleSegmentBtn(_btnAutoSubUsb, subIndex == 0, "Blue");
            if (_btnAutoSubPower != null) StyleSegmentBtn(_btnAutoSubPower, subIndex == 1, "Blue");
            if (_btnAutoSubMsg != null) StyleSegmentBtn(_btnAutoSubMsg, subIndex == 2, "Blue");
            if (_viewAutoUsb != null) _viewAutoUsb.Visibility = (subIndex == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewAutoPower != null) _viewAutoPower.Visibility = (subIndex == 1) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewAutoMsg != null) _viewAutoMsg.Visibility = (subIndex == 2) ? Visibility.Visible : Visibility.Collapsed;
        }

        private static bool ValidateMultiTimeInputUi(TextBox txtTime, TextBlock hintTb)
        {
            if (txtTime == null) return false;
            string dummyFmt;
            bool ok = UsbEngine.TryNormalizeMsgScheduleTimesCsv((txtTime.Text ?? "").Trim(), out dummyFmt);
            txtTime.BorderBrush = ok ? UiTheme.BorderCard : UiTheme.RedBd;
            if (hintTb != null)
            {
                hintTb.Text = ok ? "Pisahkan koma, misal 08:00, 16:50" : "Format salah (misal: 08:00, 16:50 · maks. 6 jam)";
                hintTb.Foreground = ok ? UiTheme.TextDim : UiTheme.AmberFg;
            }
            return ok;
        }

        private void RefreshMsgScheduleDraftControls()
        {
            if (_btnMsgOff == null) return;
            StyleSegmentBtn(_btnMsgOff, !_msgEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnMsgOn,   _msgEnabledDraft, "Blue");
            for (int d = 0; d < 7; d++)
            {
                if (_btnMsgDays[d] == null) continue;
                bool sel = _msgDaySelected[d];
                _btnMsgDays[d].Background = sel ? UiTheme.BgNeutralOn : UiTheme.BgCardAlt;
                _btnMsgDays[d].BorderBrush = sel ? UiTheme.BorderStrong : UiTheme.BorderSubtle;
                _btnMsgDays[d].Foreground = sel ? UiTheme.TextWhite : UiTheme.TextDim;
            }
            if (_pnlMsgControls != null && !IsClientRoleActive())
            {
                _pnlMsgControls.Opacity = _msgEnabledDraft ? 1.0 : 0.84;
            }
            ValidateMultiTimeInputUi(_txtMsgTime, _txtMsgTimeHint);
            ValidateMsgTextInputUi(_txtMsgText, _txtMsgCount, _msgEnabledDraft);
        }

        private static bool ValidateMsgTextInputUi(TextBox txtBox, TextBlock countTb, bool enabled)
        {
            if (txtBox == null) return true;
            string raw = txtBox.Text ?? string.Empty;
            bool missing = enabled && raw.Trim().Length == 0;
            txtBox.BorderBrush = missing ? UiTheme.RedBd : UiTheme.BorderCard;
            if (countTb != null)
            {
                if (missing)
                {
                    countTb.Text = "Tulis isi pesan dulu";
                    countTb.Foreground = UiTheme.RedFg;
                }
                else
                {
                    countTb.Text = string.Format("{0} / 300", raw.Length);
                    countTb.Foreground = raw.Length >= 270 ? UiTheme.AmberFg : UiTheme.TextDim;
                }
            }
            return !missing;
        }

        private void RefreshPowerScheduleDraftControls()
        {
            if (_btnPwrOff == null) return;
            StyleSegmentBtn(_btnPwrOff, !_pwrEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnPwrOn,   _pwrEnabledDraft, "Blue");
            for (int d = 0; d < 7; d++)
            {
                if (_btnPwrDays[d] == null) continue;
                bool sel = _pwrDaySelected[d];
                _btnPwrDays[d].Background = sel ? UiTheme.BgNeutralOn : UiTheme.BgCardAlt;
                _btnPwrDays[d].BorderBrush = sel ? UiTheme.BorderStrong : UiTheme.BorderSubtle;
                _btnPwrDays[d].Foreground = sel ? UiTheme.TextWhite : UiTheme.TextDim;
            }
            StyleSegmentBtn(_btnPwrShutdown, _pwrActionDraft != "Restart" && _pwrActionDraft != "Sleep", "Red");
            StyleSegmentBtn(_btnPwrRestart,  _pwrActionDraft == "Restart", "Amber");
            if (_btnPwrSleep != null) StyleSegmentBtn(_btnPwrSleep, _pwrActionDraft == "Sleep", "Blue");
            for (int i = 0; i < _pwrWarnValues.Length; i++)
            {
                if (_btnPwrWarns[i] != null) StyleSegmentBtn(_btnPwrWarns[i], _pwrWarnSecsDraft == _pwrWarnValues[i], "Blue");
            }
            if (_txtPwrMsg != null)
            {
                bool allowMsg = _pwrWarnSecsDraft > 0 && !IsClientRoleActive();
                _txtPwrMsg.IsEnabled = allowMsg;
                _txtPwrMsg.Opacity = _pwrWarnSecsDraft > 0 ? 1.0 : 0.45;
            }
            if (_pnlPwrControls != null && !IsClientRoleActive())
            {
                _pnlPwrControls.Opacity = _pwrEnabledDraft ? 1.0 : 0.65;
            }
            ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint);
        }

        private static bool ValidateLocalWakeTimeInputUi(TextBox txtTime, TextBlock hintTb)
        {
            if (txtTime == null) return false;
            int mins;
            bool ok = UsbEngine.TryParseHmMinutes((txtTime.Text ?? "").Trim(), out mins);
            txtTime.BorderBrush = ok ? UiTheme.BorderCard : UiTheme.RedBd;
            if (hintTb != null)
            {
                hintTb.Text = ok ? "Format 24 jam (HH:mm) · gunakan aksi Tidur (Sleep) di atas" : "Format jam harus HH:mm (contoh 07:25)";
                hintTb.Foreground = ok ? UiTheme.TextDim : UiTheme.AmberFg;
            }
            return ok;
        }

        private void RefreshLocalWakeScheduleDraftControls()
        {
            if (_btnLocalWakeOff == null) return;
            StyleSegmentBtn(_btnLocalWakeOff, !_localWakeEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnLocalWakeOn,   _localWakeEnabledDraft, "Blue");
            for (int d = 0; d < 7; d++)
            {
                if (_btnLocalWakeDays[d] == null) continue;
                bool sel = _localWakeDaySelected[d];
                _btnLocalWakeDays[d].Background = sel ? UiTheme.BgNeutralOn : UiTheme.BgCardAlt;
                _btnLocalWakeDays[d].BorderBrush = sel ? UiTheme.BorderStrong : UiTheme.BorderSubtle;
                _btnLocalWakeDays[d].Foreground = sel ? UiTheme.TextWhite : UiTheme.TextDim;
            }
            if (_pnlLocalWakeControls != null && !IsClientRoleActive())
            {
                _pnlLocalWakeControls.Opacity = _localWakeEnabledDraft ? 1.0 : 0.65;
            }
            ValidateLocalWakeTimeInputUi(_txtLocalWakeTime, _txtLocalWakeTimeHint);
        }

        private void RefreshIdleLockDraftControls()
        {
            if (_btnIdleOff == null) return;
            StyleSegmentBtn(_btnIdleOff, !_idleEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnIdleOn,   _idleEnabledDraft, "Blue");

            for (int i = 0; i < _idleMinValues.Length; i++)
            {
                if (_btnIdleMins[i] != null)
                {
                    StyleSegmentBtn(_btnIdleMins[i], _idleMinutesDraft == _idleMinValues[i], "Blue");
                }
            }
            StyleSegmentBtn(_btnIdleFull, _idleTargetModeDraft == "Full",     "Red");
            StyleSegmentBtn(_btnIdleSafe, _idleTargetModeDraft == "Safe",     "Blue");
            StyleSegmentBtn(_btnIdleRo,   _idleTargetModeDraft == "ReadOnly", "Amber");
            if (_pnlIdleControls != null && !IsClientRoleActive())
            {
                _pnlIdleControls.Opacity = _idleEnabledDraft ? 1.0 : 0.65;
            }
        }

        private static UIElement MakeUniformElementRow(string label, string hint, FrameworkElement rightElement)
        {
            Grid row = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(242) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            StackPanel left = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            left.Children.Add(new TextBlock { Text = label, Foreground = UiTheme.TextBody, FontSize = 12.5, FontWeight = FontWeights.SemiBold });
            left.Children.Add(new TextBlock { Text = hint, Foreground = UiTheme.TextDim, FontSize = 11 });
            Grid.SetColumn(left, 0);
            row.Children.Add(left);

            rightElement.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(rightElement, 2);
            row.Children.Add(rightElement);

            return row;
        }


        private void RefreshScheduleDraftControls()
        {
            if (_btnSchedOff == null) return;
            StyleSegmentBtn(_btnSchedOff, !_schedEnabledDraft, "Neutral");
            StyleSegmentBtn(_btnSchedOn,   _schedEnabledDraft, "Blue");

            for (int d = 0; d < 7; d++)
            {
                Button b = _btnSchedDays[d];
                if (b == null) continue;
                bool sel = _schedDaySelected[d];
                b.Background = sel ? UiTheme.BgNeutralOn : UiTheme.BgCardAlt;
                b.BorderBrush = sel ? UiTheme.BorderStrong : UiTheme.BorderSubtle;
                b.Foreground = sel ? UiTheme.TextWhite : UiTheme.TextDim;
            }

            StyleSegmentBtn(_btnInOpen, _schedInModeDraft == "Open",     "Green");
            StyleSegmentBtn(_btnInSafe, _schedInModeDraft == "Safe",     "Blue");
            StyleSegmentBtn(_btnInRo,   _schedInModeDraft == "ReadOnly", "Amber");
            StyleSegmentBtn(_btnInFull, _schedInModeDraft == "Full",     "Red");

            StyleSegmentBtn(_btnOutFull, _schedOutModeDraft == "Full",     "Red");
            StyleSegmentBtn(_btnOutSafe, _schedOutModeDraft == "Safe",     "Blue");
            StyleSegmentBtn(_btnOutRo,   _schedOutModeDraft == "ReadOnly", "Amber");
            StyleSegmentBtn(_btnOutOpen, _schedOutModeDraft == "Open",     "Green");
            if (_pnlSchedFields != null && !IsClientRoleActive())
            {
                _pnlSchedFields.Opacity = _schedEnabledDraft ? 1.0 : 0.65;
            }
            ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft);
        }

        // ====================================================================
        // TAB 3: KUNCI SISTEM (2 SUB-TAB BERSIH: PROTEKSI | ALAT WINDOWS)
        // ====================================================================

        private static Border WrapTitledRowCard(string iconData, Brush iconBrush, string title, string subtitle, UIElement[] rows)
        {
            Border card = UiTheme.MakeCard(new Thickness(0), new Thickness(0));
            StackPanel outer = new StackPanel();

            Border hdrBorder = new Border
            {
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(20, 11, 20, 11)
            };
            DockPanel hdr = new DockPanel();
            Border chip = UiIcons.MakeSubtleChip(iconData, 32, 15.5, iconBrush);
            chip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(chip, Dock.Left);
            hdr.Children.Add(chip);

            StackPanel titleCol = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            titleCol.Children.Add(new TextBlock { Text = title, Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold });
            titleCol.Children.Add(new TextBlock { Text = subtitle, Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0) });
            hdr.Children.Add(titleCol);
            hdrBorder.Child = hdr;
            outer.Children.Add(hdrBorder);

            StackPanel bodyStack = new StackPanel { Margin = new Thickness(5, 2, 5, 2) };
            for (int i = 0; i < rows.Length; i++)
            {
                if (i > 0)
                {
                    bodyStack.Children.Add(new Border
                    {
                        Height = 1,
                        Background = UiTheme.BorderSubtle,
                        Margin = new Thickness(15, 0, 15, 0)
                    });
                }
                bodyStack.Children.Add(rows[i]);
            }
            outer.Children.Add(bodyStack);
            card.Child = outer;
            return card;
        }

        private UIElement BuildSystemLockAndGuardPage()
        {
            StackPanel main = new StackPanel();
            ScrollViewer sv = MakeAdaptivePageScrollViewer(main, new Thickness(24, 14, 24, 16), 740, Visibility.Visible);
            main.Children.Add(MakeManagedByServerBanner("Mode Klien · Pengaturan Sistem dikelola dari PC Server."));

            // Clean Single-Row Sub-Tab Bar
            _btnSysSubGuard = UiTheme.MakeSegmentBtn("Proteksi & Aplikasi", 148);
            _btnSysSubGuard.Click += delegate { SwitchSysSubView(0); };
            _btnSysSubTools = UiTheme.MakeSegmentBtn("Kunci Alat Windows", 148);
            _btnSysSubTools.Click += delegate { SwitchSysSubView(1); };
            Border sysSeg = UiTheme.WrapSegmentedGroup(_btnSysSubGuard, _btnSysSubTools);
            sysSeg.HorizontalAlignment = HorizontalAlignment.Left;
            sysSeg.Margin = new Thickness(0, 0, 0, 12);
            main.Children.Add(sysSeg);

            // Sub-view 0: Pemasangan Sistem (Card 1) + Layanan & Perisai Aktif (Card 2)
            StackPanel guardPanel = new StackPanel();
            guardPanel.Children.Add(MakeSystemInstallCard());

            UIElement rowGuard = MakeBinaryGroupRow(
                UiIcons.ShieldCheck,
                "Layanan Latar Belakang",
                "Aktif 24/7 sebelum login via Windows Service, auto-restart saat dihentikan",
                "Mati", "Aktif",
                out _btnGuardOff, out _btnGuardOn,
                delegate
                {
                    if (IsClientRoleActive()) return;
                    RunAsync("Mematikan Layanan Sistem...", delegate { _engine.SetGuardTaskEnabled(false); }, "Layanan Sistem dimatikan");
                },
                delegate
                {
                    if (IsClientRoleActive()) return;
                    RunAsync("Mengaktifkan Layanan Sistem...", delegate { if (!_engine.SetGuardTaskEnabled(true)) throw new InvalidOperationException("Gagal mendaftarkan Windows Service."); }, "Layanan Sistem aktif (berjalan sebelum login)");
                }
            );
            _clientReadOnlyTargets.Add(rowGuard);

            UIElement rowTray = MakeBinaryGroupRow(
                UiIcons.Activity,
                "Tutup ke System Tray",
                "Sembunyikan ke tray saat tombol X diklik",
                "Mati", "Aktif",
                out _btnTrayOff, out _btnTrayOn,
                delegate
                {
                    if (IsClientRoleActive()) return;
                    RunAsync("Menyimpan...", delegate { _engine.SetMinimizeToTray(false); }, "Tutup ke Tray dimatikan");
                },
                delegate
                {
                    if (IsClientRoleActive()) return;
                    RunAsync("Menyimpan...", delegate { _engine.SetMinimizeToTray(true); }, "Tutup ke Tray aktif");
                }
            );
            _clientReadOnlyTargets.Add(rowTray);

            UIElement rowMalware = MakeBinaryGroupRow(
                UiIcons.Shield,
                "Perisai Virus Flashdisk",
                "Matikan AutoRun dan karantina autorun.inf serta shortcut (.lnk)",
                "Mati", "Aktif",
                out _btnMalwareOff, out _btnMalwareOn,
                delegate
                {
                    if (IsClientRoleActive()) return;
                    RunAsync("Mematikan perisai...", delegate
                    {
                        _engine.SetMalwareShieldEnabled(false);
                        if (_fileAuditor != null) _fileAuditor.SyncMountedUsbDrives();
                    }, "Perisai virus flashdisk dimatikan");
                },
                delegate
                {
                    if (IsClientRoleActive()) return;
                    RunAsync("Mengaktifkan perisai...", delegate
                    {
                        _engine.SetMalwareShieldEnabled(true);
                        if (_fileAuditor != null) _fileAuditor.SyncMountedUsbDrives();
                    }, "Perisai virus flashdisk aktif");
                }
            );
            _clientReadOnlyTargets.Add(rowMalware);

            UIElement rowBadUsb = MakeBinaryGroupRow(
                UiIcons.Zap,
                "Proteksi Anti-BadUSB",
                "Blokir injeksi perintah/shortcut BadUSB (aman untuk scanner barcode & QR)", 
                "Mati", "Aktif",
                out _btnBadUsbOff, out _btnBadUsbOn,
                delegate
                {
                    if (IsClientRoleActive()) return;
                    RunAsync("Mematikan Anti-BadUSB...", delegate { _engine.SetAntiBadUsbEnabled(false); }, "Anti-BadUSB dimatikan");
                },
                delegate
                {
                    if (IsClientRoleActive()) return;
                    RunAsync("Mengaktifkan Anti-BadUSB...", delegate { _engine.SetAntiBadUsbEnabled(true); }, "Anti-BadUSB aktif");
                }
            );
            _clientReadOnlyTargets.Add(rowBadUsb);

            UIElement rowUnplug = MakeAntiUnplugGroupRow();
            _clientReadOnlyTargets.Add(rowUnplug);

            guardPanel.Children.Add(WrapTitledRowCard(
                UiIcons.Shield,
                UiTheme.TextBody,
                "Layanan & Perisai Aktif",
                "Atur layanan latar belakang dan proteksi perangkat USB pada PC ini.",
                new UIElement[] { rowGuard, rowTray, rowMalware, rowBadUsb, rowUnplug }
            ));
            _viewSysGuard = guardPanel;
            main.Children.Add(_viewSysGuard);

            // Sub-view 1: Kunci Alat Windows
            StackPanel toolsPanel = new StackPanel { Visibility = Visibility.Collapsed };
            UIElement[] sysRows = new UIElement[]
            {
                MakeBinaryGroupRow(
                    UiIcons.Key,
                    "Registry Editor (regedit)",
                    "Cegah ubah kebijakan USB lewat Regedit",
                    "Buka", "Kunci",
                    out _btnSysRegOpen, out _btnSysRegLock,
                    delegate { ToggleSysLockFlag("reg", false); },
                    delegate { ToggleSysLockFlag("reg", true); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Sliders,
                    "Device Manager (devmgmt.msc)",
                    "Cegah aktifkan ulang perangkat USB",
                    "Buka", "Kunci",
                    out _btnSysDevOpen, out _btnSysDevLock,
                    delegate { ToggleSysLockFlag("dev", false); },
                    delegate { ToggleSysLockFlag("dev", true); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Cpu,
                    "Task Manager (taskmgr)",
                    "Cegah hentikan proses penjaga",
                    "Buka", "Kunci",
                    out _btnSysTaskOpen, out _btnSysTaskLock,
                    delegate { ToggleSysLockFlag("task", false); },
                    delegate { ToggleSysLockFlag("task", true); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.Terminal,
                    "CMD & PowerShell",
                    "Blokir terminal dan eksekusi script",
                    "Buka", "Kunci",
                    out _btnSysTermOpen, out _btnSysTermLock,
                    delegate { ToggleSysLockFlag("term", false); },
                    delegate { ToggleSysLockFlag("term", true); }
                ),
                MakeBinaryGroupRow(
                    UiIcons.HardDrive,
                    "DiskPart",
                    "Cegah lepas mode Baca Saja lewat DiskPart",
                    "Buka", "Kunci",
                    out _btnSysDpOpen, out _btnSysDpLock,
                    delegate { ToggleSysLockFlag("dp", false); },
                    delegate { ToggleSysLockFlag("dp", true); }
                )
            };
            Border toolsCard = WrapTitledRowCard(
                UiIcons.Cpu,
                UiTheme.TextBody,
                "Kunci Alat Windows",
                "Batasi akses alat sistem Windows agar pengaturan USB tidak bisa diubah.",
                sysRows
            );
            _clientReadOnlyTargets.Add(toolsCard);
            toolsPanel.Children.Add(toolsCard);
            _viewSysTools = toolsPanel;
            main.Children.Add(_viewSysTools);

            SwitchSysSubView(0);

            sv.Content = main;
            return sv;
        }

        private void SwitchSysSubView(int subIndex)
        {
            if (_btnSysSubGuard != null && _btnSysSubTools != null)
            {
                StyleSegmentBtn(_btnSysSubGuard, subIndex == 0, "Blue");
                StyleSegmentBtn(_btnSysSubTools, subIndex == 1, "Blue");
            }
            if (_viewSysGuard != null) _viewSysGuard.Visibility = (subIndex == 0) ? Visibility.Visible : Visibility.Collapsed;
            if (_viewSysTools != null) _viewSysTools.Visibility = (subIndex == 1) ? Visibility.Visible : Visibility.Collapsed;
        }

        private UIElement MakeSystemInstallCard()
        {
            Border card = UiTheme.MakeCard(new Thickness(0, 0, 0, 12), new Thickness(20, 12, 20, 12));
            DockPanel dock = new DockPanel();

            Border chip = UiIcons.MakeSubtleChip(UiIcons.HardDrive, 32, 15.5, UiTheme.TextBody);
            chip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(chip, Dock.Left);
            dock.Children.Add(chip);

            StackPanel rightBar = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(rightBar, Dock.Right);

            _pillSysInstall = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderCard,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Height = 30,
                Padding = new Thickness(11, 0, 11, 0),
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            _txtSysInstallPill = new TextBlock { Text = "Mode Portabel", Foreground = UiTheme.TextMuted, FontSize = 11.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            _pillSysInstall.Child = _txtSysInstallPill;
            rightBar.Children.Add(_pillSysInstall);

            _btnSysUninstall = UiTheme.MakeDangerButton("Copot", new Thickness(14, 0, 14, 0));
            _btnSysUninstall.Height = 30;
            _btnSysUninstall.FontSize = 12;
            _btnSysUninstall.Margin = new Thickness(0, 0, 8, 0);
            _btnSysUninstall.Visibility = Visibility.Collapsed;
            _btnSysUninstall.Click += OnUninstallSystemClick;
            rightBar.Children.Add(_btnSysUninstall);

            _btnSysInstall = UiTheme.MakePrimaryButton("Pasang ke Sistem", new Thickness(15, 0, 15, 0));
            _btnSysInstall.Height = 30;
            _btnSysInstall.FontSize = 12;
            _btnSysInstall.Click += OnInstallSystemClick;
            rightBar.Children.Add(_btnSysInstall);

            dock.Children.Add(rightBar);

            StackPanel left = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            left.Children.Add(new TextBlock { Text = "Pemasangan Sistem & Anti-Hapus", Foreground = UiTheme.TextWhite, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
            left.Children.Add(new TextBlock { Text = "Pasang ke Program Files sebagai Windows Service dengan proteksi ACL & PIN.", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 1, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            dock.Children.Add(left);

            card.Child = dock;
            return card;
        }

        private UIElement MakeAntiUnplugGroupRow()
        {
            Border row = new Border { Padding = new Thickness(15, 7.5, 15, 7.5), Background = Brushes.Transparent };
            DockPanel dock = new DockPanel();

            Border chip = UiIcons.MakeSubtleChip(UiIcons.Alert, 31, 15, UiTheme.AmberFg);
            chip.Margin = new Thickness(0, 0, 12, 0);
            DockPanel.SetDock(chip, Dock.Left);
            dock.Children.Add(chip);

            StackPanel rightBar = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(rightBar, Dock.Right);

            _pillUnplugCount = new Border
            {
                Background = UiTheme.BgCardAlt,
                BorderBrush = UiTheme.BorderCard,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(8, 2.5, 8, 2.5),
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            _txtUnplugPill = new TextBlock { Text = "0 alat", Foreground = UiTheme.GreenFg, FontSize = 11, FontWeight = FontWeights.SemiBold };
            _pillUnplugCount.Child = _txtUnplugPill;
            rightBar.Children.Add(_pillUnplugCount);

            _btnUnplugOff = UiTheme.MakeSegmentBtn("Mati", 62);
            _btnUnplugOff.Click += delegate
            {
                if (IsClientRoleActive()) return;
                RunAsync("Mematikan alarm periferal...", delegate { _engine.SetAntiUnplugEnabled(false); }, "Alarm Anti-Cabut dimatikan");
            };
            _btnUnplugOn = UiTheme.MakeSegmentBtn("Aktif", 62);
            _btnUnplugOn.Click += delegate
            {
                if (IsClientRoleActive()) return;
                int cnt = 0;
                RunAsyncWithCallback(
                    "Merekam mouse/keyboard...",
                    delegate { cnt = _engine.SetAntiUnplugEnabled(true); },
                    "",
                    delegate
                    {
                        ShowTransientNotice(string.Format("Anti-Cabut aktif ({0} alat dipantau)", cnt), UiTheme.GreenFg, true);
                    });
            };
            Border seg = UiTheme.WrapSegmentedGroup(_btnUnplugOff, _btnUnplugOn);
            rightBar.Children.Add(seg);
            dock.Children.Add(rightBar);

            StackPanel left = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
            left.Children.Add(new TextBlock { Text = "Alarm Anti-Cabut Periferal", Foreground = UiTheme.TextWhite, FontSize = 13, FontWeight = FontWeights.SemiBold });
            left.Children.Add(new TextBlock { Text = "Bunyikan alarm & kunci ke Mode Ketat jika mouse atau keyboard dicabut", Foreground = UiTheme.TextMuted, FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis });
            dock.Children.Add(left);

            row.Child = dock;
            return row;
        }

        private void ToggleSysLockFlag(string which, bool val)
        {
            if (IsClientRoleActive()) return;
            bool r = _currentState != null && _currentState.LockRegedit;
            bool d = _currentState != null && _currentState.LockDeviceManager;
            bool t = _currentState != null && _currentState.LockTaskManager;
            bool m = _currentState != null && _currentState.LockTerminal;
            bool p = _currentState != null && _currentState.LockDiskPart;
            if (which == "reg") r = val;
            else if (which == "dev") d = val;
            else if (which == "task") t = val;
            else if (which == "term") m = val;
            else if (which == "dp") p = val;

            RunAsync(
                "Memperbarui Pengaturan Sistem...",
                delegate { _engine.SetSystemLockOptions(r, d, t, m, p); },
                "Pengaturan Sistem diperbarui");
        }

    }
}
