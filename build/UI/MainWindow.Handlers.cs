// UI/MainWindow.Handlers.cs - UI Button, Toggle, Dialog & Action Event Handlers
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
        // BUTTON HANDLERS
        // ====================================================================


        private void OnLocalMkSwitchOffClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            if (_globalMkActivatingDraft)
            {
                _globalMkActivatingDraft = false;
                if (_currentState != null) BindDashboardState(_currentState);
                return;
            }
            if (_currentState == null || !_currentState.MasterKeyEnabled) return;
            RunAsync("Mematikan Kunci Admin...", delegate { _engine.SetMasterKeyEnabled(false); }, "Perangkat Kunci Admin dimatikan");
        }

        private void OnLocalMkSwitchOnClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            if (_currentState != null && _currentState.MasterKeyEnabled) return;
            List<MasterKeyItem> regMks = GetEffectiveLocalMasterKeys(_currentState);
            if (regMks.Count == 0)
            {
                _globalMkActivatingDraft = true;
                if (_currentState != null) BindDashboardState(_currentState);
                ShowTransientNotice("Klik kanan perangkat USB di bawah lalu pilih Jadikan Kunci Admin", UiTheme.AmberFg, true);
                return;
            }
            RunAsync("Mengaktifkan Kunci Admin...", delegate { _engine.SetMasterKeyEnabled(true); }, "Perangkat Kunci Admin diaktifkan");
        }

        private void RegisterLocalMasterKeyItem(ConnectedUsbItem sel)
        {
            if (IsClientRoleActive() || sel == null) return;
            string instId = sel.InstanceId;
            string nm = sel.Name;
            RunAsync("Menambahkan Kunci Admin...", delegate { _engine.RegisterMasterKey(instId); }, "Kunci Admin ditambahkan: " + nm);
        }

        private void RemoveLocalMasterKeyItem(string dispName, string instId, string hwId, string serial)
        {
            if (IsClientRoleActive()) return;
            string nm = string.IsNullOrEmpty(dispName) ? "perangkat ini" : dispName;
            if (!ModernDialog.Confirm(this, "Hapus Kunci Admin", string.Format("Hapus '{0}' dari daftar Kunci Admin?", nm)))
            {
                return;
            }
            RunAsync("Menghapus Kunci Admin...", delegate { _engine.RemoveMasterKey(instId, hwId, serial); }, "Kunci Admin dihapus: " + nm);
        }

        private static bool ValidateScheduleTimeInputsUi(TextBox txtStart, TextBox txtEnd, TextBlock hintTb, bool enabled)
        {
            if (txtStart == null || txtEnd == null) return false;
            string stHm = (txtStart.Text ?? "").Trim();
            string enHm = (txtEnd.Text ?? "").Trim();
            int sMin, eMin;
            bool sOk = UsbEngine.TryParseHmMinutes(stHm, out sMin);
            bool eOk = UsbEngine.TryParseHmMinutes(enHm, out eMin);
            if (!sOk || !eOk)
            {
                txtStart.BorderBrush = sOk ? UiTheme.BorderCard : UiTheme.RedBd;
                txtEnd.BorderBrush = eOk ? UiTheme.BorderCard : UiTheme.RedBd;
                if (hintTb != null)
                {
                    hintTb.Text = "Format jam harus HH:mm (contoh 08:00)";
                    hintTb.Foreground = UiTheme.AmberFg;
                }
                return false;
            }
            if (enabled && sMin == eMin)
            {
                txtStart.BorderBrush = UiTheme.AmberBd;
                txtEnd.BorderBrush = UiTheme.AmberBd;
                if (hintTb != null)
                {
                    hintTb.Text = "Jam mulai dan selesai tidak boleh sama";
                    hintTb.Foreground = UiTheme.AmberFg;
                }
                return false;
            }
            txtStart.BorderBrush = UiTheme.BorderCard;
            txtEnd.BorderBrush = UiTheme.BorderCard;
            if (hintTb != null)
            {
                hintTb.Text = "Format 24 jam (HH:mm)";
                hintTb.Foreground = UiTheme.TextDim;
            }
            return true;
        }

        private static bool ValidateSingleTimeInputUi(TextBox txtTime, TextBlock hintTb)
        {
            if (txtTime == null) return false;
            int mins;
            bool ok = UsbEngine.TryParseHmMinutes((txtTime.Text ?? "").Trim(), out mins);
            txtTime.BorderBrush = ok ? UiTheme.BorderCard : UiTheme.RedBd;
            if (hintTb != null)
            {
                hintTb.Text = ok ? "Format 24 jam (HH:mm)" : "Format jam harus HH:mm (contoh 17:30)";
                hintTb.Foreground = ok ? UiTheme.TextDim : UiTheme.AmberFg;
            }
            return ok;
        }

        private void FlashSavedBadge(TextBlock badge)
        {
            if (_isClosingOrDisposed || badge == null) return;
            badge.Visibility = Visibility.Visible;
            DispatcherTimer prev = badge.Tag as DispatcherTimer;
            if (prev != null)
            {
                prev.Stop();
                _flashBadgeTimers.Remove(prev);
            }
            DispatcherTimer t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(2200) };
            t.Tick += delegate
            {
                t.Stop();
                _flashBadgeTimers.Remove(t);
                if (!_isClosingOrDisposed) badge.Visibility = Visibility.Collapsed;
            };
            badge.Tag = t;
            _flashBadgeTimers.Add(t);
            t.Start();
        }

        private void QueueAutoSaveSchedule(int delayMs)
        {
            Interlocked.Increment(ref _schedSaveGen);
            if (_schedSaveTimer == null)
            {
                _schedSaveTimer = new DispatcherTimer();
                _schedSaveTimer.Tick += delegate
                {
                    _schedSaveTimer.Stop();
                    CommitAutoSaveSchedule();
                };
            }
            _schedSaveTimer.Stop();
            _schedSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _schedSaveTimer.Start();
        }

        private void CommitAutoSaveSchedule()
        {
            if (_schedSaveTimer != null) _schedSaveTimer.Stop();
            if (IsClientRoleActive()) return;
            if (!ValidateScheduleTimeInputsUi(_txtSchedStart, _txtSchedEnd, _txtSchedTimeHint, _schedEnabledDraft))
            {
                return;
            }
            bool enabled = _schedEnabledDraft;
            List<string> days = new List<string>();
            for (int d = 0; d < 7; d++)
            {
                if (_schedDaySelected[d]) days.Add((d + 1).ToString());
            }
            if (enabled && days.Count == 0)
            {
                ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                return;
            }
            string daysCsv = string.Join(",", days.ToArray());
            string stHm = (_txtSchedStart.Text ?? "").Trim();
            string enHm = (_txtSchedEnd.Text ?? "").Trim();
            string inMode = _schedInModeDraft;
            string outMode = _schedOutModeDraft;
            int gen = Interlocked.Increment(ref _schedSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _schedSaveGen)) return;
                    try
                    {
                        _engine.SaveScheduleConfig(enabled, daysCsv, stHm, enHm, inMode, outMode);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _schedSaveGen)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan jadwal", UiTheme.RedFg, true);
                        return;
                    }
                    _schedDirtyByUser = false;
                    if (fresh != null && !_isBusy && !_txtSchedStart.IsKeyboardFocused && !_txtSchedEnd.IsKeyboardFocused)
                    {
                        BindDashboardState(fresh);
                    }
                    else if (fresh != null)
                    {
                        _currentState = fresh;
                    }
                    FlashSavedBadge(_txtSchedSavedBadge);
                    ShowTransientNotice(enabled ? "Jadwal otomatis aktif" : "Jadwal otomatis disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void QueueAutoSaveIdleLock(int delayMs)
        {
            Interlocked.Increment(ref _idleSaveGen);
            if (_idleSaveTimer == null)
            {
                _idleSaveTimer = new DispatcherTimer();
                _idleSaveTimer.Tick += delegate
                {
                    _idleSaveTimer.Stop();
                    CommitAutoSaveIdleLock();
                };
            }
            _idleSaveTimer.Stop();
            _idleSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _idleSaveTimer.Start();
        }

        private void CommitAutoSaveIdleLock()
        {
            if (_idleSaveTimer != null) _idleSaveTimer.Stop();
            if (IsClientRoleActive()) return;
            bool enabled = _idleEnabledDraft;
            int mins = _idleMinutesDraft;
            string mode = _idleTargetModeDraft;
            int gen = Interlocked.Increment(ref _idleSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _idleSaveGen)) return;
                    try
                    {
                        _engine.SaveIdleLockConfig(enabled, mins, mode);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _idleSaveGen)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan kunci otomatis", UiTheme.RedFg, true);
                        return;
                    }
                    _idleDirtyByUser = false;
                    if (fresh != null && !_isBusy) BindDashboardState(fresh);
                    else if (fresh != null) _currentState = fresh;
                    FlashSavedBadge(_txtIdleSavedBadge);
                    ShowTransientNotice(enabled ? "Kunci otomatis aktif" : "Kunci otomatis disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void QueueAutoSavePowerSchedule(int delayMs)
        {
            Interlocked.Increment(ref _pwrSaveGen);
            if (_pwrSaveTimer == null)
            {
                _pwrSaveTimer = new DispatcherTimer();
                _pwrSaveTimer.Tick += delegate
                {
                    _pwrSaveTimer.Stop();
                    CommitAutoSavePowerSchedule();
                };
            }
            _pwrSaveTimer.Stop();
            _pwrSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _pwrSaveTimer.Start();
        }

        private void CommitAutoSavePowerSchedule()
        {
            if (_pwrSaveTimer != null) _pwrSaveTimer.Stop();
            if (IsClientRoleActive()) return;
            if (!ValidateSingleTimeInputUi(_txtPwrTime, _txtPwrTimeHint)) return;
            bool enabled = _pwrEnabledDraft;
            List<string> days = new List<string>();
            for (int d = 0; d < 7; d++) { if (_pwrDaySelected[d]) days.Add((d + 1).ToString()); }
            if (enabled && days.Count == 0)
            {
                ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                return;
            }
            string daysCsv = string.Join(",", days.ToArray());
            string timeHm = (_txtPwrTime.Text ?? "").Trim();
            string act = _pwrActionDraft;
            int warn = _pwrWarnSecsDraft;
            string pwrMsg = _txtPwrMsg != null ? (_txtPwrMsg.Text ?? "").Trim() : string.Empty;
            int gen = Interlocked.Increment(ref _pwrSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _pwrSaveGen)) return;
                    try
                    {
                        _engine.SavePowerScheduleConfig(enabled, act, daysCsv, timeHm, warn, pwrMsg);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _pwrSaveGen)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan jadwal daya", UiTheme.RedFg, true);
                        return;
                    }
                    _pwrDirtyByUser = false;
                    if (fresh != null && !_isBusy && !_txtPwrTime.IsKeyboardFocused && (_txtPwrMsg == null || !_txtPwrMsg.IsKeyboardFocused)) BindDashboardState(fresh);
                    else if (fresh != null) _currentState = fresh;
                    FlashSavedBadge(_txtPwrSavedBadge);
                    ShowTransientNotice(enabled ? "Jadwal daya aktif" : "Jadwal daya disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void QueueAutoSaveMsgSchedule(int delayMs)
        {
            Interlocked.Increment(ref _msgSaveGen);
            if (_msgSaveTimer == null)
            {
                _msgSaveTimer = new DispatcherTimer();
                _msgSaveTimer.Tick += delegate
                {
                    _msgSaveTimer.Stop();
                    CommitAutoSaveMsgSchedule();
                };
            }
            _msgSaveTimer.Stop();
            _msgSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _msgSaveTimer.Start();
        }

        private void CommitAutoSaveMsgSchedule()
        {
            if (_msgSaveTimer != null) _msgSaveTimer.Stop();
            if (IsClientRoleActive()) return;
            if (!ValidateMultiTimeInputUi(_txtMsgTime, _txtMsgTimeHint)) return;
            bool enabled = _msgEnabledDraft;
            List<string> days = new List<string>();
            for (int d = 0; d < 7; d++) { if (_msgDaySelected[d]) days.Add((d + 1).ToString()); }
            if (enabled && days.Count == 0)
            {
                ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                return;
            }
            string mText = _txtMsgText != null ? (_txtMsgText.Text ?? "").Trim() : string.Empty;
            if (enabled && mText.Length == 0)
            {
                ShowTransientNotice("Isi pesan layar wajib diisi", UiTheme.AmberFg, true);
                return;
            }
            string daysCsv = string.Join(",", days.ToArray());
            string timeCsv = (_txtMsgTime.Text ?? "").Trim();
            int gen = Interlocked.Increment(ref _msgSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _msgSaveGen)) return;
                    try
                    {
                        _engine.SaveMsgScheduleConfig(enabled, daysCsv, timeCsv, mText);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _msgSaveGen)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan jadwal pesan layar", UiTheme.RedFg, true);
                        return;
                    }
                    _msgDirtyByUser = false;
                    if (fresh != null && !_isBusy && !_txtMsgTime.IsKeyboardFocused && (_txtMsgText == null || !_txtMsgText.IsKeyboardFocused)) BindDashboardState(fresh);
                    else if (fresh != null) _currentState = fresh;
                    FlashSavedBadge(_txtMsgSavedBadge);
                    ShowTransientNotice(enabled ? "Jadwal pesan layar aktif" : "Jadwal pesan layar disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void QueueAutoSaveLocalWakeSchedule(int delayMs)
        {
            Interlocked.Increment(ref _localWakeSaveGen);
            if (_localWakeSaveTimer == null)
            {
                _localWakeSaveTimer = new DispatcherTimer();
                _localWakeSaveTimer.Tick += delegate
                {
                    _localWakeSaveTimer.Stop();
                    CommitAutoSaveLocalWakeSchedule();
                };
            }
            _localWakeSaveTimer.Stop();
            _localWakeSaveTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
            _localWakeSaveTimer.Start();
        }

        private void CommitAutoSaveLocalWakeSchedule()
        {
            if (_localWakeSaveTimer != null) _localWakeSaveTimer.Stop();
            if (IsClientRoleActive()) return;
            if (!ValidateLocalWakeTimeInputUi(_txtLocalWakeTime, _txtLocalWakeTimeHint)) return;
            bool enabled = _localWakeEnabledDraft;
            List<string> days = new List<string>();
            for (int d = 0; d < 7; d++) { if (_localWakeDaySelected[d]) days.Add((d + 1).ToString()); }
            if (enabled && days.Count == 0)
            {
                ShowTransientNotice("Minimal 1 hari aktif harus dipilih", UiTheme.AmberFg, true);
                return;
            }
            string daysCsv = string.Join(",", days.ToArray());
            string timeHm = (_txtLocalWakeTime.Text ?? "").Trim();
            int gen = Interlocked.Increment(ref _localWakeSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                Exception err = null;
                DashboardState fresh = null;
                lock (_autoSaveBgLock)
                {
                    if (gen != Thread.VolatileRead(ref _localWakeSaveGen)) return;
                    try
                    {
                        _engine.SaveLocalWakeScheduleConfig(enabled, daysCsv, timeHm);
                        fresh = _engine.GetDashboardData();
                    }
                    catch (Exception ex) { err = ex; }
                }
                if (_isClosingOrDisposed) return;
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (_isClosingOrDisposed || gen != Thread.VolatileRead(ref _localWakeSaveGen)) return;
                    if (err != null)
                    {
                        ShowTransientNotice("Gagal menyimpan jadwal bangun otomatis", UiTheme.RedFg, true);
                        return;
                    }
                    _localWakeDirtyByUser = false;
                    if (fresh != null && !_isBusy && !_txtLocalWakeTime.IsKeyboardFocused) BindDashboardState(fresh);
                    else if (fresh != null) _currentState = fresh;
                    FlashSavedBadge(_txtLocalWakeSavedBadge);
                    ShowTransientNotice(enabled ? "Jadwal bangun otomatis (Wake Timer) aktif" : "Jadwal bangun otomatis disimpan", UiTheme.TextMuted, true);
                }));
            });
        }

        private void OnClientAutoUpdateReady(string stagedExePath, string targetVersion)
        {
            if (_isSelfTest || string.IsNullOrEmpty(stagedExePath))
            {
                _engine.ReleaseSelfUpdateBusyFlag();
                return;
            }
            if (_isClosingOrDisposed)
            {
                try { _engine.ReleaseSelfUpdateBusyFlag(); } catch { }
                return;
            }
            Dispatcher.BeginInvoke(new Action(delegate
            {
                try
                {
                    if (_isClosingOrDisposed)
                    {
                        _engine.ReleaseSelfUpdateBusyFlag();
                        return;
                    }
                    if (!File.Exists(stagedExePath))
                    {
                        _engine.ReportGuiSelfUpdateFailure(stagedExePath);
                        return;
                    }
                    if (_isBusy || _isPinDialogOpen)
                    {
                        if (_autoUpdateRetryTimer != null) _autoUpdateRetryTimer.Stop();
                        _autoUpdateRetryTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
                        _autoUpdateRetryTimer.Tick += delegate
                        {
                            if (_autoUpdateRetryTimer != null) _autoUpdateRetryTimer.Stop();
                            if (!_isClosingOrDisposed) OnClientAutoUpdateReady(stagedExePath, targetVersion);
                        };
                        _autoUpdateRetryTimer.Start();
                        return;
                    }
                    if (Interlocked.CompareExchange(ref _autoUpdateLaunching, 1, 0) != 0) return;
                    // V14-M14: Hold _isBusy + IsEnabled=false while auto-update helper launches so no concurrent RunAsync can overlap shutdown!
                    _isBusy = true;
                    IsEnabled = false;
                    ShowTransientNotice("Memperbarui otomatis ke " + targetVersion + " dari Server LAN...", UiTheme.GreenFg, false);
                    bool uiVisibleSafe = (IsVisible && WindowState != WindowState.Minimized && !_securityLocked && !_securityHidePending);
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        bool launched = false;
                        string err = null;
                        try
                        {
                            int relaunchMode = (uiVisibleSafe && !_engine.IsAgentWithoutPin()) ? 1 : 2;
                            launched = UsbEngine.LaunchStagedUpdateHelper(stagedExePath, relaunchMode, out err);
                            if (!launched)
                            {
                                _engine.ReportGuiSelfUpdateFailure(stagedExePath);
                                _engine.WriteLog("WARN", "Gagal menjalankan updater GUI: " + (err ?? "tidak diketahui"));
                            }
                        }
                        catch
                        {
                            try { _engine.ReportGuiSelfUpdateFailure(stagedExePath); } catch { }
                        }
                        if (!launched) Interlocked.Exchange(ref _autoUpdateLaunching, 0);
                        Dispatcher.BeginInvoke(new Action(delegate
                        {
                            if (_isClosingOrDisposed) return;
                            if (launched)
                            {
                                _allowFullExit = true;
                                Close();
                                if (Application.Current != null) Application.Current.Shutdown(0);
                            }
                            else
                            {
                                _isBusy = false;
                                IsEnabled = true;
                                ShowTransientNotice("Pembaruan otomatis gagal dijalankan", UiTheme.AmberFg, true);
                            }
                        }));
                    });
                }
                catch
                {
                    try { _engine.ReportGuiSelfUpdateFailure(stagedExePath); } catch { }
                }
            }));
        }

        private void OnInstallSystemClick(object sender, RoutedEventArgs e)
        {
            bool already = _currentState != null && _currentState.SystemInstalled;
            bool serverUpdateReady = IsClientRoleActive() &&
                                     _currentState != null &&
                                     _currentState.ServerUpdateAvailable &&
                                     !string.IsNullOrEmpty(_currentState.FleetServerVersion);
            string srvVer = serverUpdateReady ? _currentState.FleetServerVersion : string.Empty;

            if (IsClientRoleActive() && !serverUpdateReady)
            {
                // Run hub version ping asynchronously so UI thread never freezes if Server is offline
                string liveVer = string.Empty;
                bool liveReady = false;
                RunAsyncWithCallback(
                    "Memeriksa versi PC Server...",
                    delegate
                    {
                        liveReady = _engine.RefreshServerVersionFromHubNow(out liveVer) && !string.IsNullOrEmpty(liveVer);
                    },
                    "",
                    delegate
                    {
                        ContinueInstallOrUpdateSystemFlow(already, liveReady, liveVer);
                    });
                return;
            }

            ContinueInstallOrUpdateSystemFlow(already, serverUpdateReady, srvVer);
        }

        private void ContinueInstallOrUpdateSystemFlow(bool already, bool serverUpdateReady, string srvVer)
        {

            if (serverUpdateReady)
            {
                // V14-L2: Avoid duplicate download/launch when background auto-update is already in progress
                if (_engine.IsSelfUpdateInProgress || Thread.VolatileRead(ref _autoUpdateLaunching) != 0)
                {
                    ShowTransientNotice("Pembaruan otomatis dari Server LAN sedang berjalan...", UiTheme.GreenFg, true);
                    return;
                }
                if (!ModernDialog.Confirm(
                    this,
                    "Perbarui dari Server LAN",
                    string.Format("Versi PC Server ({0}) lebih baru dari aplikasi ini ({1}).\r\n\r\nUnduh langsung dari Server LAN (terverifikasi SHA-256), perbarui Program Files serta Windows Service, lalu buka ulang aplikasi sekarang?", srvVer, BuildVersion.Short)))
                {
                    return;
                }

                bool uiVisiblePre = (IsVisible && WindowState != WindowState.Minimized && !_securityLocked && !_securityHidePending);
                string stagedPath = null;
                string targetVer = null;
                string updErr = null;
                bool ok = false;
                bool launched = false;
                // V14-M14: Offload BOTH DownloadAndStageServerUpdate AND LaunchStagedUpdateHelper off the WPF UI thread!
                RunAsyncWithPopupAwareCallback(
                    "Mengunduh pembaruan " + srvVer + " dari Server LAN...",
                    delegate
                    {
                        ok = _engine.DownloadAndStageServerUpdate(out stagedPath, out targetVer, out updErr);
                        if (ok && !string.IsNullOrEmpty(stagedPath))
                        {
                            int relaunchMode = (uiVisiblePre && !_engine.IsAgentWithoutPin()) ? 1 : 2;
                            string launchErr;
                            launched = UsbEngine.LaunchStagedUpdateHelper(stagedPath, relaunchMode, out launchErr);
                            if (!launched)
                            {
                                updErr = launchErr;
                                try { _engine.ReportGuiSelfUpdateFailure(stagedPath); } catch { }
                            }
                        }
                    },
                    "",
                    delegate(bool canShowPopups)
                    {
                        if (!ok || !launched || string.IsNullOrEmpty(stagedPath))
                        {
                            if (canShowPopups) ModernDialog.ShowError(this, "Pembaruan Gagal", string.IsNullOrEmpty(updErr) ? "Gagal mengunduh atau menjalankan pembaruan dari Server LAN." : updErr);
                            return;
                        }
                        _allowFullExit = true;
                        Close();
                        if (Application.Current != null) Application.Current.Shutdown(0);
                    });
                return;
            }

            string prompt;
            if (IsClientRoleActive() && already && _currentState != null && _currentState.FleetAgentConnected && !string.IsNullOrEmpty(_currentState.FleetServerVersion))
            {
                prompt = string.Format("PC ini sudah memakai versi {0} (sama dengan PC Server {1}). Pasang ulang Windows Service dan proteksi izin hapus (ACL) di C:\\Program Files\\USB Lock Management?", BuildVersion.Short, _currentState.FleetServerVersion);
            }
            else
            {
                prompt = already
                    ? "Perbarui file aplikasi di C:\\Program Files\\USB Lock Management beserta Windows Service dan proteksi izin hapusnya?"
                    : "Pasang USB Lock Management ke C:\\Program Files\\USB Lock Management dengan Windows Service (berjalan sebelum login), proteksi izin hapus (ACL), dan shortcut Start Menu/Desktop?";
            }
            if (!ModernDialog.Confirm(this, "Pasang ke Sistem", prompt))
            {
                return;
            }

            string targetPath = null;
            RunAsyncWithCallback(
                "Memasang ke sistem...",
                delegate { targetPath = _engine.InstallToSystem(); },
                "Terpasang di sistem",
                delegate
                {
                    if (!string.IsNullOrEmpty(targetPath))
                    {
                        ModernDialog.ShowSuccess(
                            this,
                            "Pemasangan Berhasil",
                            "Aplikasi telah dipasang ke:\r\n" + targetPath + "\r\n\r\nWindows Service (aktif sebelum login), proteksi izin hapus (ACL), dan shortcut Start Menu sudah diaktifkan.");
                    }
                });
        }

        private void OnUninstallSystemClick(object sender, RoutedEventArgs e)
        {
            if (_engine.IsAgentWithoutPin())
            {
                ModernDialog.ShowWarn(this, "Akses Ditolak", "PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mencopot aplikasi.");
                return;
            }
            if (_engine.IsPinRequired())
            {
                if (_isPinDialogOpen) return;
                if (_securityHidePending) TryApplySecurityHide();
                int preHideGen = _securityHideGen;
                bool uninstPinOk = false;
                _isPinDialogOpen = true;
                try
                {
                    // V13-M17: Disallow Emergency USB-only OTP bypass on Uninstall PIN verification
                    PinLoginWindow login = new PinLoginWindow(_engine, true, false);
                    login.ShowDialog();
                    // V17-H6: Abort uninstall if Win+L / idle lock / Server PIN-off fired TryApplySecurityHide while PIN dialog was open
                    if (_securityHideGen != preHideGen || _securityHidePending)
                    {
                        _securityLocked = true;
                        return;
                    }
                    if (!login.Authenticated || _engine.IsAgentWithoutPin()) return;
                    uninstPinOk = true;
                }
                finally
                {
                    _isPinDialogOpen = false;
                    if (!uninstPinOk && _securityHidePending) TryApplySecurityHide();
                }
            }

            if (!ModernDialog.Confirm(
                this,
                "Copot dari Sistem",
                "Copot pemasangan USB Lock Management dari Program Files, hentikan Windows Service, dan buka seluruh kunci USB?"))
            {
                return;
            }

            // V10-H11: Re-check security lock / visibility / Agent PIN state AFTER confirmation modal BEFORE stopping guard timers
            if (_isBusy || _securityLocked || !IsVisible || _engine.IsAgentWithoutPin()) return;
            bool deferred = false;
            // V15-H11: Stop all pending autosave debounce timers & clear dirty drafts BEFORE uninstall so OnWindowClosing never resurrects scrubbed secrets
            ResetAllPendingAutoSavesAndDrafts();
            // Stop GUI guard timers first so no EnforceActiveLocksPass can re-disable Blacklist devices or rewrite Autorun policy mid-uninstall
            if (_tickTimer != null) _tickTimer.Stop();
            if (_devDebounceTimer != null) _devDebounceTimer.Stop();
            RunAsyncWithPopupAwareCallback(
                "Mencopot pemasangan...",
                delegate
                {
                    try
                    {
                        _engine.UninstallFromSystem(out deferred);
                    }
                    catch
                    {
                        Dispatcher.BeginInvoke(new Action(delegate { if (!_isClosingOrDisposed && _tickTimer != null) _tickTimer.Start(); }));
                        throw;
                    }
                },
                "Pemasangan sistem dicopot",
                delegate(bool canShowPopups)
                {
                    _uninstalledDone = true;
                    // V10-H10: Always exit after uninstall even if window was locked/hidden mid-uninstall; only gate the modal dialog on canShowPopups.
                    if (canShowPopups)
                    {
                        ModernDialog.ShowSuccess(this, "Pencopotan Selesai", "Pemasangan sistem dan shortcut telah dihapus. Aplikasi akan ditutup.");
                    }
                    _allowFullExit = true;
                    Close();
                    if (Application.Current != null) Application.Current.Shutdown(0);
                });
        }


        private void OnExportConfigClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            int preHideGen = _securityHideGen;
            SaveFileDialog sfd = new SaveFileDialog
            {
                Title = "Ekspor Pengaturan USB Lock Management",
                Filter = "File Pengaturan USB Lock Management (*.usblock)|*.usblock|File Data (*.dat)|*.dat",
                FileName = "usblock_config.usblock"
            };
            if (sfd.ShowDialog(this) != true) return;
            if (_securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;

            bool needsPass = _engine.HasExportableSecrets();
            PromptInputDialog pwdDlg = new PromptInputDialog(
                this,
                needsPass ? "Kata Sandi Cadangan (Wajib)" : "Kata Sandi Cadangan (Opsional)",
                needsPass
                    ? "Pengaturan ini berisi data sensitif (Token Bot Telegram, Webhook, Kunci Koneksi, atau PIN). Wajib isi kata sandi untuk enkripsi AES-256."
                    : "Isi kata sandi untuk enkripsi AES-256, atau kosongkan untuk ekspor tanpa kata sandi.",
                needsPass ? "Kata Sandi Cadangan (wajib diisi)" : "Kata Sandi Cadangan (opsional)",
                "",
                false,
                true,
                null,
                null,
                "Ekspor");
            pwdDlg.ShowDialog();
            if (!pwdDlg.Confirmed || _securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;

            string path = sfd.FileName;
            string pass = pwdDlg.Value1;
            if (needsPass && string.IsNullOrEmpty(pass))
            {
                ModernDialog.ShowWarn(this, "Kata Sandi Wajib Diisi", "Cadangan yang berisi Token Bot, Webhook, Kunci Koneksi, atau PIN wajib dilindungi kata sandi.");
                return;
            }
            RunAsync("Mengekspor...", delegate { _engine.ExportConfigFile(path, pass); }, "Diekspor ke " + Path.GetFileName(path));
        }

        private void OnImportConfigClick(object sender, RoutedEventArgs e)
        {
            if (_engine.IsAgentWithoutPin())
            {
                ModernDialog.ShowWarn(this, "Akses Ditolak", "PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mengimpor konfigurasi lokal.");
                return;
            }
            int preHideGen = _securityHideGen;
            OpenFileDialog ofd = new OpenFileDialog
            {
                Title = "Impor Pengaturan USB Lock Management",
                Filter = "File Pengaturan USB Lock Management (*.usblock;*.dat)|*.usblock;*.dat|Semua File (*.*)|*.*"
            };
            if (ofd.ShowDialog(this) != true) return;
            if (_securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;

            string path = ofd.FileName;
            string pass = string.Empty;
            if (UsbEngine.IsConfigFilePasswordProtected(path))
            {
                PromptInputDialog pwdDlg = new PromptInputDialog(
                    this,
                    "Kata Sandi Cadangan Diperlukan",
                    string.Format("File '{0}' dilindungi kata sandi enkripsi. Masukkan kata sandi untuk mengimpor.", Path.GetFileName(path)),
                    "Kata Sandi Cadangan",
                    "",
                    false,
                    true,
                    null,
                    null,
                    "Lanjutkan");
                pwdDlg.ShowDialog();
                if (!pwdDlg.Confirmed || _securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;
                pass = pwdDlg.Value1;
                if (string.IsNullOrEmpty(pass))
                {
                    ModernDialog.ShowWarn(this, "Kata Sandi Kosong", "Kata sandi wajib diisi untuk file cadangan terenkripsi ini.");
                    return;
                }
            }
            if (!ModernDialog.Confirm(this, "Impor Pengaturan", "Pakai pengaturan dari '" + Path.GetFileName(path) + "' di PC ini?"))
            {
                return;
            }
            if (_securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;
            ResetAllPendingAutoSavesAndDrafts();
            RunAsync("Mengimpor...", delegate { lock (_autoSaveBgLock) { _engine.ImportConfigFile(path, pass); } }, "Pengaturan diterapkan");
        }

        private void BindLocalPinState(DashboardState s)
        {
            if (s == null || _btnLocalPinOff == null || _btnLocalPinOn == null) return;
            if (s.PinEnabled)
            {
                _localPinActivatingDraft = false;
                if (_txtPinMatchHint != null &&
                    (_pwdNew1 == null || string.IsNullOrEmpty(_pwdNew1.Password)) &&
                    (_pwdNew2 == null || string.IsNullOrEmpty(_pwdNew2.Password)))
                {
                    _txtPinMatchHint.Text = string.Empty;
                    _txtPinMatchHint.Visibility = Visibility.Collapsed;
                }
            }
            bool pinVisualOn = s.PinEnabled || _localPinActivatingDraft;
            StyleSegmentBtn(_btnLocalPinOff, !pinVisualOn, "Neutral");
            StyleSegmentBtn(_btnLocalPinOn,   pinVisualOn, "Blue");
            if (_pinEditFieldsContainer != null && !IsClientRoleActive())
            {
                _pinEditFieldsContainer.Opacity = pinVisualOn ? 1.0 : 0.65;
            }

            if (_localPinOldHost != null && _colLocalPinOld != null && _colLocalPinOldGap != null)
            {
                if (s.PinEnabled)
                {
                    _colLocalPinOld.Width = new GridLength(1, GridUnitType.Star);
                    _colLocalPinOldGap.Width = new GridLength(8);
                    _localPinOldHost.Visibility = Visibility.Visible;
                }
                else
                {
                    _colLocalPinOld.Width = new GridLength(0);
                    _colLocalPinOldGap.Width = new GridLength(0);
                    _localPinOldHost.Visibility = Visibility.Collapsed;
                    if (_pwdOld != null) _pwdOld.Clear();
                }
            }

            if (_rowServerTempPin != null && _txtServerTempPin != null)
            {
                bool showTempPin = s.PinEnabled && !IsClientRoleActive() && !string.IsNullOrEmpty(s.ServerTempPin);
                _rowServerTempPin.Visibility = showTempPin ? Visibility.Visible : Visibility.Collapsed;
                if (showTempPin)
                {
                    _txtServerTempPin.Text = s.ServerTempPin;
                    int remInit;
                    _lastShownTempPinSlot = UsbEngine.GetServerTempPinSlotAndRemainingSeconds(DateTime.UtcNow, out remInit);
                    if (_txtServerTempPinHint != null)
                    {
                        _txtServerTempPinHint.Text = string.Format("Sisa {0:00}:{1:00}", remInit / 60, remInit % 60);
                    }
                }
            }
        }

        private void OnSavePinClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            bool needOldCheck = (_currentState != null && _currentState.PinEnabled);
            string pOld = _pwdOld != null ? (_pwdOld.Password ?? string.Empty) : string.Empty;
            string p1 = _pwdNew1.Password ?? string.Empty;
            string p2 = _pwdNew2.Password ?? string.Empty;

            if (needOldCheck && pOld.Length == 0)
            {
                if (_pwdOld != null)
                {
                    _pwdOld.BorderBrush = UiTheme.AmberBd;
                    _pwdOld.Focus();
                }
                ModernDialog.ShowWarn(this, "PIN Lama Diperlukan", "Masukkan PIN lama dulu.");
                return;
            }
            if (p1.Trim().Length < 4)
            {
                ModernDialog.ShowWarn(this, "PIN Kurang Panjang", "PIN minimal 4 karakter.");
                _pwdNew1.Focus();
                return;
            }
            if (p1 != p2)
            {
                ModernDialog.ShowWarn(this, "PIN Tidak Sama", "PIN baru dan konfirmasi PIN belum sama.");
                _pwdNew2.Focus();
                return;
            }

            bool oldOk = true;
            int oldLockSec = 0;
            int oldRemTries = 3;
            string generatedCode = null;
            RunAsyncWithPopupAwareCallback(
                "Menyimpan PIN...",
                delegate
                {
                    if (needOldCheck && !_engine.VerifyPinAttempt(pOld, out oldLockSec, out oldRemTries))
                    {
                        oldOk = false;
                        return;
                    }
                    generatedCode = _engine.SavePinWithRecovery(p1);
                },
                "",
                delegate(bool canShowPopups)
                {
                    if (!oldOk)
                    {
                        if (_pwdOld != null)
                        {
                            _pwdOld.Clear();
                            _pwdOld.BorderBrush = UiTheme.RedBd;
                            if (canShowPopups) _pwdOld.Focus();
                        }
                        if (canShowPopups)
                        {
                            string msgOld = oldLockSec > 0
                                ? ("Terlalu banyak percobaan salah. Tunggu " + oldLockSec + " detik lagi.")
                                : "PIN lama tidak cocok.";
                            ModernDialog.ShowWarn(this, oldLockSec > 0 ? "PIN Dikunci Sementara" : "PIN Lama Salah", msgOld);
                        }
                        return;
                    }
                    // V10-H10: Always clear plaintext PasswordBoxes even if Win+L occurred mid-save; only show RecoveryCodeDialog when unlocked & visible
                    if (_pwdOld != null) _pwdOld.Clear();
                    _pwdNew1.Clear();
                    _pwdNew2.Clear();
                    ShowTransientNotice("PIN disimpan", UiTheme.GreenFg, true);
                    if (canShowPopups && !string.IsNullOrEmpty(generatedCode))
                    {
                        RecoveryCodeDialog dlg = new RecoveryCodeDialog(this, generatedCode);
                        dlg.ShowDialog();
                    }
                });
        }

        private void OnLocalPinSwitchOffClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            if (_localPinActivatingDraft)
            {
                _localPinActivatingDraft = false;
                if (_txtPinMatchHint != null) { _txtPinMatchHint.Text = string.Empty; _txtPinMatchHint.Visibility = Visibility.Collapsed; }
                if (_currentState != null) BindLocalPinState(_currentState);
                return;
            }
            if (_currentState == null || !_currentState.PinEnabled) return;
            string pinOffDesc = (_currentState != null && _currentState.FleetRole == "Coordinator")
                ? "Masukkan PIN saat ini untuk mematikan PIN Pengaman di PC Server dan semua PC Klien."
                : "Masukkan PIN saat ini untuk mematikan PIN Pengaman di PC ini.";
            PromptInputDialog dlg = new PromptInputDialog(
                this,
                "Matikan PIN Pengaman",
                pinOffDesc,
                "PIN Saat Ini",
                "",
                false,
                true,
                null,
                null,
                "Matikan PIN");
            dlg.ShowDialog();
            if (!dlg.Confirmed) return;
            string enteredPin = dlg.Value1;
            bool pinOk = false;
            int disLockSec = 0;
            int disRemTries = 3;
            RunAsyncWithCallback(
                "Memverifikasi PIN...",
                delegate
                {
                    pinOk = _engine.VerifyPinAttempt(enteredPin, out disLockSec, out disRemTries);
                    if (pinOk) _engine.SetPinEnabled(false);
                },
                "",
                delegate
                {
                    if (!pinOk)
                    {
                        string msgDis = disLockSec > 0
                            ? ("Terlalu banyak percobaan salah. Tunggu " + disLockSec + " detik lagi.")
                            : "PIN tidak cocok. Pengamanan PIN tetap aktif.";
                        ModernDialog.ShowWarn(this, disLockSec > 0 ? "PIN Dikunci Sementara" : "PIN Salah", msgDis);
                    }
                    else
                    {
                        ShowTransientNotice("PIN Pengaman dimatikan", UiTheme.TextMuted, true);
                    }
                });
        }

        private void OnLocalPinSwitchOnClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            if (_currentState != null && _currentState.PinEnabled) return;
            if (_currentState != null && _currentState.HasPinHash)
            {
                RunAsync("Mengaktifkan PIN...", delegate { _engine.SetPinEnabled(true); }, "PIN Pengaman diaktifkan");
                return;
            }
            _localPinActivatingDraft = true;
            if (_currentState != null) BindLocalPinState(_currentState);
            if (_txtPinMatchHint != null)
            {
                _txtPinMatchHint.Text = "Isi PIN baru minimal 4 karakter lalu klik Simpan";
                _txtPinMatchHint.Foreground = UiTheme.TextDim;
                _txtPinMatchHint.Visibility = Visibility.Visible;
            }
            if (_pwdNew1 != null) _pwdNew1.Focus();
        }

        private void OnGenerateLocalTempPinClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            string freshPin = null;
            RunAsyncWithCallback(
                "Membuat PIN Sementara...",
                delegate { freshPin = _engine.RegenerateLocalTempPin(); },
                "PIN Sementara baru dibuat",
                delegate
                {
                    if (!string.IsNullOrEmpty(freshPin))
                    {
                        if (_txtServerTempPin != null) _txtServerTempPin.Text = freshPin;
                        if (_currentState != null) _currentState.ServerTempPin = freshPin;
                        UpdateServerTempPinLive(false);
                    }
                });
        }

        private void ReadFleetDraftFields(out string role, out string alias, out string group, out int hubPort, out string hubUrl, out string fleetKey)
        {
            role = UsbEngine.NormalizeFleetRole(_fleetRoleDraft);
            alias = UsbEngine.NormalizePcAlias(_txtPcAlias != null ? (_txtPcAlias.Text ?? string.Empty) : string.Empty);
            group = UsbEngine.NormalizePcGroupName(_txtPcGroup != null ? (_txtPcGroup.Text ?? string.Empty) : string.Empty);
            hubPort = 47821;
            if (_txtHubPort != null) int.TryParse((_txtHubPort.Text ?? string.Empty).Trim(), out hubPort);
            if (hubPort < 1024 || hubPort > 65535) hubPort = 47821;
            hubUrl = FleetCrypto.NormalizeHubUrl(_txtAgentHubUrl != null ? (_txtAgentHubUrl.Text ?? string.Empty) : string.Empty, hubPort);
            if (role == "Agent")
            {
                string rawAgKey = _agentKeyVisible
                    ? (_txtAgentFleetKey != null ? (_txtAgentFleetKey.Text ?? string.Empty) : string.Empty)
                    : (_pwdAgentFleetKey != null ? (_pwdAgentFleetKey.Password ?? string.Empty) : (_txtAgentFleetKey != null ? (_txtAgentFleetKey.Text ?? string.Empty) : string.Empty));
                fleetKey = rawAgKey.Trim();
            }
            else
            {
                fleetKey = _currentState != null ? (_currentState.FleetSecretKey ?? string.Empty).Trim() : string.Empty;
            }
        }

        private void OnExportAgentConfigClick(object sender, RoutedEventArgs e)
        {
            if (_currentState == null || _currentState.FleetRole != "Coordinator")
            {
                ModernDialog.ShowWarn(this, "Simpan Mode Server", "Simpan pengaturan sebagai Server dulu sebelum membuat file konfigurasi PC Klien.");
                return;
            }
            int preHideGen = _securityHideGen;
            SaveFileDialog sfd = new SaveFileDialog
            {
                Title = "Buat Konfigurasi PC Klien (.usblock tanpa Token Bot)",
                Filter = "File Pengaturan USB Lock Management (*.usblock)|*.usblock",
                FileName = "usblock_klien.usblock"
            };
            if (sfd.ShowDialog(this) != true) return;
            if (_securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;

            PromptInputDialog pwdDlg = new PromptInputDialog(
                this,
                "Kata Sandi File Klien (Opsional)",
                "Isi kata sandi untuk enkripsi AES-256, atau kosongkan agar bisa langsung diimpor tanpa sandi.",
                "Kata Sandi (opsional)",
                "",
                false,
                true,
                null,
                null,
                "Buat File");
            pwdDlg.ShowDialog();
            if (!pwdDlg.Confirmed || _securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;

            string path = sfd.FileName;
            string pass = pwdDlg.Value1;
            RunAsyncWithCallback(
                "Membuat konfigurasi klien...",
                delegate { _engine.ExportAgentConfigFile(path, pass); },
                "File konfigurasi klien dibuat",
                delegate
                {
                    ModernDialog.ShowSuccess(
                        this,
                        "File Klien Siap Disebar",
                        string.Format("File '{0}' berhasil dibuat.\n\nBerisi Alamat Server, Kunci Koneksi, Whitelist, dan Blacklist, tanpa Token Bot Telegram.\n\nImpor di PC Klien. Tiap PC akan membuat ID Unik sendiri lalu muncul di Daftar Klien Server (dan Telegram jika aktif) untuk disetujui.", Path.GetFileName(path)));
                });
        }

        private void OnTestHubConnectionClick(object sender, RoutedEventArgs e)
        {
            string role, alias, group, hubUrl, fleetKey;
            int hubPort;
            ReadFleetDraftFields(out role, out alias, out group, out hubPort, out hubUrl, out fleetKey);
            if (string.IsNullOrEmpty(hubUrl) || string.IsNullOrEmpty(fleetKey))
            {
                ModernDialog.ShowWarn(this, "Data Server Belum Lengkap", "Isi Alamat Server (contoh: http://192.168.1.10:47821) dan Kunci Koneksi dari PC Server dulu.");
                return;
            }

            string infoMsg = null;
            string errMsg = null;
            bool ok = false;
            RunAsyncWithCallback(
                "Menghubungi Server LAN...",
                delegate { ok = _engine.TestFleetHubConnection(hubUrl, fleetKey, out infoMsg, out errMsg); },
                "",
                delegate
                {
                    if (ok) ModernDialog.ShowSuccess(this, "Koneksi Server Berhasil", infoMsg ?? "Terhubung ke PC Server.");
                    else ModernDialog.ShowWarn(this, "Gagal Terhubung ke Server", errMsg ?? "Tidak bisa menghubungi PC Server di LAN.");
                });
        }

        private void OnRequestEnrollmentClick(object sender, RoutedEventArgs e)
        {
            string infoMsg = null;
            string errMsg = null;
            bool ok = false;
            RunAsyncWithCallback(
                "Mengirim permintaan izin...",
                delegate { ok = _engine.RequestEnrollmentNow(out infoMsg, out errMsg); },
                "",
                delegate
                {
                    if (ok)
                    {
                        ShowTransientNotice("Permintaan izin PC dikirim", UiTheme.GreenFg, true);
                        ModernDialog.ShowSuccess(this, "Permintaan Izin Terkirim", infoMsg);
                    }
                    else
                    {
                        ModernDialog.ShowWarn(this, "Gagal Mengirim Permintaan", errMsg ?? "Simpan pengaturan dulu lalu coba lagi.");
                    }
                });
        }

        private void OnDetectAdminUserIdClick(object sender, RoutedEventArgs e)
        {
            string tok = GetDraftBotToken();
            if (tok.Length == 0)
            {
                ModernDialog.ShowWarn(this, "Token Bot Kosong", "Tempel Token Bot dari @BotFather dulu.");
                return;
            }
            if (_isBusy || (!_isSelfTest && (_securityLocked || IsLockedAgentManagedUi()))) return;
            bool hadPendingTg = (_tgAutoSaveTimer != null && _tgAutoSaveTimer.IsEnabled) || _tgAutoSavePending || _tgTextDirtyByUser;
            if (_tgAutoSaveTimer != null) _tgAutoSaveTimer.Stop();
            Interlocked.Increment(ref _tgAutoSaveGen);
            _tgExplicitSaveInFlight = true;
            string detectedUid = null;
            string detectedLbl = null;
            string errMsg = null;
            RunAsyncWithPopupAwareCallback(
                "Mendeteksi User ID Admin...",
                delegate
                {
                    string uid, lbl, err;
                    if (_engine.DetectLatestTelegramAdminUserId(tok, out uid, out lbl, out err))
                    {
                        detectedUid = uid;
                        detectedLbl = lbl;
                    }
                    else
                    {
                        errMsg = err;
                    }
                },
                "",
                delegate(bool canShowPopups)
                {
                    if (!string.IsNullOrEmpty(detectedUid))
                    {
                        string cur = _txtTgAdminIds != null ? (_txtTgAdminIds.Text ?? string.Empty).Trim() : string.Empty;
                        string merged = string.IsNullOrEmpty(cur) ? detectedUid : (cur + ", " + detectedUid);
                        string norm = UsbEngine.NormalizeTelegramAdminIds(merged);
                        _suppressNotifyEvents = true;
                        try
                        {
                            if (_txtTgAdminIds != null) _txtTgAdminIds.Text = norm;
                        }
                        finally { _suppressNotifyEvents = false; }
                        _notifyDirtyByUser = true;
                        _tgTextDirtyByUser = true;
                        RefreshNotifySegment();
                        QueueAutoSaveTelegram(80);
                        string who = !string.IsNullOrEmpty(detectedLbl) ? (" (" + detectedLbl + ")") : "";
                        ShowTransientNotice("ID Admin ditambahkan: " + detectedUid + who, UiTheme.GreenFg, true);
                    }
                    else
                    {
                        if (hadPendingTg) QueueAutoSaveTelegram(600);
                        if (canShowPopups) ModernDialog.ShowWarn(this, "User ID Belum Terdeteksi", errMsg ?? "Kirim /id atau pesan ke bot dulu, lalu klik \"ID Saya\" lagi.");
                    }
                });
        }

        internal static bool ValidateTelegramAdminIdsDraftUi(string rawInput, out string normalizedOut)
        {
            string trimmed = (rawInput ?? string.Empty).Trim();
            normalizedOut = string.Empty;
            if (trimmed.Length == 0) return true;
            // TG-M13: Reject mixed invalid tokens (e.g. "123456789, @salah") instead of silently dropping them
            string[] tokens = trimmed.Split(new char[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < tokens.Length; i++)
            {
                string p = tokens[i].Trim();
                if (p.Length < 5 || p.Length > 20) return false;
                for (int c = 0; c < p.Length; c++)
                {
                    if (p[c] < '0' || p[c] > '9') return false;
                }
            }
            normalizedOut = UsbEngine.NormalizeTelegramAdminIds(trimmed);
            return normalizedOut.Length > 0;
        }

        private void OnDetectTelegramChatIdClick(object sender, RoutedEventArgs e)
        {
            string tok = GetDraftBotToken();
            string curChat = (_txtTgChatId.Text ?? string.Empty).Trim();
            string rawAdminIds = _txtTgAdminIds != null ? (_txtTgAdminIds.Text ?? string.Empty).Trim() : string.Empty;
            string adminIds;
            if (!ValidateTelegramAdminIdsDraftUi(rawAdminIds, out adminIds))
            {
                ModernDialog.ShowWarn(this, "ID Admin Tidak Valid", "ID Admin harus berupa User ID Telegram (contoh: 123456789), bukan @username.");
                return;
            }
            string wh = _txtWebhookUrl.Text ?? string.Empty;
            // Use SAVED network role & identity so Ambil ID never accidentally commits unsaved LAN role drafts
            string role = (_currentState != null && !string.IsNullOrEmpty(_currentState.FleetRole))
                ? UsbEngine.NormalizeFleetRole(_currentState.FleetRole)
                : "Standalone";
            string pcAlias = _currentState != null ? (_currentState.PcAlias ?? string.Empty) : string.Empty;
            string pcGroup = _currentState != null ? (_currentState.PcGroupName ?? string.Empty) : string.Empty;
            int hubPort = (_currentState != null && _currentState.FleetHubPort > 0) ? _currentState.FleetHubPort : 47821;
            string hubUrl = _currentState != null ? (_currentState.FleetHubUrl ?? string.Empty) : string.Empty;
            string fleetKey = _currentState != null ? (_currentState.FleetSecretKey ?? string.Empty) : string.Empty;
            bool shot = _shotOnViolationDraft;
            bool cam = _webcamOnViolationDraft;
            bool bootNotify = _bootNotifyDraft;
            bool offlineAlert = _offlineAlertDraft;
            bool keepNetDirty = _netTextDirtyByUser || !string.Equals(_fleetRoleDraft, role, StringComparison.OrdinalIgnoreCase);

            if (tok.Length == 0)
            {
                ModernDialog.ShowWarn(this, "Token Bot Kosong", "Tempel Token Bot dari @BotFather dulu, lalu kirim /start ke bot di Telegram.");
                return;
            }

            if (_isBusy || (!_isSelfTest && (_securityLocked || IsLockedAgentManagedUi()))) return;
            bool hadPendingTg = (_tgAutoSaveTimer != null && _tgAutoSaveTimer.IsEnabled) || _tgAutoSavePending || _tgTextDirtyByUser;
            if (_tgAutoSaveTimer != null) _tgAutoSaveTimer.Stop();
            Interlocked.Increment(ref _tgAutoSaveGen);
            _tgExplicitSaveInFlight = true;

            string detectedId = null;
            string detectedLbl = null;
            string botUsername = null;
            string errMsg = null;

            RunAsyncWithPopupAwareCallback(
                "Mendeteksi Chat ID...",
                delegate
                {
                    string rId, rLbl, rBot, rErr;
                    if (_engine.DetectOrResolveTelegramChatId(tok, curChat, out rId, out rLbl, out rBot, out rErr))
                    {
                        detectedId = rId;
                        detectedLbl = rLbl;
                        botUsername = rBot;
                        lock (_autoSaveBgLock)
                        {
                            _engine.SaveFleetAndNotifyConfig(role, pcAlias, pcGroup, hubPort, hubUrl, fleetKey, true, shot, cam, bootNotify, true, tok, rId, wh, adminIds, offlineAlert);
                        }
                    }
                    else
                    {
                        errMsg = rErr;
                    }
                },
                "",
                delegate(bool canShowPopups)
                {
                    if (!string.IsNullOrEmpty(detectedId))
                    {
                        _suppressNotifyEvents = true;
                        try
                        {
                            SetDraftBotToken(tok);
                            _txtTgChatId.Text = detectedId;
                        }
                        finally { _suppressNotifyEvents = false; }
                        _notifyEnabledDraft = true;
                        _tgRemoteDraft = true;
                        _notifyDirtyByUser = keepNetDirty;
                        _tgTextDirtyByUser = false;
                        _tgAutoSavePending = false;
                        RefreshNotifySegment();

                        string who = !string.IsNullOrEmpty(detectedLbl) ? (" (" + detectedLbl + ")") : "";
                        string botName = !string.IsNullOrEmpty(botUsername) ? ("@" + botUsername) : "Bot Anda";
                        string enrollHint = role == "Coordinator"
                            ? "Mode Server siap menerima koneksi PC Klien lewat LAN. Ketik /pc di Telegram."
                            : "Permintaan izin PC sudah dikirim ke Telegram. Ketuk \"Setujui PC\" di HP Anda untuk mengaktifkannya.";
                        ShowTransientNotice("Chat ID terhubung: " + detectedId, UiTheme.GreenFg, true);
                        if (canShowPopups)
                        {
                            ModernDialog.ShowSuccess(
                                this,
                                "Chat ID Berhasil Diambil",
                                string.Format("Chat ID tersimpan: {0}{1} ({2}).\n\n{3}", detectedId, who, botName, enrollHint));
                        }
                    }
                    else
                    {
                        if (hadPendingTg) QueueAutoSaveTelegram(600);
                        if (canShowPopups) ModernDialog.ShowWarn(this, "Chat ID Belum Terdeteksi", errMsg ?? "Belum ada pesan masuk pada bot Telegram.");
                    }
                });
        }

        private void QueueAutoSaveTelegram(int delayMs)
        {
            if (_isSelfTest || IsClientRoleActive()) return;
            _tgAutoSavePending = true;
            Interlocked.Increment(ref _tgAutoSaveGen);
            if (_tgAutoSaveTimer == null)
            {
                _tgAutoSaveTimer = new DispatcherTimer();
                _tgAutoSaveTimer.Tick += delegate
                {
                    _tgAutoSaveTimer.Stop();
                    CommitAutoSaveTelegram();
                };
            }
            _tgAutoSaveTimer.Stop();
            _tgAutoSaveTimer.Interval = TimeSpan.FromMilliseconds(Math.Max(50, delayMs));
            _tgAutoSaveTimer.Start();
        }

        private void FlushPendingTelegramAutoSaveSync()
        {
            if (_isSelfTest || IsClientRoleActive() || _tgExplicitSaveInFlight) return;
            bool hadPending = (_tgAutoSaveTimer != null && _tgAutoSaveTimer.IsEnabled) || _tgTextDirtyByUser || _tgAutoSavePending;
            if (_tgAutoSaveTimer != null) _tgAutoSaveTimer.Stop();
            if (!hadPending) return;
            Interlocked.Increment(ref _tgAutoSaveGen);

            try
            {
                string savedRole = (_currentState != null && !string.IsNullOrEmpty(_currentState.FleetRole))
                    ? UsbEngine.NormalizeFleetRole(_currentState.FleetRole)
                    : "Standalone";
                if (savedRole == "Agent")
                {
                    _tgAutoSavePending = false;
                    return;
                }

                string tok = GetDraftBotToken();
                string chat = ((_txtTgChatId != null ? _txtTgChatId.Text : null) ?? string.Empty).Trim();

                string rawAdminIds = _txtTgAdminIds != null ? _txtTgAdminIds.Text : string.Empty;
                string adminIds;
                if (!ValidateTelegramAdminIdsDraftUi(rawAdminIds, out adminIds)) return;

                string savedAlias = _currentState != null ? (_currentState.PcAlias ?? string.Empty) : string.Empty;
                string savedGroup = _currentState != null ? (_currentState.PcGroupName ?? string.Empty) : string.Empty;
                int savedPort = (_currentState != null && _currentState.FleetHubPort > 0) ? _currentState.FleetHubPort : 47821;
                string savedHubUrl = _currentState != null ? (_currentState.FleetHubUrl ?? string.Empty) : string.Empty;
                string savedKey = _currentState != null ? (_currentState.FleetSecretKey ?? string.Empty) : string.Empty;
                string wh = ((_txtWebhookUrl != null ? _txtWebhookUrl.Text : null) ?? string.Empty).Trim();

                lock (_autoSaveBgLock)
                {
                    _engine.SaveFleetAndNotifyConfig(savedRole, savedAlias, savedGroup, savedPort, savedHubUrl, savedKey,
                        _notifyEnabledDraft, _shotOnViolationDraft, _webcamOnViolationDraft, _bootNotifyDraft, _tgRemoteDraft,
                        tok, chat, wh, adminIds, _offlineAlertDraft);
                }
                _tgTextDirtyByUser = false;
                _tgAutoSavePending = false;
                _notifyDirtyByUser = _netTextDirtyByUser || !string.Equals(_fleetRoleDraft, savedRole, StringComparison.OrdinalIgnoreCase);
            }
            catch { }
        }

        private void CommitAutoSaveTelegram()
        {
            if (_isSelfTest || IsClientRoleActive() || _tgExplicitSaveInFlight) return;
            string savedRole = (_currentState != null && !string.IsNullOrEmpty(_currentState.FleetRole))
                ? UsbEngine.NormalizeFleetRole(_currentState.FleetRole)
                : "Standalone";
            if (savedRole == "Agent")
            {
                _tgAutoSavePending = false;
                return;
            }

            string tok = GetDraftBotToken();
            string chat = ((_txtTgChatId != null ? _txtTgChatId.Text : null) ?? string.Empty).Trim();

            string rawAdminIds = _txtTgAdminIds != null ? _txtTgAdminIds.Text : string.Empty;
            string adminIds;
            if (!ValidateTelegramAdminIdsDraftUi(rawAdminIds, out adminIds))
            {
                _tgAutoSavePending = false;
                ShowTransientNotice("ID Admin harus berupa User ID Telegram, bukan @username", UiTheme.AmberFg, true);
                return;
            }

            // Use SAVED network role & identity so saving Telegram never silently changes LAN role
            string savedAlias = _currentState != null ? (_currentState.PcAlias ?? string.Empty) : string.Empty;
            string savedGroup = _currentState != null ? (_currentState.PcGroupName ?? string.Empty) : string.Empty;
            int savedPort = (_currentState != null && _currentState.FleetHubPort > 0) ? _currentState.FleetHubPort : 47821;
            string savedHubUrl = _currentState != null ? (_currentState.FleetHubUrl ?? string.Empty) : string.Empty;
            string savedKey = _currentState != null ? (_currentState.FleetSecretKey ?? string.Empty) : string.Empty;

            bool en = _notifyEnabledDraft;
            bool shot = _shotOnViolationDraft;
            bool cam = _webcamOnViolationDraft;
            bool bootNotify = _bootNotifyDraft;
            bool tgBot = _tgRemoteDraft;
            bool offlineAlert = _offlineAlertDraft;
            string wh = ((_txtWebhookUrl != null ? _txtWebhookUrl.Text : null) ?? string.Empty).Trim();

            // TG-M13: Auto-enable notifications on first complete Bot Token + Chat ID setup
            bool autoEnabledNotify = false;
            if (_tgTextDirtyByUser && !en && (_currentState == null || !_currentState.NotifyEnabled) &&
                ((tok.Length > 0 && (chat.Length > 0 || adminIds.Length > 0)) || wh.Length > 0))
            {
                en = true;
                autoEnabledNotify = true;
            }

            int myGen = Interlocked.Increment(ref _tgAutoSaveGen);

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    DashboardState fresh;
                    lock (_autoSaveBgLock)
                    {
                        if (myGen != Thread.VolatileRead(ref _tgAutoSaveGen)) return;
                        _engine.SaveFleetAndNotifyConfig(savedRole, savedAlias, savedGroup, savedPort, savedHubUrl, savedKey, en, shot, cam, bootNotify, tgBot, tok, chat, wh, adminIds, offlineAlert);
                        fresh = _engine.GetDashboardData();
                    }
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_isClosingOrDisposed || myGen != Thread.VolatileRead(ref _tgAutoSaveGen)) return;
                        if (autoEnabledNotify) _notifyEnabledDraft = true;
                        _tgTextDirtyByUser = false;
                        _tgAutoSavePending = false;
                        bool liveNetDirty = _netTextDirtyByUser || !string.Equals(_fleetRoleDraft, savedRole, StringComparison.OrdinalIgnoreCase);
                        _notifyDirtyByUser = liveNetDirty;
                        if (!liveNetDirty && !_isBusy && fresh != null) BindDashboardState(fresh);
                        else
                        {
                            if (fresh != null) _currentState = fresh;
                            RefreshNotifySegment();
                        }
                        FlashSavedBadge(_txtTgSavedBadge);
                    }));
                }
                catch (Exception ex)
                {
                    if (_isClosingOrDisposed) return;
                    Dispatcher.BeginInvoke(new Action(delegate
                    {
                        if (_isClosingOrDisposed) return;
                        _tgAutoSavePending = false;
                        ShowTransientNotice("Gagal menyimpan pengaturan Telegram: " + ex.Message, UiTheme.RedFg, true);
                    }));
                }
            });
        }

        private void OnSaveNotificationClick(object sender, RoutedEventArgs e)
        {
            bool en = _notifyEnabledDraft;
            bool shot = _shotOnViolationDraft;
            bool cam = _webcamOnViolationDraft;
            bool bootNotify = _bootNotifyDraft;
            bool tgBot = _tgRemoteDraft;
            bool offlineAlert = _offlineAlertDraft;
            string role, pcAlias, pcGroup, hubUrl, fleetKey;
            int hubPort;
            ReadFleetDraftFields(out role, out pcAlias, out pcGroup, out hubPort, out hubUrl, out fleetKey);
            bool isLanSaveBtn = (sender == _btnSaveCoord || sender == _btnSaveAgent || sender == _btnSaveStand);
            string tok;
            string chat;
            string adminIds;
            string wh;
            if (role == "Agent")
            {
                if (string.IsNullOrEmpty(hubUrl) || string.IsNullOrEmpty(fleetKey))
                {
                    ModernDialog.ShowWarn(this, "Data Server Belum Diisi", "Untuk mode Klien, isi Alamat Server (contoh: http://192.168.1.10:47821) dan Kunci Koneksi dulu, atau impor file .usblock Klien.");
                    return;
                }
                tok = string.Empty;
                chat = string.Empty;
                adminIds = string.Empty;
                wh = string.Empty;
                en = true;
                tgBot = true;
            }
            else if (isLanSaveBtn)
            {
                // TG-M13: Saving Jaringan LAN uses saved Telegram settings so an invalid draft on Tab Bot Telegram never blocks LAN role save!
                tok = _currentState != null ? (_currentState.TelegramBotToken ?? string.Empty) : string.Empty;
                chat = _currentState != null ? (_currentState.TelegramChatId ?? string.Empty) : string.Empty;
                adminIds = _currentState != null ? (_currentState.TelegramAdminIds ?? string.Empty) : string.Empty;
                wh = _currentState != null ? (_currentState.WebhookUrl ?? string.Empty) : string.Empty;
                if (_currentState != null)
                {
                    en = _currentState.NotifyEnabled;
                    shot = _currentState.ScreenshotOnViolation;
                    cam = _currentState.WebcamOnViolation;
                    bootNotify = _currentState.BootNotifyEnabled;
                    tgBot = _currentState.TelegramRemoteEnabled;
                    offlineAlert = _currentState.OfflineAlertEnabled;
                }
            }
            else
            {
                tok = GetDraftBotToken();
                chat = (_txtTgChatId.Text ?? string.Empty).Trim();
                string rawAdminIds = _txtTgAdminIds != null ? _txtTgAdminIds.Text : string.Empty;
                if (!ValidateTelegramAdminIdsDraftUi(rawAdminIds, out adminIds))
                {
                    ModernDialog.ShowWarn(this, "ID Admin Tidak Valid", "ID Admin harus berupa User ID Telegram (contoh: 123456789), bukan @username.");
                    return;
                }
                wh = (_txtWebhookUrl.Text ?? string.Empty).Trim();
                bool hasTgTargetSave = tok.Length > 0 && (chat.Length > 0 || adminIds.Length > 0);
                if (_tgTextDirtyByUser && (hasTgTargetSave || wh.Length > 0))
                {
                    if ((_currentState == null || !_currentState.NotifyEnabled) && !_notifyEnabledDraft) en = true;
                }
                if (en && tgBot && tok.Length > 0 && chat.Length == 0 && adminIds.Length == 0)
                {
                    ModernDialog.ShowWarn(this, "Chat ID / ID Admin Belum Diisi", "Isi Chat ID Grup atau ID Admin Bot Telegram terlebih dahulu.");
                    return;
                }
            }

            string prevRole = _currentState != null ? UsbEngine.NormalizeFleetRole(_currentState.FleetRole) : "Standalone";
            bool roleChanged = !string.Equals(prevRole, role, StringComparison.OrdinalIgnoreCase);
            string prevHubUrl = _currentState != null ? (_currentState.FleetHubUrl ?? string.Empty).Trim() : string.Empty;
            string prevFleetKey = _currentState != null ? (_currentState.FleetSecretKey ?? string.Empty).Trim() : string.Empty;
            bool agentEndpointChanged = !string.Equals(prevHubUrl, (hubUrl ?? string.Empty).Trim(), StringComparison.OrdinalIgnoreCase) ||
                                        !string.Equals(prevFleetKey, (fleetKey ?? string.Empty).Trim(), StringComparison.Ordinal);

            if (prevRole == "Agent" && (role != "Agent" || agentEndpointChanged) && _engine.IsAgentWithoutPin())
            {
                ModernDialog.ShowWarn(this, "Akses Ditolak", "PC Klien ini dikelola Server LAN. Aktifkan PIN Pengaman di PC Server untuk mengubah peran, alamat Server, atau kunci koneksi.");
                return;
            }
            if (prevRole == "Coordinator" && role != "Coordinator")
            {
                if (!ModernDialog.Confirm(
                    this,
                    "Keluar dari Mode Server?",
                    "Layanan Server LAN di PC ini akan berhenti dan semua PC Klien akan terputus. Lanjutkan?"))
                {
                    return;
                }
            }
            if (prevRole != "Agent" && role == "Agent")
            {
                if (!ModernDialog.Confirm(
                    this,
                    "Aktifkan Mode Klien?",
                    "Setelah disetujui PC Server, pengaturan PIN, Whitelist, Blacklist, Jadwal, dan Pengaturan Sistem di PC ini akan otomatis mengikuti PC Server. Lanjutkan?"))
                {
                    return;
                }
            }

            if (_isBusy || (!_isSelfTest && (_securityLocked || IsLockedAgentManagedUi()))) return;
            if (prevRole == "Coordinator" && role != "Coordinator")
            {
                CancelClientPolicyPendingAutoSaves();
                _cpSelectedGroup = string.Empty;
            }
            if (prevRole != "Agent" && role == "Agent")
            {
                CancelLocalAutomationPendingAutoSaves();
            }
            if (_tgAutoSaveTimer != null) _tgAutoSaveTimer.Stop();
            Interlocked.Increment(ref _tgAutoSaveGen);
            _tgExplicitSaveInFlight = true;

            string doneMsg = role == "Coordinator"
                ? (roleChanged ? "Mode Server LAN aktif" : "Pengaturan Server LAN disimpan")
                : (role == "Agent"
                    ? (roleChanged ? "Mode Klien aktif · menunggu izin di Server / Telegram" : "Pengaturan PC Klien disimpan")
                    : (roleChanged ? "Mode Mandiri aktif" : "Pengaturan disimpan"));
            bool switchedToServer = (roleChanged && role == "Coordinator");
            RunAsyncWithPopupAwareCallback(
                "Menyimpan...",
                delegate { lock (_autoSaveBgLock) { _engine.SaveFleetAndNotifyConfig(role, pcAlias, pcGroup, hubPort, hubUrl, fleetKey, en, shot, cam, bootNotify, tgBot, tok, chat, wh, adminIds, offlineAlert); } },
                doneMsg,
                delegate(bool canShowPopups)
                {
                    _suppressNotifyEvents = true;
                    try
                    {
                        if (_txtPcGroup != null) _txtPcGroup.Text = pcGroup;
                        if (_txtPcAlias != null) _txtPcAlias.Text = pcAlias;
                        if (_txtTgAdminIds != null) _txtTgAdminIds.Text = adminIds;
                        if (_txtAgentHubUrl != null && role == "Agent") _txtAgentHubUrl.Text = hubUrl;
                    }
                    finally { _suppressNotifyEvents = false; }
                    _notifyDirtyByUser = false;
                    _tgTextDirtyByUser = false;
                    _netTextDirtyByUser = false;
                    _tgAutoSavePending = false;
                    if (_currentState != null) BindDashboardState(_currentState);
                    else RefreshNotifySegment();
                    if (switchedToServer)
                    {
                        SwitchTab(TabClients);
                        RefreshFleetClientsFromLiveHub();
                    }
                });
        }

        private void OnTestNotificationClick(object sender, RoutedEventArgs e)
        {
            string tok = GetDraftBotToken();
            string chat = (_txtTgChatId.Text ?? string.Empty).Trim();
            string rawAdminIds = _txtTgAdminIds != null ? _txtTgAdminIds.Text : string.Empty;
            string adminIds;
            if (!ValidateTelegramAdminIdsDraftUi(rawAdminIds, out adminIds))
            {
                ModernDialog.ShowWarn(this, "ID Admin Tidak Valid", "ID Admin harus berupa User ID Telegram (contoh: 123456789), bukan @username.");
                return;
            }
            if (_isBusy || (!_isSelfTest && (_securityLocked || IsLockedAgentManagedUi()))) return;
            bool hadPendingTg = (_tgAutoSaveTimer != null && _tgAutoSaveTimer.IsEnabled) || _tgAutoSavePending || _tgTextDirtyByUser;
            if (_tgAutoSaveTimer != null) _tgAutoSaveTimer.Stop();
            Interlocked.Increment(ref _tgAutoSaveGen);
            _tgExplicitSaveInFlight = true;
            string wh = (_txtWebhookUrl.Text ?? string.Empty).Trim();
            // Use SAVED network role & identity so Tes Kirim never accidentally commits unsaved LAN role drafts
            string role = (_currentState != null && !string.IsNullOrEmpty(_currentState.FleetRole))
                ? UsbEngine.NormalizeFleetRole(_currentState.FleetRole)
                : "Standalone";
            string pcAlias = _currentState != null ? (_currentState.PcAlias ?? string.Empty) : string.Empty;
            string pcGroup = _currentState != null ? (_currentState.PcGroupName ?? string.Empty) : string.Empty;
            int hubPort = (_currentState != null && _currentState.FleetHubPort > 0) ? _currentState.FleetHubPort : 47821;
            string hubUrl = _currentState != null ? (_currentState.FleetHubUrl ?? string.Empty) : string.Empty;
            string fleetKey = _currentState != null ? (_currentState.FleetSecretKey ?? string.Empty) : string.Empty;
            bool includeShot = _shotOnViolationDraft;
            bool cam = _webcamOnViolationDraft;
            bool bootNotify = _bootNotifyDraft;
            bool tgBot = _tgRemoteDraft;
            bool offlineAlert = _offlineAlertDraft;
            bool keepNetDirty = _netTextDirtyByUser || !string.Equals(_fleetRoleDraft, role, StringComparison.OrdinalIgnoreCase);
            string resolvedChat = null;
            string errMsg = null;

            RunAsyncWithPopupAwareCallback(
                "Mengirim tes...",
                delegate
                {
                    string resId, err;
                    if (_engine.SendTestNotification(tok, chat, adminIds, wh, includeShot, out resId, out err))
                    {
                        resolvedChat = !string.IsNullOrEmpty(resId) ? resId : chat;
                        lock (_autoSaveBgLock)
                        {
                            _engine.SaveFleetAndNotifyConfig(role, pcAlias, pcGroup, hubPort, hubUrl, fleetKey, true, includeShot, cam, bootNotify, tgBot, tok, resolvedChat, wh, adminIds, offlineAlert);
                        }
                    }
                    else
                    {
                        errMsg = err;
                    }
                },
                "",
                delegate(bool canShowPopups)
                {
                    if (!string.IsNullOrEmpty(errMsg))
                    {
                        if (hadPendingTg) QueueAutoSaveTelegram(600);
                        if (canShowPopups) ModernDialog.ShowWarn(this, "Gagal Mengirim", errMsg);
                    }
                    else
                    {
                        _suppressNotifyEvents = true;
                        try
                        {
                            if (!string.IsNullOrEmpty(tok)) SetDraftBotToken(tok);
                            if (!string.IsNullOrEmpty(resolvedChat)) _txtTgChatId.Text = resolvedChat;
                        }
                        finally { _suppressNotifyEvents = false; }
                        _notifyEnabledDraft = true;
                        _notifyDirtyByUser = keepNetDirty;
                        _tgTextDirtyByUser = false;
                        _tgAutoSavePending = false;
                        RefreshNotifySegment();

                        bool wasAutoResolved = !string.IsNullOrEmpty(resolvedChat) && !string.Equals(resolvedChat, chat, StringComparison.OrdinalIgnoreCase);
                        string cmdHint = role == "Coordinator"
                            ? "Ketik /pc di Telegram untuk memantau semua PC."
                            : "Ketik /panel di Telegram untuk membuka kendali PC ini.";
                        string extraNote = wasAutoResolved
                            ? string.Format("\n\nChat ID ({0}) terdeteksi dan disimpan.", resolvedChat)
                            : ("\n\nPengaturan tersimpan. " + cmdHint);
                        if (canShowPopups)
                        {
                            ModernDialog.ShowSuccess(this, "Terkirim", (includeShot
                                ? "Pesan tes beserta foto layar terkirim."
                                : "Pesan tes berhasil dikirim.") + extraNote);
                        }
                    }
                });
        }

        private void OnExportLogsCsvClick(object sender, RoutedEventArgs e)
        {
            int preHideGen = _securityHideGen;
            SaveFileDialog sfd = new SaveFileDialog
            {
                Title = "Ekspor Log ke CSV",
                Filter = "File CSV (*.csv)|*.csv",
                FileName = "log_usblock_" + DateTime.Now.ToString("yyyyMMdd_HHmm") + ".csv"
            };
            if (sfd.ShowDialog(this) != true) return;
            if (_securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;

            string path = sfd.FileName;
            int rows = 0;
            RunAsyncWithCallback(
                "Mengekspor...",
                delegate { rows = _engine.ExportLogsCsv(path); },
                "",
                delegate
                {
                    ShowTransientNotice(string.Format("{0} baris diekspor ke {1}", rows, Path.GetFileName(path)), UiTheme.TextMuted, true);
                });
        }

        private void OnExportHistoryCsvClick(object sender, RoutedEventArgs e)
        {
            int preHideGen = _securityHideGen;
            SaveFileDialog sfd = new SaveFileDialog
            {
                Title = "Ekspor Riwayat Forensik USB ke CSV",
                Filter = "File CSV (*.csv)|*.csv",
                FileName = "riwayat_usb_" + DateTime.Now.ToString("yyyyMMdd_HHmm") + ".csv"
            };
            if (sfd.ShowDialog(this) != true) return;
            if (_securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;

            string path = sfd.FileName;
            int rows = 0;
            RunAsyncWithCallback(
                "Mengekspor riwayat...",
                delegate { rows = _engine.ExportUsbHistoryCsv(path); },
                "",
                delegate
                {
                    ShowTransientNotice(string.Format("{0} perangkat diekspor ke {1}", rows, Path.GetFileName(path)), UiTheme.TextMuted, true);
                });
        }

        private void OnBlacklistFromHistoryClick(object sender, RoutedEventArgs e)
        {
            if (!CanMutateLocalDevicesInCurrentRole()) return;
            ListBoxItem lbi = _lstUsbHistory != null ? (_lstUsbHistory.SelectedItem as ListBoxItem) : null;
            UsbHistoryItem hi = lbi != null ? (lbi.Tag as UsbHistoryItem) : null;
            if (hi == null) return;

            string scope = !string.IsNullOrEmpty(hi.SerialNumber) ? "Serial" : "Model";
            string scopeDesc = scope == "Serial" ? ("Serial " + hi.SerialNumber) : ("Model " + hi.HardwareId);
            if (_currentState != null && _currentState.MasterKeys != null)
            {
                for (int mkIdx = 0; mkIdx < _currentState.MasterKeys.Count; mkIdx++)
                {
                    MasterKeyItem mkItem = _currentState.MasterKeys[mkIdx];
                    if (mkItem == null) continue;
                    bool sameHw = !string.IsNullOrEmpty(mkItem.HardwareId) && !string.IsNullOrEmpty(hi.HardwareId) &&
                                  string.Equals(mkItem.HardwareId, hi.HardwareId, StringComparison.OrdinalIgnoreCase);
                    bool sameSn = !string.IsNullOrEmpty(mkItem.Serial) && !string.IsNullOrEmpty(hi.SerialNumber) &&
                                  string.Equals(mkItem.Serial, hi.SerialNumber, StringComparison.OrdinalIgnoreCase);
                    if (sameSn || (sameHw && (string.IsNullOrEmpty(mkItem.Serial) || string.IsNullOrEmpty(hi.SerialNumber) || scope == "Model")))
                    {
                        ModernDialog.ShowWarn(this, "Kunci Admin", "Perangkat ini terdaftar sebagai Kunci Admin. Hapus dulu sebelum dimasukkan ke Blacklist.");
                        return;
                    }
                }
            }

            bool isCli = IsClientRoleActive();
            string histConfirm = isCli
                ? string.Format("Blokir permanen '{0}' ({1}) lokal di PC ini?\r\n\r\nPerangkat langsung ditolak setiap dicolokkan meski mode PC Terbuka atau masuk Whitelist Server.", hi.Name, scopeDesc)
                : string.Format("Blokir permanen '{0}' ({1})?\r\n\r\nPerangkat ini akan langsung ditolak setiap kali dicolokkan meskipun mode PC Terbuka.", hi.Name, scopeDesc);
            if (!ModernDialog.Confirm(
                this,
                isCli ? "Blacklist Lokal dari Riwayat USB" : "Blacklist dari Riwayat USB",
                histConfirm))
            {
                return;
            }

            string nm = hi.Name;
            string hw = hi.HardwareId;
            string sn = hi.SerialNumber;
            string histReason = isCli ? "Diblokir lokal dari Riwayat USB Klien" : "Diblokir dari Riwayat USB";
            bool addedBl = false;
            RunAsyncWithCallback(
                isCli ? "Menambah Blacklist lokal..." : "Menambahkan ke Blacklist...",
                delegate { addedBl = _engine.AddBlacklistFromMetadata(nm, hw, sn, string.Empty, scope, histReason); },
                string.Empty,
                delegate
                {
                    if (addedBl) ShowTransientNotice((isCli ? "Blacklist lokal ditambah: " : "Masuk Blacklist: ") + nm, UiTheme.GreenFg, true);
                    else ShowTransientNotice("Perangkat sudah ada di Blacklist atau dilindungi", UiTheme.AmberFg, true);
                });
        }

        private void OnRestoreQuarantineClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            ListBoxItem lbi = _lstQuarantine != null ? (_lstQuarantine.SelectedItem as ListBoxItem) : null;
            QuarantineItem qi = lbi != null ? (lbi.Tag as QuarantineItem) : null;
            if (qi == null) return;

            int preHideGen = _securityHideGen;
            SaveFileDialog sfd = new SaveFileDialog
            {
                Title = "Pulihkan File Karantina ke Lokasi...",
                Filter = "Semua File (*.*)|*.*",
                FileName = qi.OriginalName
            };
            if (!string.IsNullOrEmpty(qi.OriginalPath))
            {
                try
                {
                    string origDir = Path.GetDirectoryName(qi.OriginalPath);
                    if (!string.IsNullOrEmpty(origDir) && Directory.Exists(origDir))
                    {
                        sfd.InitialDirectory = origDir;
                    }
                }
                catch { }
            }
            if (sfd.ShowDialog(this) != true) return;
            if (_securityLocked || !IsVisible || _securityHideGen != preHideGen || _engine.IsAgentWithoutPin()) return;

            string dest = sfd.FileName;
            string qf = qi.QuarantineFileName;
            string err = null;
            bool ok = false;

            RunAsyncWithCallback(
                "Memulihkan file...",
                delegate { ok = _engine.RestoreQuarantineItem(qf, dest, out err); },
                "",
                delegate
                {
                    if (ok) ShowTransientNotice("File dipulihkan ke " + Path.GetFileName(dest), UiTheme.GreenFg, true);
                    else ModernDialog.ShowWarn(this, "Gagal Memulihkan", err ?? "Gagal memulihkan file.");
                });
        }

        private void OnDeleteQuarantineClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            ListBoxItem lbi = _lstQuarantine != null ? (_lstQuarantine.SelectedItem as ListBoxItem) : null;
            QuarantineItem qi = lbi != null ? (lbi.Tag as QuarantineItem) : null;
            if (qi == null) return;
            if (!ModernDialog.Confirm(this, "Hapus Permanen", "Hapus permanen '" + qi.OriginalName + "' dari karantina?")) return;

            string qf = qi.QuarantineFileName;
            RunAsync("Menghapus file...", delegate { _engine.DeleteQuarantineItem(qf); }, "File karantina dihapus");
        }

        private void OnClearQuarantineClick(object sender, RoutedEventArgs e)
        {
            if (IsClientRoleActive()) return;
            if (!ModernDialog.Confirm(this, "Kosongkan Karantina", "Hapus permanen semua file di karantina?")) return;
            RunAsync("Mengosongkan karantina...", delegate { _engine.ClearAllQuarantine(); }, "Karantina dikosongkan");
        }

        // V10-M11: Align RunAsync entry lock with BindDashboardState so un-enrolled Pending Agents can still complete initial setup (fail-closed if state is null)
        internal static bool ShouldBlockAgentWithoutPinUi(bool isAgentWithoutPin, DashboardState state)
        {
            if (!isAgentWithoutPin) return false;
            if (state == null) return true;
            return string.Equals(state.EnrollmentStatus, "Approved", StringComparison.OrdinalIgnoreCase) ||
                   !string.IsNullOrEmpty(state.HubPolicyHash);
        }

        private bool IsLockedAgentManagedUi()
        {
            return _engine != null && ShouldBlockAgentWithoutPinUi(_engine.IsAgentWithoutPin(), _currentState);
        }

        private void RunAsync(string busyMsg, Action bgWork, string doneMsg)
        {
            RunAsyncWithPopupAwareCallback(busyMsg, bgWork, doneMsg, null);
        }

        private void RunAsyncWithCallback(string busyMsg, Action bgWork, string doneMsg, Action uiAfterDone)
        {
            RunAsyncWithPopupAwareCallback(
                busyMsg,
                bgWork,
                doneMsg,
                uiAfterDone == null ? (Action<bool>)null : delegate(bool canShowPopups) { if (canShowPopups) uiAfterDone(); });
        }

        private void RunAsyncWithPopupAwareCallback(string busyMsg, Action bgWork, string doneMsg, Action<bool> uiAfterDoneWithPopupFlag)
        {
            if (_isBusy) return;
            // V9-H14 / V10-M11: Block starting new work whenever window is security-locked or an enrolled/synced Agent has Client PIN disabled
            if (!_isSelfTest && (_securityLocked || IsLockedAgentManagedUi())) return;
            _isBusy = true;
            IsEnabled = false;
            ShowTransientNotice(busyMsg, UiTheme.TextMuted, false);

            Task.Factory.StartNew(delegate
            {
                Exception error = null;
                DashboardState fresh = null;
                try
                {
                    bgWork();
                    fresh = _engine.GetDashboardData();
                }
                catch (Exception ex)
                {
                    error = ex;
                }

                Dispatcher.BeginInvoke(new Action(delegate
                {
                    _isBusy = false;
                    _tgExplicitSaveInFlight = false;
                    if (_isClosingOrDisposed) return;
                    IsEnabled = true;
                    if (error != null)
                    {
                        bool canShowErr = _isSelfTest || (!_securityLocked && !_securityHidePending && IsVisible);
                        ShowTransientNotice("Gagal", UiTheme.RedFg, true);
                        if (canShowErr) ModernDialog.ShowError(this, "Gagal", error.Message);
                    }
                    else
                    {
                        if (fresh != null) BindDashboardState(fresh);
                        // V11-M9: Evaluate canShowPopups AFTER BindDashboardState(fresh) in case Server disabled Client PIN mid-call and triggered RequestSecurityHide()!
                        bool canShowPopups = _isSelfTest || (!_securityLocked && !_securityHidePending && IsVisible);
                        ShowTransientNotice(doneMsg, UiTheme.TextMuted, true);
                        if (uiAfterDoneWithPopupFlag != null) uiAfterDoneWithPopupFlag(canShowPopups);
                    }
                }));
            });
        }
    }
}
