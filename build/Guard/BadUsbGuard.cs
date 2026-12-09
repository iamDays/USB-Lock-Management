// Guard/BadUsbGuard.cs - Low-Level Keyboard Hook Anti-BadUSB Injection Protection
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
    internal sealed class BadUsbGuard : IDisposable
    {
        private const long NewHidGraceWindowMs = 45000L;
        private const uint LLKHF_INJECTED = 0x00000010U;

        private readonly UsbEngine _engine;
        private readonly Action<string> _onAttackBlocked;
        private readonly Action _onExternalAttackDetected;
        private readonly Action<bool> _onExternalAttackDetectedWithRule;
        private readonly NativeWin32.LowLevelKeyboardProc _hookProc;
        private IntPtr _hookHandle = IntPtr.Zero;

        private readonly HashSet<string> _initialBootBaselineHidIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _baselineUsbHidIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, long> _pendingNewHidFirstSeenMs = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _blockedBadUsbIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private volatile bool _hasNewUsbHid;
        private long _newHidPluggedTickMs;
        private long _hotArmedUntilTickMs;
        private long _swallowUntilTickMs;
        private uint _heldVkCode;
        private long _lastKeyTickMs;
        private long _lastLauncherTickMs;
        private bool _lastLauncherWasStrongChord;
        private readonly long[] _ringTicks = new long[24];
        private int _ringHead;
        private int _ringCount;
        private readonly char[] _burstChars = new char[96];
        private int _burstCharLen;
        private int _handlingAttack;
        private int _topoScanBusy;
        private int _topoRescanPending;
        private volatile bool _sawLockedDesktop;
        private int _promoteExpiredBusy;

        public BadUsbGuard(UsbEngine engine, Action<string> onAttackBlocked)
            : this(engine, onAttackBlocked, (Action<bool>)null)
        {
        }

        public BadUsbGuard(UsbEngine engine, Action<string> onAttackBlocked, Action onExternalAttackDetected)
        {
            _engine = engine;
            _onAttackBlocked = onAttackBlocked;
            _onExternalAttackDetected = onExternalAttackDetected;
            _hookProc = HookCallback;
        }

        public BadUsbGuard(UsbEngine engine, Action<string> onAttackBlocked, Action<bool> onExternalAttackDetectedWithRule)
        {
            _engine = engine;
            _onAttackBlocked = onAttackBlocked;
            _onExternalAttackDetectedWithRule = onExternalAttackDetectedWithRule;
            _hookProc = HookCallback;
        }

        public bool IsHookActive { get { return _hookHandle != IntPtr.Zero; } }

        public void SyncProtectionState(bool enabled)
        {
            if (enabled)
            {
                if (_hookHandle == IntPtr.Zero)
                {
                    CaptureBaselineTopology();
                    try
                    {
                        using (System.Diagnostics.Process curProc = System.Diagnostics.Process.GetCurrentProcess())
                        using (System.Diagnostics.ProcessModule curMod = curProc.MainModule)
                        {
                            IntPtr hMod = NativeWin32.GetModuleHandleW(curMod != null ? curMod.ModuleName : null);
                            _hookHandle = NativeWin32.SetWindowsHookEx(NativeWin32.WH_KEYBOARD_LL, _hookProc, hMod, 0);
                        }
                    }
                    catch { }
                }
            }
            else
            {
                UninstallHook();
            }
        }

        private HashSet<string> ScanUsbHidRootsInternal()
        {
            return _engine != null ? _engine.GetPresentUsbHidRootIds() : UsbEngine.ScanPresentUsbHidRootIdsStatic();
        }

        public void CaptureBaselineTopology()
        {
            try
            {
                HashSet<string> cur = ScanUsbHidRootsInternal();
                lock (_baselineUsbHidIds)
                {
                    _initialBootBaselineHidIds.Clear();
                    _baselineUsbHidIds.Clear();
                    _pendingNewHidFirstSeenMs.Clear();
                    foreach (string id in cur)
                    {
                        if (!_blockedBadUsbIds.Contains(id))
                        {
                            _initialBootBaselineHidIds.Add(id);
                            _baselineUsbHidIds.Add(id);
                        }
                    }
                }
                Interlocked.Exchange(ref _newHidPluggedTickMs, 0);
                Interlocked.Exchange(ref _hotArmedUntilTickMs, 0);
                _hasNewUsbHid = false;
            }
            catch { }
        }

        // V15-H6 / V16-H5: Arm Rules #1/#2 immediately when Service spawns SessionHelper while a pre-login USB HID is still inside the 45s grace window
        public void MarkRecentNewHidWindow()
        {
            long nowMs = (long)NativeWin32.GetTickCount64();
            Interlocked.Exchange(ref _newHidPluggedTickMs, nowMs);
            Interlocked.Exchange(ref _hotArmedUntilTickMs, nowMs + NewHidGraceWindowMs);
            _hasNewUsbHid = true;
        }

        internal HashSet<string> GetRule3InitialBaselineForTest()
        {
            lock (_baselineUsbHidIds)
            {
                return new HashSet<string>(_initialBootBaselineHidIds, StringComparer.OrdinalIgnoreCase);
            }
        }

        internal void MarkPendingAsBlockedForTest()
        {
            lock (_baselineUsbHidIds)
            {
                foreach (string id in _pendingNewHidFirstSeenMs.Keys)
                {
                    _blockedBadUsbIds.Add(id);
                }
            }
        }

        internal void ProcessTopologySnapshotForTest(HashSet<string> cur, long nowMs, out bool hasRecentPendingOut, out HashSet<string> baselineCopyOut)
        {
            ProcessTopologySnapshot(cur, nowMs);
            lock (_baselineUsbHidIds)
            {
                baselineCopyOut = new HashSet<string>(_baselineUsbHidIds, StringComparer.OrdinalIgnoreCase);
            }
            hasRecentPendingOut = _hasNewUsbHid && (nowMs - Interlocked.Read(ref _newHidPluggedTickMs)) <= NewHidGraceWindowMs;
        }

        // V21-H3: Track Win+L / desktop lock transitions so lock duration never drains the 45s armed window or promotes pending BadUSB on first keystroke
        public void NotifySessionLockState(bool isLocked)
        {
            if (isLocked)
            {
                _sawLockedDesktop = true;
            }
            else
            {
                ResetPendingHidTimestamps();
            }
        }

        // V19-M7 / V21-H3: Reset pending HID timestamps AND pre-login --badusb-hot window on SessionUnlock so BadUSB plugged before login or during Win+L gets a fresh 45s armed window
        public void ResetPendingHidTimestamps()
        {
            ResetPendingHidTimestampsAt((long)NativeWin32.GetTickCount64());
        }

        internal void ResetPendingHidTimestampsAt(long nowMs)
        {
            _sawLockedDesktop = false;
            lock (_baselineUsbHidIds)
            {
                bool hadHot = Interlocked.Read(ref _hotArmedUntilTickMs) > 0L;
                if (_pendingNewHidFirstSeenMs.Count > 0)
                {
                    List<string> keys = new List<string>(_pendingNewHidFirstSeenMs.Keys);
                    for (int i = 0; i < keys.Count; i++) _pendingNewHidFirstSeenMs[keys[i]] = nowMs;
                    Interlocked.Exchange(ref _newHidPluggedTickMs, nowMs);
                    _hasNewUsbHid = true;
                }
                if (hadHot)
                {
                    Interlocked.Exchange(ref _hotArmedUntilTickMs, nowMs + NewHidGraceWindowMs);
                    Interlocked.Exchange(ref _newHidPluggedTickMs, nowMs);
                    _hasNewUsbHid = true;
                }
            }
        }

        internal bool EvaluateHookRecentNewHidForTest(long nowMs, out bool promotedAttemptedOut)
        {
            promotedAttemptedOut = false;
            long newHidAt = Interlocked.Read(ref _newHidPluggedTickMs);
            long hotUntil = Interlocked.Read(ref _hotArmedUntilTickMs);
            bool recentNewHid = _hasNewUsbHid && ((nowMs - newHidAt) <= NewHidGraceWindowMs || nowMs <= hotUntil);
            if (_sawLockedDesktop && (_hasNewUsbHid || hotUntil > 0L))
            {
                ResetPendingHidTimestampsAt(nowMs);
                return true;
            }
            if (_hasNewUsbHid && !recentNewHid)
            {
                promotedAttemptedOut = true;
            }
            return recentNewHid;
        }

        private void PromoteExpiredPendingHids(long nowMs)
        {
            string deskName;
            bool desktopLocked = NativeWin32.IsInputDesktopLockedOrNonDefault(out deskName);
            if (desktopLocked)
            {
                _sawLockedDesktop = true;
                return;
            }
            if (_sawLockedDesktop)
            {
                ResetPendingHidTimestampsAt(nowMs);
                return;
            }
            HashSet<string> liveStarted = null;
            try { liveStarted = ScanUsbHidRootsInternal(); } catch { }
            lock (_baselineUsbHidIds)
            {
                long hotUntil = Interlocked.Read(ref _hotArmedUntilTickMs);
                if (hotUntil > 0L && nowMs > hotUntil)
                {
                    Interlocked.Exchange(ref _hotArmedUntilTickMs, 0L);
                    hotUntil = 0L;
                }
                if (_pendingNewHidFirstSeenMs.Count == 0)
                {
                    _hasNewUsbHid = (hotUntil > 0L && nowMs <= hotUntil);
                    return;
                }
                List<string> expired = null;
                long newestActive = 0;
                foreach (KeyValuePair<string, long> kv in _pendingNewHidFirstSeenMs)
                {
                    if ((nowMs - kv.Value) > NewHidGraceWindowMs)
                    {
                        if (expired == null) expired = new List<string>();
                        expired.Add(kv.Key);
                    }
                    else if (kv.Value > newestActive)
                    {
                        newestActive = kv.Value;
                    }
                }
                if (expired != null)
                {
                    for (int i = 0; i < expired.Count; i++)
                    {
                        string expId = expired[i];
                        _pendingNewHidFirstSeenMs.Remove(expId);
                        if (!_blockedBadUsbIds.Contains(expId) && (liveStarted == null || liveStarted.Contains(expId)))
                        {
                            _baselineUsbHidIds.Add(expId);
                        }
                    }
                }
                if (newestActive > 0)
                {
                    Interlocked.Exchange(ref _newHidPluggedTickMs, newestActive);
                    _hasNewUsbHid = true;
                }
                else
                {
                    _hasNewUsbHid = (hotUntil > 0L && nowMs <= hotUntil);
                }
            }
        }

        private void ProcessTopologySnapshot(HashSet<string> cur, long nowMs)
        {
            if (cur == null) cur = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string deskName;
            bool desktopLocked = NativeWin32.IsInputDesktopLockedOrNonDefault(out deskName);
            if (desktopLocked) _sawLockedDesktop = true;
            bool pausePromotion = desktopLocked || _sawLockedDesktop;
            lock (_baselineUsbHidIds)
            {
                // 1. Remove unplugged devices from pending map, and promote ONLY while unlocked desktop is active (>45s)
                List<string> toDrop = null;
                List<string> toPromote = null;
                foreach (KeyValuePair<string, long> kv in _pendingNewHidFirstSeenMs)
                {
                    if (!cur.Contains(kv.Key))
                    {
                        if (toDrop == null) toDrop = new List<string>();
                        toDrop.Add(kv.Key);
                    }
                    else if (!pausePromotion && (nowMs - kv.Value) > NewHidGraceWindowMs)
                    {
                        if (!_blockedBadUsbIds.Contains(kv.Key))
                        {
                            if (toPromote == null) toPromote = new List<string>();
                            toPromote.Add(kv.Key);
                        }
                    }
                }
                if (toDrop != null)
                {
                    for (int i = 0; i < toDrop.Count; i++) _pendingNewHidFirstSeenMs.Remove(toDrop[i]);
                }
                if (toPromote != null)
                {
                    for (int i = 0; i < toPromote.Count; i++)
                    {
                        _pendingNewHidFirstSeenMs.Remove(toPromote[i]);
                        _baselineUsbHidIds.Add(toPromote[i]);
                    }
                }

                // 2. Register brand-new HID devices with their own exact first-seen timestamp
                foreach (string id in cur)
                {
                    if (!_baselineUsbHidIds.Contains(id) && !_pendingNewHidFirstSeenMs.ContainsKey(id))
                    {
                        _pendingNewHidFirstSeenMs[id] = nowMs;
                    }
                }

                // 3. Recompute newest active pending timestamp (brand-new BadUSB ALWAYS refreshes the 45s window!)
                long newestActive = 0;
                foreach (KeyValuePair<string, long> kv in _pendingNewHidFirstSeenMs)
                {
                    if (kv.Value > newestActive) newestActive = kv.Value;
                }
                long hotUntilTopo = Interlocked.Read(ref _hotArmedUntilTickMs);
                if (!pausePromotion && hotUntilTopo > 0L && nowMs > hotUntilTopo)
                {
                    Interlocked.Exchange(ref _hotArmedUntilTickMs, 0L);
                    hotUntilTopo = 0L;
                }
                if (newestActive > 0)
                {
                    Interlocked.Exchange(ref _newHidPluggedTickMs, newestActive);
                    _hasNewUsbHid = true;
                }
                else
                {
                    _hasNewUsbHid = (hotUntilTopo > 0L && (pausePromotion || nowMs <= hotUntilTopo));
                }
            }
        }

        public void NotifyUsbTopologyChanged()
        {
            if (_hookHandle == IntPtr.Zero) return;
            Interlocked.Exchange(ref _topoRescanPending, 1);
            if (Interlocked.CompareExchange(ref _topoScanBusy, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    while (Interlocked.Exchange(ref _topoRescanPending, 0) == 1)
                    {
                        HashSet<string> cur = ScanUsbHidRootsInternal();
                        long nowMs = (long)NativeWin32.GetTickCount64();
                        ProcessTopologySnapshot(cur, nowMs);
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _topoScanBusy, 0);
                    if (Interlocked.CompareExchange(ref _topoRescanPending, 0, 0) == 1)
                    {
                        NotifyUsbTopologyChanged();
                    }
                }
            });
        }

        public static bool EvaluateBurstForTest(int[] intervalsMs, bool hasNewUsbHid)
        {
            if (intervalsMs == null || intervalsMs.Length == 0) return false;
            List<long> ticks = new List<long>();
            long t = 1000;
            ticks.Add(t);
            for (int i = 0; i < intervalsMs.Length; i++)
            {
                t += Math.Max(0, intervalsMs[i]);
                ticks.Add(t);
            }
            int count = ticks.Count;
            if (hasNewUsbHid && count >= 10)
            {
                long span10 = ticks[count - 1] - ticks[count - 10];
                if (span10 <= 220) return true;
            }
            if (count >= 18)
            {
                long span18 = ticks[count - 1] - ticks[count - 18];
                if (span18 <= 90) return true;
            }
            return false;
        }

        private static readonly string[] BadUsbCommandTokens = new string[]
        {
            "powershell", "pwsh", "cmd.exe", "cmd /c", "cmd /k", "cmd /r",
            "mshta", "wscript", "cscript", "certutil", "rundll32", "regsvr32",
            "bitsadmin", "schtasks", "net user", "net localgroup",
            "reg add", "reg delete", "regedit", "taskkill", "bcdedit", "vssadmin",
            "sc create", "sc config", "sc stop", "sc delete",
            "iex(", "iex ", "irm ", "invoke-expression", "invoke-webrequest",
            "downloadstring", "downloadfile", "start-process",
            "encodedcommand", " -enc ", " -e ", "-w hidden", "-windowstyle",
            "-ep bypass", "-executionpolicy", "curl ", "wget ", "whoami",
            "bash -c", "wsl ", "python -c"
        };

        private static bool IsPureModifierOrLockKey(uint vk)
        {
            return vk == 0x10 || vk == 0xA0 || vk == 0xA1 || // Shift
                   vk == 0x11 || vk == 0xA2 || vk == 0xA3 || // Ctrl
                   vk == 0x12 || vk == 0xA4 || vk == 0xA5 || // Alt
                   vk == 0x14 || vk == 0x90 || vk == 0x91;   // Caps/Num/Scroll Lock
        }

        private static char MapVkToAsciiForBadUsb(uint vk, bool shiftDown)
        {
            if (vk >= 0x41 && vk <= 0x5A) return (char)('a' + (vk - 0x41));
            if (vk >= 0x30 && vk <= 0x39)
            {
                if (!shiftDown) return (char)('0' + (vk - 0x30));
                const string shiftedNums = ")!@#$%^&*(";
                return shiftedNums[(int)(vk - 0x30)];
            }
            if (vk >= 0x60 && vk <= 0x69) return (char)('0' + (vk - 0x60));
            switch (vk)
            {
                case 0x20: return ' ';
                case 0x0D: return '\n';
                case 0x09: return '\t';
                case 0xBD: return shiftDown ? '_' : '-';
                case 0x6D: return '-';
                case 0xBB: return shiftDown ? '+' : '=';
                case 0x6B: return '+';
                case 0xBF: return shiftDown ? '?' : '/';
                case 0x6F: return '/';
                case 0xBE: return shiftDown ? '>' : '.';
                case 0x6E: return '.';
                case 0xBC: return shiftDown ? '<' : ',';
                case 0xBA: return shiftDown ? ':' : ';';
                case 0xDC: return shiftDown ? '|' : '\\';
                case 0xDE: return shiftDown ? '"' : '\'';
                default: return '\0';
            }
        }

        internal static bool ContainsBadUsbCommandSignature(string text)
        {
            if (string.IsNullOrEmpty(text) || text.Length < 4) return false;
            string lower = text.ToLowerInvariant();
            for (int i = 0; i < BadUsbCommandTokens.Length; i++)
            {
                if (lower.IndexOf(BadUsbCommandTokens[i], StringComparison.Ordinal) >= 0) return true;
            }
            // URL piped into shell or direct executable/script fetch in a machine-speed burst (normal QR URLs like https://toko.id/inv/123 stay allowed!)
            int httpIdx = lower.IndexOf("http://", StringComparison.Ordinal);
            if (httpIdx < 0) httpIdx = lower.IndexOf("https://", StringComparison.Ordinal);
            if (httpIdx >= 0)
            {
                if (lower.IndexOf('|', httpIdx) >= 0 ||
                    lower.IndexOf(".ps1", httpIdx, StringComparison.Ordinal) >= 0 ||
                    lower.IndexOf(".bat", httpIdx, StringComparison.Ordinal) >= 0 ||
                    lower.IndexOf(".vbs", httpIdx, StringComparison.Ordinal) >= 0 ||
                    lower.IndexOf(".hta", httpIdx, StringComparison.Ordinal) >= 0 ||
                    lower.IndexOf(".exe", httpIdx, StringComparison.Ordinal) >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        private static bool HasAtLeastTwoAsciiLetters(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            int cnt = 0;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
                {
                    cnt++;
                    if (cnt >= 2) return true;
                }
            }
            return false;
        }

        // V4.2.2: Barcode- & QR-scanner-safe Smart BadUSB classifier shared by HookCallback and self-tests
        internal static bool EvaluateSmartBadUsbDecision(
            bool recentNewHid,
            bool hasRecentLauncher,
            bool launcherWasStrongChord,
            long span8,
            long span10,
            long span12,
            int ringCount,
            string recentText,
            out bool isRule3Out)
        {
            isRule3Out = false;
            bool fast8New  = recentNewHid && ringCount >= 8  && span8  >= 0 && span8  <= 220;
            bool fast10New = recentNewHid && ringCount >= 10 && span10 >= 0 && span10 <= 250;
            bool fast10Any = ringCount >= 10 && span10 >= 0 && span10 <= 160;
            bool fast12Any = ringCount >= 12 && span12 >= 0 && span12 <= 220;

            bool hasCmdSig = ContainsBadUsbCommandSignature(recentText);
            bool hasLetters = HasAtLeastTwoAsciiLetters(recentText);

            // Rule #2: OS launcher chord/key (Win, Win+R, Win+X, Ctrl+Esc, Ctrl+Shift+Esc, Alt+Space/F4, Shift+F10) followed by machine-speed alpha burst
            if (hasRecentLauncher && hasLetters)
            {
                if (fast8New)
                {
                    return true;
                }
                if (fast10Any && (launcherWasStrongChord || hasCmdSig))
                {
                    isRule3Out = !recentNewHid;
                    return true;
                }
            }

            // Rule #3: Shell / LOLBin command payload injected at machine speed (catches already-open terminals & delayed >45s BadUSB, while allowing all barcode/QR scans!)
            if (hasCmdSig && (fast10New || fast12Any))
            {
                isRule3Out = !recentNewHid;
                return true;
            }

            return false;
        }

        public static bool EvaluateSmartBadUsbForTest(
            int[] intervalsMs,
            bool hasNewUsbHid,
            bool hasRecentLauncher,
            bool launcherWasStrongChord,
            string typedText,
            out bool isRule3Out)
        {
            isRule3Out = false;
            if (intervalsMs == null || intervalsMs.Length == 0) return false;
            List<long> ticks = new List<long>();
            long t = 1000;
            ticks.Add(t);
            for (int i = 0; i < intervalsMs.Length; i++)
            {
                t += Math.Max(0, intervalsMs[i]);
                ticks.Add(t);
            }
            int cnt = ticks.Count;
            long span8 = cnt >= 8 ? (ticks[cnt - 1] - ticks[cnt - 8]) : -1;
            long span10 = cnt >= 10 ? (ticks[cnt - 1] - ticks[cnt - 10]) : -1;
            long span12 = cnt >= 12 ? (ticks[cnt - 1] - ticks[cnt - 12]) : -1;
            return EvaluateSmartBadUsbDecision(
                hasNewUsbHid, hasRecentLauncher, launcherWasStrongChord,
                span8, span10, span12, cnt, typedText ?? string.Empty, out isRule3Out);
        }

        private void ClearBurstBuffer()
        {
            for (int i = 0; i < _burstChars.Length; i++) _burstChars[i] = '\0';
            _burstCharLen = 0;
        }

        private void AppendBurstChar(char ch)
        {
            if (ch == '\0') return;
            if (_burstCharLen < _burstChars.Length)
            {
                _burstChars[_burstCharLen++] = ch;
            }
            else
            {
                Array.Copy(_burstChars, 1, _burstChars, 0, _burstChars.Length - 1);
                _burstChars[_burstChars.Length - 1] = ch;
            }
        }

        private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
        {
            if (nCode >= 0)
            {
                int msg = wParam.ToInt32();
                bool isKeyDown = (msg == NativeWin32.WM_KEYDOWN || msg == NativeWin32.WM_SYSKEYDOWN);
                bool isKeyUp = (msg == NativeWin32.WM_KEYUP || msg == NativeWin32.WM_SYSKEYUP);
                long now = (long)NativeWin32.GetTickCount64();

                // NEVER swallow WM_KEYUP / WM_SYSKEYUP so keys already held down cannot get stuck
                if (isKeyUp)
                {
                    NativeWin32.KBDLLHOOKSTRUCT kbUp = (NativeWin32.KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(NativeWin32.KBDLLHOOKSTRUCT));
                    if (kbUp.vkCode == _heldVkCode) _heldVkCode = 0;
                    return NativeWin32.CallNextHookEx(_hookHandle, nCode, wParam, lParam);
                }

                if (isKeyDown && now < _swallowUntilTickMs)
                {
                    return (IntPtr)1;
                }

                if (isKeyDown)
                {
                    NativeWin32.KBDLLHOOKSTRUCT kb = (NativeWin32.KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(NativeWin32.KBDLLHOOKSTRUCT));

                    // Ignore software-injected synthetic keystrokes (RDP, accessibility, macros)
                    if ((kb.flags & LLKHF_INJECTED) != 0)
                    {
                        return NativeWin32.CallNextHookEx(_hookHandle, nCode, wParam, lParam);
                    }

                    // V4.2.2: Suppress true hardware key-hold auto-repeat (repeated WM_KEYDOWN without intervening WM_KEYUP)
                    // while allowing legitimate fast double-letters ('ll' in 'powershell') to enter the burst buffer intact!
                    if (kb.vkCode == _heldVkCode)
                    {
                        return NativeWin32.CallNextHookEx(_hookHandle, nCode, wParam, lParam);
                    }
                    _heldVkCode = kb.vkCode;

                    // Expire RAM-only burst command buffer after 2.5s of idle so normal human typing/passwords never linger
                    if (_lastKeyTickMs > 0 && (now - _lastKeyTickMs) > 2500)
                    {
                        ClearBurstBuffer();
                        _ringCount = 0;
                    }
                    _lastKeyTickMs = now;

                    long newHidAt = Interlocked.Read(ref _newHidPluggedTickMs);
                    long hotUntil = Interlocked.Read(ref _hotArmedUntilTickMs);
                    bool recentNewHid = _hasNewUsbHid && ((now - newHidAt) <= NewHidGraceWindowMs || now <= hotUntil);
                    if (_sawLockedDesktop && (_hasNewUsbHid || hotUntil > 0L))
                    {
                        // V21-H3: First keystroke arrived after Win+L unlock BEFORE WTS_SESSION_UNLOCK reached HWND — re-arm Rules #1/#2 immediately instead of promoting to baseline!
                        recentNewHid = true;
                        newHidAt = now;
                        ResetPendingHidTimestampsAt(now);
                    }
                    else if (_hasNewUsbHid && !recentNewHid)
                    {
                        // Promote ONLY individual pending HID roots that have actually survived > 45s (single-flight bounded)
                        if (Interlocked.CompareExchange(ref _promoteExpiredBusy, 1, 0) == 0)
                        {
                            long expireNow = now;
                            ThreadPool.QueueUserWorkItem(delegate
                            {
                                try { PromoteExpiredPendingHids(expireNow); }
                                catch { }
                                finally { Interlocked.Exchange(ref _promoteExpiredBusy, 0); }
                            });
                        }
                    }

                    bool winDownLive = ((NativeWin32.GetAsyncKeyState(0x5B) & 0x8000) != 0) ||
                                       ((NativeWin32.GetAsyncKeyState(0x5C) & 0x8000) != 0);
                    bool ctrlDownLive = ((NativeWin32.GetAsyncKeyState(0x11) & 0x8000) != 0);
                    bool shiftDownLive = ((NativeWin32.GetAsyncKeyState(0x10) & 0x8000) != 0);
                    bool altDownLive = ((NativeWin32.GetAsyncKeyState(0x12) & 0x8000) != 0);

                    // Track OS launcher / execution chords (barcode/QR scanners NEVER press Win/Ctrl+Esc/Alt+Space/Shift+F10; Alt+Tab is explicitly excluded for cashiers!)
                    bool isWinKey = (kb.vkCode == 0x5B || kb.vkCode == 0x5C);
                    bool isWinRunOrMenu = winDownLive && (kb.vkCode == 0x52 || kb.vkCode == 0x58); // Win+R, Win+X
                    bool isCtrlEsc = ctrlDownLive && kb.vkCode == 0x1B; // Ctrl+Esc (Start) or Ctrl+Shift+Esc (TaskMgr)
                    bool isAltExec = altDownLive && (kb.vkCode == 0x20 || kb.vkCode == 0x73 || kb.vkCode == 0x71); // Alt+Space, Alt+F4, Alt+F2 (NOT Alt+Tab!)
                    bool isShiftF10 = shiftDownLive && kb.vkCode == 0x79;
                    bool isCtrlAltLauncher = ctrlDownLive && altDownLive && (kb.vkCode == 0x54 || kb.vkCode == 0x52 || kb.vkCode == 0x58 || kb.vkCode == 0x50 || kb.vkCode == 0x43);

                    if (isWinRunOrMenu || isCtrlEsc || isAltExec || isShiftF10 || isCtrlAltLauncher)
                    {
                        _lastLauncherTickMs = now;
                        _lastLauncherWasStrongChord = true;
                    }
                    else if (isWinKey)
                    {
                        _lastLauncherTickMs = now;
                        _lastLauncherWasStrongChord = false;
                    }

                    // Exclude pure Shift/Ctrl/Alt/Lock keys from burst timing ring so Shift+Char uppercase barcodes never double-count speed!
                    bool attack = false;
                    bool isRule3Inhuman = false;

                    // Rule #1: Classic Rubber Ducky immediate OS launcher chord (Win+R, Win+X, Ctrl+Shift+Esc) right after a brand-new untrusted USB HID plugs in
                    if (recentNewHid && (now - newHidAt) <= 5000 &&
                        (isWinRunOrMenu || (ctrlDownLive && shiftDownLive && kb.vkCode == 0x1B)))
                    {
                        attack = true;
                    }
                    else if (!IsPureModifierOrLockKey(kb.vkCode) && !isWinKey)
                    {
                        if (kb.vkCode == 0x08) // Backspace
                        {
                            if (_burstCharLen > 0) _burstCharLen--;
                        }
                        else
                        {
                            _ringTicks[_ringHead] = now;
                            _ringHead = (_ringHead + 1) % _ringTicks.Length;
                            if (_ringCount < _ringTicks.Length) _ringCount++;

                            char mapped = MapVkToAsciiForBadUsb(kb.vkCode, shiftDownLive);
                            if (mapped != '\0') AppendBurstChar(mapped);

                            long launcherAgeMs = _lastLauncherTickMs > 0 ? (now - _lastLauncherTickMs) : long.MaxValue;
                            long launcherWindowMs = recentNewHid ? 6000L : 4000L;
                            bool hasRecentLauncher = launcherAgeMs >= 0 && launcherAgeMs <= launcherWindowMs;

                            long span8 = _ringCount >= 8 ? (now - _ringTicks[(_ringHead - 8 + _ringTicks.Length) % _ringTicks.Length]) : -1;
                            long span10 = _ringCount >= 10 ? (now - _ringTicks[(_ringHead - 10 + _ringTicks.Length) % _ringTicks.Length]) : -1;
                            long span12 = _ringCount >= 12 ? (now - _ringTicks[(_ringHead - 12 + _ringTicks.Length) % _ringTicks.Length]) : -1;

                            if ((recentNewHid && _ringCount >= 8) || _ringCount >= 10)
                            {
                                string recentText = _burstCharLen > 0 ? new string(_burstChars, 0, _burstCharLen) : string.Empty;
                                attack = EvaluateSmartBadUsbDecision(
                                    recentNewHid,
                                    hasRecentLauncher,
                                    _lastLauncherWasStrongChord,
                                    span8,
                                    span10,
                                    span12,
                                    _ringCount,
                                    recentText,
                                    out isRule3Inhuman);
                            }

                            // After Enter on a benign scan (e.g., end of a barcode), clear burst buffer so back-to-back scans never concatenate into false triggers
                            if (!attack && kb.vkCode == 0x0D)
                            {
                                ClearBurstBuffer();
                            }
                        }
                    }

                    if (attack)
                    {
                        _swallowUntilTickMs = now + 2800;
                        _ringCount = 0;
                        ClearBurstBuffer();
                        _lastLauncherTickMs = 0;
                        _lastLauncherWasStrongChord = false;
                        TriggerMitigationAsync(isRule3Inhuman);
                        return (IntPtr)1;
                    }
                }
            }
            return NativeWin32.CallNextHookEx(_hookHandle, nCode, wParam, lParam);
        }

        private void TriggerMitigationAsync(bool isRule3Inhuman)
        {
            if (Interlocked.CompareExchange(ref _handlingAttack, 1, 0) != 0) return;
            HashSet<string> snap;
            lock (_baselineUsbHidIds)
            {
                foreach (string pid in _pendingNewHidFirstSeenMs.Keys)
                {
                    _blockedBadUsbIds.Add(pid);
                }
                // V15-H6: Rule #3 (>200 keys/sec delayed-payload BadUSB) uses _initialBootBaselineHidIds so 45s auto-promotion NEVER immunizes delayed BadUSB!
                HashSet<string> trustedSrc = isRule3Inhuman ? _initialBootBaselineHidIds : _baselineUsbHidIds;
                snap = new HashSet<string>(trustedSrc, StringComparer.OrdinalIgnoreCase);
            }
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    try
                    {
                        HashSet<string> liveHids = ScanUsbHidRootsInternal();
                        lock (_baselineUsbHidIds)
                        {
                            foreach (string lid in liveHids)
                            {
                                if (!snap.Contains(lid)) _blockedBadUsbIds.Add(lid);
                            }
                        }
                    }
                    catch { }
                    if (_onExternalAttackDetectedWithRule != null)
                    {
                        _onExternalAttackDetectedWithRule(isRule3Inhuman);
                    }
                    else if (_onExternalAttackDetected != null)
                    {
                        _onExternalAttackDetected();
                    }
                    else if (_engine != null)
                    {
                        string blockedInfo = _engine.HandleBadUsbAttackDetected(snap);
                        if (_onAttackBlocked != null && !string.IsNullOrEmpty(blockedInfo))
                        {
                            _onAttackBlocked(blockedInfo);
                        }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _handlingAttack, 0);
                }
            });
        }

        private void UninstallHook()
        {
            if (_hookHandle != IntPtr.Zero)
            {
                try { NativeWin32.UnhookWindowsHookEx(_hookHandle); } catch { }
                _hookHandle = IntPtr.Zero;
            }
        }

        public void Dispose()
        {
            UninstallHook();
        }
    }
}
