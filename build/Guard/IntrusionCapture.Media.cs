// Guard/IntrusionCapture.Media.cs - Intrusion Desktop Screenshot & Media Foundation/VFW Webcam Capture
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
    // 5. INTRUSION DESKTOP SCREENSHOT CAPTURE & ANTI-BADUSB KEYSTROKE GUARD
    // ========================================================================

    internal static partial class IntrusionCaptureHelper
    {
        private const int DESKTOPVERTRES = 117;
        private const int DESKTOPHORZRES = 118;

        public static volatile string LastCaptureError = string.Empty;
        public static volatile bool LastCaptureWasLockScreen = false;
        private static readonly object _desktopCaptureLock = new object();
        private static string _lastDesktopCapturePath = string.Empty;
        private static string _lastDesktopCaptureDir = string.Empty;
        private static long _lastDesktopCaptureUtcTicks = 0L;
        private static bool _lastDesktopCaptureWasLock = false;
        private static int _captureFileSeq = 0;

        public static string CaptureDesktopPng(string logDir, string eventTag)
        {
            bool wasLock;
            string err;
            return CaptureDesktopPngCore(logDir, eventTag, false, false, out wasLock, out err);
        }

        public static string CaptureDesktopPng(string logDir, string eventTag, out bool wasLockScreenOut, out string errorOut)
        {
            return CaptureDesktopPngCore(logDir, eventTag, false, false, out wasLockScreenOut, out errorOut);
        }

        public static string CaptureDesktopPng(string logDir, string eventTag, bool allowRecentReuse, out bool wasLockScreenOut, out string errorOut)
        {
            return CaptureDesktopPngCore(logDir, eventTag, false, allowRecentReuse, out wasLockScreenOut, out errorOut);
        }

        public static string CaptureDesktopPngForTest(string logDir, string eventTag)
        {
            bool wasLock;
            string err;
            return CaptureDesktopPngCore(logDir, eventTag, true, false, out wasLock, out err);
        }

        internal static string ResolveSelfExePathForSessionBridge()
        {
            try
            {
                string loc = Assembly.GetExecutingAssembly().Location;
                if (!string.IsNullOrEmpty(loc) && File.Exists(loc)) return loc;
            }
            catch { }
            try
            {
                string installed = UsbEngine.GetSystemInstalledExePath();
                if (!string.IsNullOrEmpty(installed) && File.Exists(installed)) return installed;
            }
            catch { }
            return string.Empty;
        }

        private static bool TryBitBltRegionToPng(int x, int y, int width, int height, uint rop, string outPath, out int win32ErrOut)
        {
            win32ErrOut = 0;
            if (width < 16 || height < 16) return false;
            IntPtr screenDc = IntPtr.Zero;
            IntPtr memDc = IntPtr.Zero;
            IntPtr hBmp = IntPtr.Zero;
            IntPtr hOld = IntPtr.Zero;
            try
            {
                screenDc = NativeWin32.GetDC(IntPtr.Zero);
                if (screenDc == IntPtr.Zero)
                {
                    win32ErrOut = Marshal.GetLastWin32Error();
                    return false;
                }
                memDc = NativeWin32.CreateCompatibleDC(screenDc);
                if (memDc == IntPtr.Zero)
                {
                    win32ErrOut = Marshal.GetLastWin32Error();
                    return false;
                }
                hBmp = NativeWin32.CreateCompatibleBitmap(screenDc, width, height);
                if (hBmp == IntPtr.Zero)
                {
                    win32ErrOut = Marshal.GetLastWin32Error();
                    return false;
                }
                hOld = NativeWin32.SelectObject(memDc, hBmp);
                bool bltOk = NativeWin32.BitBlt(memDc, 0, 0, width, height, screenDc, x, y, rop);
                if (!bltOk)
                {
                    win32ErrOut = Marshal.GetLastWin32Error();
                    return false;
                }
                if (hOld != IntPtr.Zero)
                {
                    NativeWin32.SelectObject(memDc, hOld);
                    hOld = IntPtr.Zero;
                }
                using (Bitmap bmp = Image.FromHbitmap(hBmp))
                {
                    bmp.Save(outPath, ImageFormat.Png);
                }
                return File.Exists(outPath) && new FileInfo(outPath).Length > 128;
            }
            catch
            {
                win32ErrOut = Marshal.GetLastWin32Error();
                return false;
            }
            finally
            {
                if (hOld != IntPtr.Zero && memDc != IntPtr.Zero)
                {
                    try { NativeWin32.SelectObject(memDc, hOld); } catch { }
                }
                if (hBmp != IntPtr.Zero)
                {
                    try { NativeWin32.DeleteObject(hBmp); } catch { }
                }
                if (memDc != IntPtr.Zero)
                {
                    try { NativeWin32.DeleteDC(memDc); } catch { }
                }
                if (screenDc != IntPtr.Zero)
                {
                    try { NativeWin32.ReleaseDC(IntPtr.Zero, screenDc); } catch { }
                }
            }
        }

        // V15-M11: Keep LAN screenshot/webcam payloads strictly under Hub's 6 MB MaxBodyBytes (auto-reencode oversized PNGs as JPEG / downscale)
        private static ImageCodecInfo FindJpegImageCodec()
        {
            ImageCodecInfo[] codecs = ImageCodecInfo.GetImageEncoders();
            for (int i = 0; i < codecs.Length; i++)
            {
                if (string.Equals(codecs[i].MimeType, "image/jpeg", StringComparison.OrdinalIgnoreCase))
                {
                    return codecs[i];
                }
            }
            return null;
        }

        private static byte[] EncodeBitmapAsJpegBytes(Bitmap bmp, long quality)
        {
            ImageCodecInfo jpgCodec = FindJpegImageCodec();
            using (MemoryStream ms = new MemoryStream())
            {
                if (jpgCodec != null)
                {
                    using (EncoderParameters ep = new EncoderParameters(1))
                    {
                        ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, quality);
                        bmp.Save(ms, jpgCodec, ep);
                    }
                }
                else
                {
                    bmp.Save(ms, ImageFormat.Jpeg);
                }
                return ms.ToArray();
            }
        }

        public static byte[] ReadBoundedImageBytesForFleet(string imagePath, int maxRawBytes)
        {
            if (string.IsNullOrEmpty(imagePath) || !File.Exists(imagePath)) return null;
            byte[] raw = File.ReadAllBytes(imagePath);
            if (maxRawBytes <= 0 || raw.Length <= maxRawBytes) return raw;
            try
            {
                using (MemoryStream inMs = new MemoryStream(raw))
                using (Bitmap srcBmp = new Bitmap(inMs))
                {
                    byte[] q82 = EncodeBitmapAsJpegBytes(srcBmp, 82L);
                    if (q82.Length <= maxRawBytes) return q82;
                    byte[] q65 = EncodeBitmapAsJpegBytes(srcBmp, 65L);
                    if (q65.Length <= maxRawBytes) return q65;

                    int maxDim = 1920;
                    int newW = srcBmp.Width;
                    int newH = srcBmp.Height;
                    if (newW > maxDim || newH > maxDim)
                    {
                        double scale = Math.Min((double)maxDim / (double)newW, (double)maxDim / (double)newH);
                        newW = Math.Max(320, (int)Math.Round(newW * scale));
                        newH = Math.Max(180, (int)Math.Round(newH * scale));
                    }
                    else
                    {
                        newW = Math.Max(320, newW * 2 / 3);
                        newH = Math.Max(180, newH * 2 / 3);
                    }
                    using (Bitmap scaled = new Bitmap(newW, newH, PixelFormat.Format24bppRgb))
                    {
                        using (Graphics g = Graphics.FromImage(scaled))
                        {
                            g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                            g.DrawImage(srcBmp, 0, 0, newW, newH);
                        }
                        byte[] sc72 = EncodeBitmapAsJpegBytes(scaled, 72L);
                        if (sc72.Length <= maxRawBytes) return sc72;
                        byte[] sc50 = EncodeBitmapAsJpegBytes(scaled, 50L);
                        return sc50.Length <= maxRawBytes ? sc50 : null;
                    }
                }
            }
            catch
            {
                return null;
            }
        }

        public static bool CaptureDesktopPngToExactFile(string outPath, bool allowHeadlessFallback, out string errOut)
        {
            errOut = string.Empty;
            if (string.IsNullOrEmpty(outPath)) return false;
            try
            {
                string parent = Path.GetDirectoryName(outPath);
                if (!string.IsNullOrEmpty(parent) && !Directory.Exists(parent)) Directory.CreateDirectory(parent);

                // Query live uncached Win32 virtual & primary screen bounds
                int vx = NativeWin32.GetSystemMetrics(NativeWin32.SM_XVIRTUALSCREEN);
                int vy = NativeWin32.GetSystemMetrics(NativeWin32.SM_YVIRTUALSCREEN);
                int vw = NativeWin32.GetSystemMetrics(NativeWin32.SM_CXVIRTUALSCREEN);
                int vh = NativeWin32.GetSystemMetrics(NativeWin32.SM_CYVIRTUALSCREEN);
                int pw = NativeWin32.GetSystemMetrics(NativeWin32.SM_CXSCREEN);
                int ph = NativeWin32.GetSystemMetrics(NativeWin32.SM_CYSCREEN);

                if (vw < 64 || vh < 64)
                {
                    Rectangle vs = SystemInformation.VirtualScreen;
                    vx = vs.X; vy = vs.Y; vw = vs.Width; vh = vs.Height;
                }
                if (pw < 64 || ph < 64)
                {
                    Rectangle pb = Screen.PrimaryScreen != null ? Screen.PrimaryScreen.Bounds : new Rectangle(0, 0, 1280, 720);
                    pw = pb.Width; ph = pb.Height;
                }
                if (vw < 64 || vh < 64) { vx = 0; vy = 0; vw = pw; vh = ph; }

                // Check true physical resolution for DPI-scaled single monitor
                IntPtr hdc = NativeWin32.GetDC(IntPtr.Zero);
                if (hdc != IntPtr.Zero)
                {
                    try
                    {
                        int physW = NativeWin32.GetDeviceCaps(hdc, DESKTOPHORZRES);
                        int physH = NativeWin32.GetDeviceCaps(hdc, DESKTOPVERTRES);
                        if (physW > pw && physH > ph) { pw = physW; ph = physH; }
                        if (physW > vw && physH > vh && vx == 0 && vy == 0) { vw = physW; vh = physH; }
                    }
                    finally
                    {
                        NativeWin32.ReleaseDC(IntPtr.Zero, hdc);
                    }
                }

                // Attempt 1: Full virtual screen via Win32 BitBlt (SRCCOPY | CAPTUREBLT captures layered Win10/11 windows)
                int w32Err = 0;
                if (TryBitBltRegionToPng(vx, vy, vw, vh, NativeWin32.SRCCOPY | NativeWin32.CAPTUREBLT, outPath, out w32Err))
                {
                    return true;
                }

                // Attempt 2: Primary monitor via Win32 BitBlt (SRCCOPY only)
                if (TryBitBltRegionToPng(0, 0, pw, ph, NativeWin32.SRCCOPY, outPath, out w32Err))
                {
                    return true;
                }

                // Attempt 3: Managed GDI+ CopyFromScreen fallback
                try
                {
                    using (Bitmap bmp = new Bitmap(pw, ph, PixelFormat.Format24bppRgb))
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.CopyFromScreen(0, 0, 0, 0, new Size(pw, ph), CopyPixelOperation.SourceCopy);
                        bmp.Save(outPath, ImageFormat.Png);
                    }
                    if (File.Exists(outPath) && new FileInfo(outPath).Length > 128) return true;
                }
                catch { }

                if (allowHeadlessFallback)
                {
                    using (Bitmap bmp = new Bitmap(Math.Max(640, pw), Math.Max(360, ph), PixelFormat.Format24bppRgb))
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.Clear(Color.FromArgb(20, 23, 28));
                        bmp.Save(outPath, ImageFormat.Png);
                    }
                    return File.Exists(outPath);
                }

                string deskName;
                if (NativeWin32.IsInputDesktopLockedOrNonDefault(out deskName))
                {
                    errOut = "Layar terkunci (Win+L / UAC)";
                }
                else
                {
                    int sid = 0;
                    try { sid = Process.GetCurrentProcess().SessionId; } catch { }
                    errOut = string.Format("Layar desktop gagal dibaca (Session={0}, Win32={1})", sid, w32Err);
                }
                return false;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
        }

        private static void TrimOldDesktopCaptures(string capDir)
        {
            try
            {
                DirectoryInfo di = new DirectoryInfo(capDir);
                FileInfo[] files = di.GetFiles("bukti_*.png");
                if (files.Length > 30)
                {
                    Array.Sort(files, delegate(FileInfo a, FileInfo b) { return a.CreationTimeUtc.CompareTo(b.CreationTimeUtc); });
                    for (int i = 0; i < files.Length - 30; i++)
                    {
                        try { files[i].Delete(); } catch { }
                    }
                }
            }
            catch { }
        }

        private static string CaptureDesktopPngCore(string logDir, string eventTag, bool allowHeadlessFallback, bool allowRecentReuse, out bool wasLockScreenOut, out string errorOut)
        {
            wasLockScreenOut = false;
            errorOut = string.Empty;
            if (string.IsNullOrEmpty(logDir)) return string.Empty;
            lock (_desktopCaptureLock)
            {
                LastCaptureError = string.Empty;
                LastCaptureWasLockScreen = false;
                try
                {
                    string capDir = Path.Combine(logDir, "captures");
                    if (NativeWin32.IsPathOrAncestorReparsePoint(capDir, null)) return string.Empty;
                    if (!Directory.Exists(capDir)) Directory.CreateDirectory(capDir);

                    // TG-H1 / TG-M4: Reuse a fresh screenshot taken within 3.5s for rapid violation bursts
                    if (allowRecentReuse && !allowHeadlessFallback && !string.IsNullOrEmpty(_lastDesktopCapturePath) &&
                        string.Equals(_lastDesktopCaptureDir, capDir, StringComparison.OrdinalIgnoreCase) &&
                        (DateTime.UtcNow.Ticks - _lastDesktopCaptureUtcTicks) <= TimeSpan.FromSeconds(3.5).Ticks &&
                        File.Exists(_lastDesktopCapturePath))
                    {
                        try
                        {
                            if (new FileInfo(_lastDesktopCapturePath).Length > 128)
                            {
                                wasLockScreenOut = _lastDesktopCaptureWasLock;
                                LastCaptureWasLockScreen = wasLockScreenOut;
                                return _lastDesktopCapturePath;
                            }
                        }
                        catch { }
                    }

                    string safeTag = string.IsNullOrEmpty(eventTag) ? "ALERT" : eventTag;
                    char[] bad = Path.GetInvalidFileNameChars();
                    for (int i = 0; i < bad.Length; i++) safeTag = safeTag.Replace(bad[i], '_');
                    safeTag = safeTag.Replace(' ', '_');
                    if (safeTag.Length > 20) safeTag = safeTag.Substring(0, 20);

                    int seq = Interlocked.Increment(ref _captureFileSeq) & 0xFFFF;
                    string nonce4 = Guid.NewGuid().ToString("N").Substring(0, 4);
                    string fileName = string.Format("bukti_{0}_{1}_{2:x4}{3}.png", DateTime.Now.ToString("yyyyMMdd_HHmmss_fff"), safeTag, seq, nonce4);
                    string outPath = Path.Combine(capDir, fileName);

                    int curSid = 0;
                    try { curSid = Process.GetCurrentProcess().SessionId; } catch { }

                    // When running as NT AUTHORITY\SYSTEM Service/Guard in Session 0, bridge into active desktop (or Winlogon sign-in screen!)
                    if (curSid == 0 && !allowHeadlessFallback)
                    {
                        string exePath = ResolveSelfExePathForSessionBridge();
                        if (!string.IsNullOrEmpty(exePath))
                        {
                            uint helperExit;
                            string bridgeErr;
                            bool launched = NativeWin32.RunExeInActiveUserSessionAsSystem(
                                exePath,
                                "--session-capture \"" + outPath + "\"",
                                @"winsta0\default",
                                6500,
                                out helperExit,
                                out bridgeErr);
                            if (launched && File.Exists(outPath) && new FileInfo(outPath).Length > 128)
                            {
                                _lastDesktopCapturePath = outPath;
                                _lastDesktopCaptureDir = capDir;
                                _lastDesktopCaptureUtcTicks = DateTime.UtcNow.Ticks;
                                _lastDesktopCaptureWasLock = false;
                                TrimOldDesktopCaptures(capDir);
                                return outPath;
                            }

                            // If PC is on Windows Lock / Sign-In screen (no user logged in or Win+L), capture winsta0\Winlogon directly as SYSTEM!
                            if (launched && (helperExit == 2 || helperExit == 3))
                            {
                                uint wlExit;
                                string wlErr;
                                bool wlLaunched = NativeWin32.RunExeInActiveUserSessionAsSystem(
                                    exePath,
                                    "--session-capture \"" + outPath + "\"",
                                    @"winsta0\Winlogon",
                                    6500,
                                    out wlExit,
                                    out wlErr);
                                if (wlLaunched && File.Exists(outPath) && new FileInfo(outPath).Length > 128)
                                {
                                    wasLockScreenOut = true;
                                    LastCaptureWasLockScreen = true;
                                    _lastDesktopCapturePath = outPath;
                                    _lastDesktopCaptureDir = capDir;
                                    _lastDesktopCaptureUtcTicks = DateTime.UtcNow.Ticks;
                                    _lastDesktopCaptureWasLock = true;
                                    TrimOldDesktopCaptures(capDir);
                                    return outPath;
                                }
                            }

                            if (launched && helperExit == 2)
                            {
                                errorOut = "PC berada di layar kunci / Sign-In Windows";
                            }
                            else
                            {
                                errorOut = !string.IsNullOrEmpty(bridgeErr) ? bridgeErr : "Gagal mengambil layar dari sesi aktif";
                            }
                            try { if (File.Exists(outPath)) File.Delete(outPath); } catch { }
                            LastCaptureError = errorOut;
                            return string.Empty;
                        }
                    }

                    string directErr;
                    if (CaptureDesktopPngToExactFile(outPath, allowHeadlessFallback, out directErr))
                    {
                        if (!allowHeadlessFallback)
                        {
                            _lastDesktopCapturePath = outPath;
                            _lastDesktopCaptureDir = capDir;
                            _lastDesktopCaptureUtcTicks = DateTime.UtcNow.Ticks;
                            _lastDesktopCaptureWasLock = false;
                        }
                        TrimOldDesktopCaptures(capDir);
                        return outPath;
                    }
                    errorOut = directErr ?? string.Empty;
                    LastCaptureError = errorOut;
                    return string.Empty;
                }
                catch (Exception ex)
                {
                    errorOut = ex.Message;
                    LastCaptureError = errorOut;
                    return string.Empty;
                }
            }
        }

        private static int _webcamBusy;
        private static int _alarmBusy;

        public static string CaptureWebcamPng(string logDir, string eventTag)
        {
            bool busy;
            return CaptureWebcamPngCore(logDir, eventTag, false, out busy);
        }

        public static string CaptureWebcamPng(string logDir, string eventTag, out bool busyOut)
        {
            return CaptureWebcamPngCore(logDir, eventTag, false, out busyOut);
        }

        public static string CaptureWebcamPngForTest(string logDir, string eventTag)
        {
            bool busy;
            return CaptureWebcamPngCore(logDir, eventTag, true, out busy);
        }

        private static bool SendCapMsgW(IntPtr hCap, uint msg, int wParam, IntPtr lParam, uint timeoutMs)
        {
            IntPtr res;
            IntPtr ok = NativeWin32.SendMessageTimeoutW(
                hCap,
                msg,
                new IntPtr(wParam),
                lParam,
                NativeWin32.SMTO_BLOCK | NativeWin32.SMTO_ABORTIFHUNG,
                timeoutMs,
                out res);
            return ok != IntPtr.Zero && res != IntPtr.Zero;
        }

        private static bool SendCapMsgA(IntPtr hCap, uint msg, int wParam, IntPtr lParam, uint timeoutMs)
        {
            IntPtr res;
            IntPtr ok = NativeWin32.SendMessageTimeoutA(
                hCap,
                msg,
                new IntPtr(wParam),
                lParam,
                NativeWin32.SMTO_BLOCK | NativeWin32.SMTO_ABORTIFHUNG,
                timeoutMs,
                out res);
            return ok != IntPtr.Zero && res != IntPtr.Zero;
        }

        private static void SaveScaledWebcamImage(Bitmap sourceBmp, string outPath)
        {
            const int maxSide = 1280;
            int tw = sourceBmp.Width;
            int th = sourceBmp.Height;
            if (tw > maxSide || th > maxSide)
            {
                double ratio = Math.Min((double)maxSide / tw, (double)maxSide / th);
                tw = Math.Max(1, (int)Math.Round(tw * ratio));
                th = Math.Max(1, (int)Math.Round(th * ratio));
            }

            using (Bitmap outBmp = new Bitmap(tw, th, PixelFormat.Format24bppRgb))
            using (Graphics g = Graphics.FromImage(outBmp))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.CompositingQuality = CompositingQuality.HighQuality;
                g.DrawImage(sourceBmp, 0, 0, tw, th);

                bool wantJpeg = outPath.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) ||
                                outPath.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase);
                if (wantJpeg)
                {
                    ImageCodecInfo jpgCodec = null;
                    ImageCodecInfo[] codecs = ImageCodecInfo.GetImageEncoders();
                    for (int i = 0; i < codecs.Length; i++)
                    {
                        if (string.Equals(codecs[i].MimeType, "image/jpeg", StringComparison.OrdinalIgnoreCase))
                        {
                            jpgCodec = codecs[i];
                            break;
                        }
                    }
                    if (jpgCodec != null)
                    {
                        using (EncoderParameters ep = new EncoderParameters(1))
                        using (EncoderParameter epQual = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 88L))
                        {
                            ep.Param[0] = epQual;
                            outBmp.Save(outPath, jpgCodec, ep);
                            return;
                        }
                    }
                }
                outBmp.Save(outPath, ImageFormat.Png);
            }
        }

        private static bool TryCaptureViaMediaFoundation(string outPath)
        {
            byte[] bgra;
            int w, h;
            if (!NativeMediaFoundation.TryCaptureRgb32Frame(out bgra, out w, out h))
            {
                return false;
            }

            // Format32bppRgb mengabaikan byte ke-4 (alpha 0x00 bawaan Media Foundation) sehingga gambar tidak transparan
            using (Bitmap rawBmp = new Bitmap(w, h, PixelFormat.Format32bppRgb))
            {
                BitmapData bd = rawBmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.WriteOnly, PixelFormat.Format32bppRgb);
                try
                {
                    int rowBytes = w * 4;
                    for (int y = 0; y < h; y++)
                    {
                        IntPtr dstRow = new IntPtr(bd.Scan0.ToInt64() + (long)y * bd.Stride);
                        Marshal.Copy(bgra, y * rowBytes, dstRow, rowBytes);
                    }
                }
                finally
                {
                    rawBmp.UnlockBits(bd);
                }

                SaveScaledWebcamImage(rawBmp, outPath);
                return File.Exists(outPath) && new FileInfo(outPath).Length > 512;
            }
        }

        private static bool TryCaptureViaLegacyVfw(string outPath)
        {
            bool captured = false;
            int timedOutFlag = 0;
            string tmpBmp = Path.Combine(Path.GetTempPath(), "dpcam_" + Guid.NewGuid().ToString("N") + ".bmp");
            Stopwatch vfwSw = Stopwatch.StartNew();
            const int VfwBudgetMs = 4300;
            Func<int, uint> remCapMs = delegate(int cap)
            {
                int left = VfwBudgetMs - (int)vfwSw.ElapsedMilliseconds;
                if (left <= 100) return 0U;
                return (uint)Math.Min(cap, left);
            };
            Thread camThread = new Thread(delegate()
            {
                Form hostForm = null;
                IntPtr hCap = IntPtr.Zero;
                bool connected = false;
                try
                {
                    hostForm = new Form();
                    hostForm.FormBorderStyle = FormBorderStyle.None;
                    hostForm.ShowInTaskbar = false;
                    hostForm.Size = new Size(1, 1);
                    hostForm.StartPosition = FormStartPosition.Manual;
                    hostForm.Location = new Point(-32000, -32000);
                    IntPtr hostHwnd = hostForm.Handle;

                    hCap = NativeWin32.capCreateCaptureWindowW("DPUSBLockCam", NativeWin32.WS_CHILD, 0, 0, 640, 480, hostHwnd, 0);
                    if (hCap == IntPtr.Zero) return;

                    for (int drvIdx = 0; drvIdx < 2; drvIdx++)
                    {
                        uint tConn = remCapMs(1400);
                        if (tConn == 0U || Thread.VolatileRead(ref timedOutFlag) != 0) return;
                        if (SendCapMsgW(hCap, NativeWin32.WM_CAP_DRIVER_CONNECT, drvIdx, IntPtr.Zero, tConn))
                        {
                            connected = true;
                            break;
                        }
                    }
                    if (!connected || Thread.VolatileRead(ref timedOutFlag) != 0) return;

                    uint tPrev = remCapMs(400);
                    if (tPrev == 0U) return;
                    SendCapMsgW(hCap, NativeWin32.WM_CAP_SET_PREVIEW, 0, IntPtr.Zero, tPrev);
                    uint tScale = remCapMs(400);
                    if (tScale == 0U) return;
                    SendCapMsgW(hCap, NativeWin32.WM_CAP_SET_SCALE, 0, IntPtr.Zero, tScale);

                    for (int f = 0; f < 3; f++)
                    {
                        uint tGrab = remCapMs(650);
                        if (tGrab == 0U || Thread.VolatileRead(ref timedOutFlag) != 0) return;
                        SendCapMsgW(hCap, NativeWin32.WM_CAP_GRAB_FRAME, 0, IntPtr.Zero, tGrab);
                        if (f < 2 && remCapMs(150) > 0U) Thread.Sleep(90);
                    }

                    bool savedDib = false;
                    uint tSaveW = remCapMs(900);
                    if (tSaveW > 0U && Thread.VolatileRead(ref timedOutFlag) == 0)
                    {
                        IntPtr ptrUni = Marshal.StringToHGlobalUni(tmpBmp);
                        try { savedDib = SendCapMsgW(hCap, NativeWin32.WM_CAP_FILE_SAVEDIBW, 0, ptrUni, tSaveW); }
                        finally { Marshal.FreeHGlobal(ptrUni); }
                    }

                    if ((!savedDib || !File.Exists(tmpBmp) || new FileInfo(tmpBmp).Length <= 512) && Thread.VolatileRead(ref timedOutFlag) == 0)
                    {
                        uint tSaveA = remCapMs(900);
                        if (tSaveA > 0U)
                        {
                            IntPtr ptrAnsi = Marshal.StringToHGlobalAnsi(tmpBmp);
                            try { SendCapMsgA(hCap, NativeWin32.WM_CAP_FILE_SAVEDIBA, 0, ptrAnsi, tSaveA); }
                            finally { Marshal.FreeHGlobal(ptrAnsi); }
                        }
                    }

                    if (Thread.VolatileRead(ref timedOutFlag) == 0 && File.Exists(tmpBmp) && new FileInfo(tmpBmp).Length > 512)
                    {
                        using (FileStream fs = new FileStream(tmpBmp, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                        using (Bitmap rawBmp = new Bitmap(fs))
                        {
                            if (Thread.VolatileRead(ref timedOutFlag) == 0)
                            {
                                SaveScaledWebcamImage(rawBmp, outPath);
                                captured = File.Exists(outPath) && new FileInfo(outPath).Length > 512;
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (connected && hCap != IntPtr.Zero)
                    {
                        try { SendCapMsgW(hCap, NativeWin32.WM_CAP_DRIVER_DISCONNECT, 0, IntPtr.Zero, 600); } catch { }
                    }
                    if (hCap != IntPtr.Zero)
                    {
                        try { NativeWin32.DestroyWindow(hCap); } catch { }
                    }
                    if (hostForm != null)
                    {
                        try { hostForm.Dispose(); } catch { }
                    }
                    try { if (File.Exists(tmpBmp)) File.Delete(tmpBmp); } catch { }
                }
            });
            camThread.IsBackground = true;
            camThread.SetApartmentState(ApartmentState.STA);
            camThread.Start();
            if (!camThread.Join(4800))
            {
                Interlocked.Exchange(ref timedOutFlag, 1);
                return false;
            }
            return captured;
        }

        internal static bool IsRunningAsLocalSystemOrSession0()
        {
            try
            {
                if (Process.GetCurrentProcess().SessionId == 0) return true;
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    if (id != null && id.IsSystem) return true;
                }
            }
            catch { }
            return false;
        }

        public static bool CaptureWebcamPngToExactFile(string outPath)
        {
            if (string.IsNullOrEmpty(outPath)) return false;
            try
            {
                string parent = Path.GetDirectoryName(outPath);
                if (!string.IsNullOrEmpty(parent) && !Directory.Exists(parent)) Directory.CreateDirectory(parent);
                if (TryCaptureViaMediaFoundation(outPath)) return true;
                // Never run legacy VFW (which creates GUI windows & modal source dialogs) under LocalSystem or Session 0
                if (!IsRunningAsLocalSystemOrSession0() && FastPnp.HasPresentCameraDevice() && TryCaptureViaLegacyVfw(outPath)) return true;
                return false;
            }
            catch { return false; }
        }

        private static string CaptureWebcamPngCore(string logDir, string eventTag, bool allowHeadlessFallback, out bool busyOut)
        {
            busyOut = false;
            if (string.IsNullOrEmpty(logDir)) return string.Empty;
            if (Interlocked.CompareExchange(ref _webcamBusy, 1, 0) != 0)
            {
                busyOut = true;
                return string.Empty;
            }

            try
            {
                string capDir = Path.Combine(logDir, "captures");
                if (NativeWin32.IsPathOrAncestorReparsePoint(capDir, null)) return string.Empty;
                if (!Directory.Exists(capDir)) Directory.CreateDirectory(capDir);

                string safeTag = string.IsNullOrEmpty(eventTag) ? "CAM" : eventTag;
                char[] bad = Path.GetInvalidFileNameChars();
                for (int i = 0; i < bad.Length; i++) safeTag = safeTag.Replace(bad[i], '_');
                safeTag = safeTag.Replace(' ', '_');
                if (safeTag.Length > 20) safeTag = safeTag.Substring(0, 20);

                int wSeq = Interlocked.Increment(ref _captureFileSeq) & 0xFFFF;
                string wNonce = Guid.NewGuid().ToString("N").Substring(0, 4);
                string outPath = Path.Combine(capDir, string.Format("webcam_{0}_{1}_{2:x4}{3}.jpg", DateTime.Now.ToString("yyyyMMdd_HHmmss_fff"), safeTag, wSeq, wNonce));
                bool capturedReal = false;

                if (!allowHeadlessFallback)
                {
                    int curSid = 0;
                    try { curSid = Process.GetCurrentProcess().SessionId; } catch { }
                    if (curSid == 0)
                    {
                        string exePath = ResolveSelfExePathForSessionBridge();
                        if (!string.IsNullOrEmpty(exePath))
                        {
                            uint helperExit;
                            string bridgeErr;
                            if (NativeWin32.RunExeInActiveUserSessionAsSystem(exePath, "--session-webcam \"" + outPath + "\"", 9000, out helperExit, out bridgeErr) &&
                                File.Exists(outPath) && new FileInfo(outPath).Length > 512)
                            {
                                capturedReal = true;
                            }
                        }
                    }
                    else
                    {
                        capturedReal = CaptureWebcamPngToExactFile(outPath);
                    }
                }

                if (!capturedReal && allowHeadlessFallback)
                {
                    using (Bitmap bmp = new Bitmap(640, 480, PixelFormat.Format24bppRgb))
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.Clear(Color.FromArgb(18, 22, 28));
                        SaveScaledWebcamImage(bmp, outPath);
                        capturedReal = true;
                    }
                }

                if (!capturedReal || !File.Exists(outPath))
                {
                    try { if (File.Exists(outPath)) File.Delete(outPath); } catch { }
                    return string.Empty;
                }

                // Simpan maksimal 30 foto webcam terbaru
                try
                {
                    DirectoryInfo di = new DirectoryInfo(capDir);
                    List<FileInfo> files = new List<FileInfo>();
                    files.AddRange(di.GetFiles("webcam_*.jpg"));
                    files.AddRange(di.GetFiles("webcam_*.png"));
                    if (files.Count > 30)
                    {
                        files.Sort(delegate(FileInfo a, FileInfo b) { return a.CreationTimeUtc.CompareTo(b.CreationTimeUtc); });
                        for (int i = 0; i < files.Count - 30; i++)
                        {
                            try { files[i].Delete(); } catch { }
                        }
                    }
                }
                catch { }

                return outPath;
            }
            catch
            {
                return string.Empty;
            }
            finally
            {
                Interlocked.Exchange(ref _webcamBusy, 0);
            }
        }
    }
}
