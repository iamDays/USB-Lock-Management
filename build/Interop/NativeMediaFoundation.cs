// Interop/NativeMediaFoundation.cs - Native Windows Media Foundation COM Webcam Capture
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
    // Pengambilan frame kamera native via Windows Media Foundation (mendukung MJPG, YUY2, NV12, dan RGB)
    internal static class NativeMediaFoundation
    {
        private static readonly Guid MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE = new Guid("c60ac5fe-252a-478f-a0ef-bc8fa5f7cad3");
        private static readonly Guid MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID = new Guid("8ac3587a-4ae7-42d8-99e0-0a6013eef90f");
        private static readonly Guid MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING = new Guid("fb394f3d-ccf1-42ee-bbb3-f9b845d5681d");
        private static readonly Guid MF_MT_MAJOR_TYPE = new Guid("48eba18e-f8c9-4687-bf11-0a74c9f96a8f");
        private static readonly Guid MF_MT_SUBTYPE = new Guid("f7e34c9a-42e8-4714-b74b-cb29d72c35e5");
        private static readonly Guid MF_MT_FRAME_SIZE = new Guid("1652c33d-d6b2-4012-b834-72030849a37d");
        private static readonly Guid MF_MT_DEFAULT_STRIDE = new Guid("644b4e48-1e02-4516-b0eb-c01ca9d49ac6");
        private static readonly Guid MFMediaType_Video = new Guid("73646976-0000-0010-8000-00aa00389b71");
        private static readonly Guid MFVideoFormat_RGB32 = new Guid("00000016-0000-0010-8000-00aa00389b71");
        private static readonly Guid IID_IMFMediaSource = new Guid("279a808d-aec7-40c8-9c6b-a6b492c78a66");

        private const uint MF_VERSION = 0x00020070U;
        private const uint MF_SOURCE_READER_FIRST_VIDEO_STREAM = 0xFFFFFFFCU;

        [DllImport("ole32.dll")]
        private static extern int CoInitializeEx(IntPtr pvReserved, uint dwCoInit);

        [DllImport("ole32.dll")]
        private static extern void CoUninitialize();

        [DllImport("mfplat.dll")]
        private static extern int MFStartup(uint version, uint dwFlags);

        [DllImport("mfplat.dll")]
        private static extern int MFShutdown();

        [DllImport("mfplat.dll")]
        private static extern int MFCreateAttributes(out IMFAttributes ppMFAttributes, uint cInitialSize);

        [DllImport("mfplat.dll")]
        private static extern int MFCreateMediaType(out IMFMediaType ppMFType);

        [DllImport("mf.dll")]
        private static extern int MFEnumDeviceSources(IMFAttributes pAttributes, out IntPtr pppSourceActivate, out uint pcSourceActivate);

        [DllImport("mfreadwrite.dll")]
        private static extern int MFCreateSourceReaderFromMediaSource(IntPtr pMediaSource, IMFAttributes pAttributes, out IMFSourceReader ppSourceReader);

        [ComImport, Guid("2cd2d921-c447-44a7-a13c-4adabfc247e3"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFAttributes
        {
            [PreserveSig] int GetItem(ref Guid guidKey, IntPtr pValue);
            [PreserveSig] int GetItemType(ref Guid guidKey, out int pType);
            [PreserveSig] int CompareItem(ref Guid guidKey, IntPtr value, out bool pbResult);
            [PreserveSig] int Compare(IMFAttributes pTheirs, int matchType, out bool pbResult);
            [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
            [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
            [PreserveSig] int GetDouble(ref Guid guidKey, out double pfValue);
            [PreserveSig] int GetGUID(ref Guid guidKey, out Guid pguidValue);
            [PreserveSig] int GetStringLength(ref Guid guidKey, out uint pcchLength);
            [PreserveSig] int GetString(ref Guid guidKey, [Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pwszValue, uint cchBufSize, out uint pcchLength);
            [PreserveSig] int GetAllocatedString(ref Guid guidKey, out IntPtr ppwszValue, out uint pcchLength);
            [PreserveSig] int GetBlobSize(ref Guid guidKey, out uint pcbBlobSize);
            [PreserveSig] int GetBlob(ref Guid guidKey, [Out] byte[] pBuf, uint cbBufSize, out uint pcbBlobSize);
            [PreserveSig] int GetAllocatedBlob(ref Guid guidKey, out IntPtr ppBuf, out uint pcbSize);
            [PreserveSig] int GetUnknown(ref Guid guidKey, ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object ppv);
            [PreserveSig] int SetItem(ref Guid guidKey, IntPtr value);
            [PreserveSig] int DeleteItem(ref Guid guidKey);
            [PreserveSig] int DeleteAllItems();
            [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
            [PreserveSig] int SetUINT64(ref Guid guidKey, ulong unValue);
            [PreserveSig] int SetDouble(ref Guid guidKey, double fValue);
            [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
            [PreserveSig] int SetString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] string wszValue);
            [PreserveSig] int SetBlob(ref Guid guidKey, byte[] pBuf, uint cbBufSize);
            [PreserveSig] int SetUnknown(ref Guid guidKey, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
            [PreserveSig] int LockStore();
            [PreserveSig] int UnlockStore();
            [PreserveSig] int GetCount(out uint pcItems);
            [PreserveSig] int GetItemByIndex(uint unIndex, out Guid pguidKey, IntPtr pValue);
            [PreserveSig] int CopyAllItems(IMFAttributes pDest);
        }

        [ComImport, Guid("7FEE9E9A-4A89-47a6-899C-B6A53A70FB67"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFActivate
        {
            [PreserveSig] int GetItem(ref Guid guidKey, IntPtr pValue);
            [PreserveSig] int GetItemType(ref Guid guidKey, out int pType);
            [PreserveSig] int CompareItem(ref Guid guidKey, IntPtr value, out bool pbResult);
            [PreserveSig] int Compare(IMFAttributes pTheirs, int matchType, out bool pbResult);
            [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
            [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
            [PreserveSig] int GetDouble(ref Guid guidKey, out double pfValue);
            [PreserveSig] int GetGUID(ref Guid guidKey, out Guid pguidValue);
            [PreserveSig] int GetStringLength(ref Guid guidKey, out uint pcchLength);
            [PreserveSig] int GetString(ref Guid guidKey, [Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pwszValue, uint cchBufSize, out uint pcchLength);
            [PreserveSig] int GetAllocatedString(ref Guid guidKey, out IntPtr ppwszValue, out uint pcchLength);
            [PreserveSig] int GetBlobSize(ref Guid guidKey, out uint pcbBlobSize);
            [PreserveSig] int GetBlob(ref Guid guidKey, [Out] byte[] pBuf, uint cbBufSize, out uint pcbBlobSize);
            [PreserveSig] int GetAllocatedBlob(ref Guid guidKey, out IntPtr ppBuf, out uint pcbSize);
            [PreserveSig] int GetUnknown(ref Guid guidKey, ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object ppv);
            [PreserveSig] int SetItem(ref Guid guidKey, IntPtr value);
            [PreserveSig] int DeleteItem(ref Guid guidKey);
            [PreserveSig] int DeleteAllItems();
            [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
            [PreserveSig] int SetUINT64(ref Guid guidKey, ulong unValue);
            [PreserveSig] int SetDouble(ref Guid guidKey, double fValue);
            [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
            [PreserveSig] int SetString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] string wszValue);
            [PreserveSig] int SetBlob(ref Guid guidKey, byte[] pBuf, uint cbBufSize);
            [PreserveSig] int SetUnknown(ref Guid guidKey, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
            [PreserveSig] int LockStore();
            [PreserveSig] int UnlockStore();
            [PreserveSig] int GetCount(out uint pcItems);
            [PreserveSig] int GetItemByIndex(uint unIndex, out Guid pguidKey, IntPtr pValue);
            [PreserveSig] int CopyAllItems(IMFAttributes pDest);
            [PreserveSig] int ActivateObject(ref Guid riid, out IntPtr ppv);
            [PreserveSig] int ShutdownObject();
            [PreserveSig] int DetachObject();
        }

        [ComImport, Guid("44ae0fa8-ea31-4109-8d2e-4cae4997c555"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFMediaType
        {
            [PreserveSig] int GetItem(ref Guid guidKey, IntPtr pValue);
            [PreserveSig] int GetItemType(ref Guid guidKey, out int pType);
            [PreserveSig] int CompareItem(ref Guid guidKey, IntPtr value, out bool pbResult);
            [PreserveSig] int Compare(IMFAttributes pTheirs, int matchType, out bool pbResult);
            [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
            [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
            [PreserveSig] int GetDouble(ref Guid guidKey, out double pfValue);
            [PreserveSig] int GetGUID(ref Guid guidKey, out Guid pguidValue);
            [PreserveSig] int GetStringLength(ref Guid guidKey, out uint pcchLength);
            [PreserveSig] int GetString(ref Guid guidKey, [Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pwszValue, uint cchBufSize, out uint pcchLength);
            [PreserveSig] int GetAllocatedString(ref Guid guidKey, out IntPtr ppwszValue, out uint pcchLength);
            [PreserveSig] int GetBlobSize(ref Guid guidKey, out uint pcbBlobSize);
            [PreserveSig] int GetBlob(ref Guid guidKey, [Out] byte[] pBuf, uint cbBufSize, out uint pcbBlobSize);
            [PreserveSig] int GetAllocatedBlob(ref Guid guidKey, out IntPtr ppBuf, out uint pcbSize);
            [PreserveSig] int GetUnknown(ref Guid guidKey, ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object ppv);
            [PreserveSig] int SetItem(ref Guid guidKey, IntPtr value);
            [PreserveSig] int DeleteItem(ref Guid guidKey);
            [PreserveSig] int DeleteAllItems();
            [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
            [PreserveSig] int SetUINT64(ref Guid guidKey, ulong unValue);
            [PreserveSig] int SetDouble(ref Guid guidKey, double fValue);
            [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
            [PreserveSig] int SetString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] string wszValue);
            [PreserveSig] int SetBlob(ref Guid guidKey, byte[] pBuf, uint cbBufSize);
            [PreserveSig] int SetUnknown(ref Guid guidKey, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
            [PreserveSig] int LockStore();
            [PreserveSig] int UnlockStore();
            [PreserveSig] int GetCount(out uint pcItems);
            [PreserveSig] int GetItemByIndex(uint unIndex, out Guid pguidKey, IntPtr pValue);
            [PreserveSig] int CopyAllItems(IMFAttributes pDest);
            [PreserveSig] int GetMajorType(out Guid pguidMajorType);
            [PreserveSig] int IsCompressedFormat(out bool pfCompressed);
            [PreserveSig] int IsEqual(IMFMediaType pIMediaType, out uint pdwFlags);
            [PreserveSig] int GetRepresentation(Guid guidRepresentation, out IntPtr ppvRepresentation);
            [PreserveSig] int FreeRepresentation(Guid guidRepresentation, IntPtr pvRepresentation);
        }

        [ComImport, Guid("045FA593-8799-42b8-BC8D-8968C6453507"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFMediaBuffer
        {
            [PreserveSig] int Lock(out IntPtr ppbBuffer, out uint pcbMaxLength, out uint pcbCurrentLength);
            [PreserveSig] int Unlock();
            [PreserveSig] int GetCurrentLength(out uint pcbCurrentLength);
            [PreserveSig] int SetCurrentLength(uint cbCurrentLength);
            [PreserveSig] int GetMaxLength(out uint pcbMaxLength);
        }

        [ComImport, Guid("c40a00f2-b93a-4d80-ae8c-5a1c634f58e4"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFSample
        {
            [PreserveSig] int GetItem(ref Guid guidKey, IntPtr pValue);
            [PreserveSig] int GetItemType(ref Guid guidKey, out int pType);
            [PreserveSig] int CompareItem(ref Guid guidKey, IntPtr value, out bool pbResult);
            [PreserveSig] int Compare(IMFAttributes pTheirs, int matchType, out bool pbResult);
            [PreserveSig] int GetUINT32(ref Guid guidKey, out uint punValue);
            [PreserveSig] int GetUINT64(ref Guid guidKey, out ulong punValue);
            [PreserveSig] int GetDouble(ref Guid guidKey, out double pfValue);
            [PreserveSig] int GetGUID(ref Guid guidKey, out Guid pguidValue);
            [PreserveSig] int GetStringLength(ref Guid guidKey, out uint pcchLength);
            [PreserveSig] int GetString(ref Guid guidKey, [Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pwszValue, uint cchBufSize, out uint pcchLength);
            [PreserveSig] int GetAllocatedString(ref Guid guidKey, out IntPtr ppwszValue, out uint pcchLength);
            [PreserveSig] int GetBlobSize(ref Guid guidKey, out uint pcbBlobSize);
            [PreserveSig] int GetBlob(ref Guid guidKey, [Out] byte[] pBuf, uint cbBufSize, out uint pcbBlobSize);
            [PreserveSig] int GetAllocatedBlob(ref Guid guidKey, out IntPtr ppBuf, out uint pcbSize);
            [PreserveSig] int GetUnknown(ref Guid guidKey, ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object ppv);
            [PreserveSig] int SetItem(ref Guid guidKey, IntPtr value);
            [PreserveSig] int DeleteItem(ref Guid guidKey);
            [PreserveSig] int DeleteAllItems();
            [PreserveSig] int SetUINT32(ref Guid guidKey, uint unValue);
            [PreserveSig] int SetUINT64(ref Guid guidKey, ulong unValue);
            [PreserveSig] int SetDouble(ref Guid guidKey, double fValue);
            [PreserveSig] int SetGUID(ref Guid guidKey, ref Guid guidValue);
            [PreserveSig] int SetString(ref Guid guidKey, [MarshalAs(UnmanagedType.LPWStr)] string wszValue);
            [PreserveSig] int SetBlob(ref Guid guidKey, byte[] pBuf, uint cbBufSize);
            [PreserveSig] int SetUnknown(ref Guid guidKey, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
            [PreserveSig] int LockStore();
            [PreserveSig] int UnlockStore();
            [PreserveSig] int GetCount(out uint pcItems);
            [PreserveSig] int GetItemByIndex(uint unIndex, out Guid pguidKey, IntPtr pValue);
            [PreserveSig] int CopyAllItems(IMFAttributes pDest);
            [PreserveSig] int GetSampleFlags(out uint pdwSampleFlags);
            [PreserveSig] int SetSampleFlags(uint dwSampleFlags);
            [PreserveSig] int GetSampleTime(out long phnsSampleTime);
            [PreserveSig] int SetSampleTime(long hnsSampleTime);
            [PreserveSig] int GetSampleDuration(out long phnsSampleDuration);
            [PreserveSig] int SetSampleDuration(long hnsSampleDuration);
            [PreserveSig] int GetBufferCount(out uint pdwBufferCount);
            [PreserveSig] int GetBufferByIndex(uint dwIndex, out IMFMediaBuffer ppBuffer);
            [PreserveSig] int ConvertToContiguousBuffer(out IMFMediaBuffer ppBuffer);
        }

        [ComImport, Guid("70ae66f2-c809-4e4f-8915-bdcb406b7993"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMFSourceReader
        {
            [PreserveSig] int GetStreamSelection(uint dwStreamIndex, out bool pfSelected);
            [PreserveSig] int SetStreamSelection(uint dwStreamIndex, bool fSelected);
            [PreserveSig] int GetNativeMediaType(uint dwStreamIndex, uint dwMediaTypeIndex, out IMFMediaType ppMediaType);
            [PreserveSig] int GetCurrentMediaType(uint dwStreamIndex, out IMFMediaType ppMediaType);
            [PreserveSig] int SetCurrentMediaType(uint dwStreamIndex, IntPtr pdwReserved, IMFMediaType pMediaType);
            [PreserveSig] int SetCurrentPosition(ref Guid guidTimeFormat, IntPtr varPosition);
            [PreserveSig] int ReadSample(uint dwStreamIndex, uint dwControlFlags, out uint pdwActualStreamIndex, out uint pdwStreamFlags, out long pllTimestamp, out IMFSample ppSample);
            [PreserveSig] int Flush(uint dwStreamIndex);
            [PreserveSig] int GetServiceForStream(uint dwStreamIndex, ref Guid guidService, ref Guid riid, [MarshalAs(UnmanagedType.IUnknown)] out object ppvObject);
            [PreserveSig] int GetPresentationAttribute(uint dwStreamIndex, ref Guid guidAttribute, IntPtr pvarAttribute);
        }

        public static byte[] NormalizeBgraFrameToTopDown(byte[] rawSrc, int width, int height, int rawStride)
        {
            if (rawSrc == null || width <= 0 || height <= 0) return null;
            int rowBytes = width * 4;
            int absStride = rawStride == 0 ? rowBytes : Math.Abs(rawStride);
            if (absStride < rowBytes) absStride = rowBytes;
            if ((long)absStride * height > rawSrc.Length) return null;

            byte[] dst = new byte[rowBytes * height];
            bool bottomUp = rawStride < 0;
            for (int y = 0; y < height; y++)
            {
                int srcRow = bottomUp ? (height - 1 - y) : y;
                Buffer.BlockCopy(rawSrc, srcRow * absStride, dst, y * rowBytes, rowBytes);
            }
            return dst;
        }

        private static double EstimateSampledBrightness(IntPtr ptr, int byteLen)
        {
            if (ptr == IntPtr.Zero || byteLen < 4) return 0.0;
            int step = Math.Max(4, byteLen / 1600);
            step = (step / 4) * 4;
            if (step < 4) step = 4;
            long sum = 0;
            int count = 0;
            for (int off = 0; off + 2 < byteLen; off += step)
            {
                sum += Marshal.ReadByte(ptr, off) + Marshal.ReadByte(ptr, off + 1) + Marshal.ReadByte(ptr, off + 2);
                count += 3;
            }
            return count > 0 ? ((double)sum / count) : 0.0;
        }

        private static bool TryReadRgb32FromSource(IntPtr srcPtr, out byte[] topDownBgra, out int widthOut, out int heightOut)
        {
            topDownBgra = null;
            widthOut = 0;
            heightOut = 0;

            IMFAttributes rdrAttr = null;
            IMFSourceReader reader = null;
            try
            {
                if (MFCreateAttributes(out rdrAttr, 1) < 0 || rdrAttr == null) return false;
                Guid kVp = MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING;
                rdrAttr.SetUINT32(ref kVp, 1);

                if (MFCreateSourceReaderFromMediaSource(srcPtr, rdrAttr, out reader) < 0 || reader == null) return false;

                IMFMediaType wantType;
                if (MFCreateMediaType(out wantType) < 0 || wantType == null) return false;
                int setHr;
                try
                {
                    Guid kMaj = MF_MT_MAJOR_TYPE;
                    Guid vMaj = MFMediaType_Video;
                    Guid kSub = MF_MT_SUBTYPE;
                    Guid vSub = MFVideoFormat_RGB32;
                    wantType.SetGUID(ref kMaj, ref vMaj);
                    wantType.SetGUID(ref kSub, ref vSub);
                    setHr = reader.SetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, IntPtr.Zero, wantType);

                    // Bila format bawaan kamera menolak konversi langsung, pilih profil native terlebih dahulu lalu ulangi RGB32
                    if (setHr < 0)
                    {
                        for (uint nIdx = 0; nIdx < 16; nIdx++)
                        {
                            IMFMediaType natType;
                            if (reader.GetNativeMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, nIdx, out natType) < 0 || natType == null) break;
                            try
                            {
                                reader.SetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, IntPtr.Zero, natType);
                            }
                            finally { Marshal.ReleaseComObject(natType); }

                            setHr = reader.SetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, IntPtr.Zero, wantType);
                            if (setHr >= 0) break;
                        }
                    }
                }
                finally { Marshal.ReleaseComObject(wantType); }

                if (setHr < 0) return false;

                IMFMediaType curType;
                if (reader.GetCurrentMediaType(MF_SOURCE_READER_FIRST_VIDEO_STREAM, out curType) < 0 || curType == null) return false;
                int w = 0;
                int h = 0;
                int stride = 0;
                try
                {
                    ulong fsVal;
                    Guid kFs = MF_MT_FRAME_SIZE;
                    if (curType.GetUINT64(ref kFs, out fsVal) >= 0)
                    {
                        w = (int)(fsVal >> 32);
                        h = (int)(fsVal & 0xFFFFFFFFUL);
                    }
                    uint strideU;
                    Guid kSt = MF_MT_DEFAULT_STRIDE;
                    if (curType.GetUINT32(ref kSt, out strideU) >= 0)
                    {
                        stride = unchecked((int)strideU);
                    }
                }
                finally { Marshal.ReleaseComObject(curType); }

                if (w < 64 || h < 64 || w > 8192 || h > 8192) return false;
                int rowBytes = w * 4;
                int absStride = stride == 0 ? rowBytes : Math.Abs(stride);
                if (absStride < rowBytes) absStride = rowBytes;
                long neededBytes = (long)absStride * h;

                byte[] latestRaw = null;
                int validFrames = 0;
                System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();

                for (int attempt = 0; attempt < 18 && sw.ElapsedMilliseconds < 3400; attempt++)
                {
                    uint actIdx, flags;
                    long ts;
                    IMFSample sample;
                    int rHr = reader.ReadSample(MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, out actIdx, out flags, out ts, out sample);
                    if (rHr < 0) break;
                    if (sample == null) continue;

                    try
                    {
                        IMFMediaBuffer buf;
                        if (sample.ConvertToContiguousBuffer(out buf) >= 0 && buf != null)
                        {
                            try
                            {
                                IntPtr dataPtr;
                                uint maxLen, curLen;
                                if (buf.Lock(out dataPtr, out maxLen, out curLen) >= 0)
                                {
                                    try
                                    {
                                        if (dataPtr != IntPtr.Zero && curLen >= (uint)neededBytes)
                                        {
                                            validFrames++;
                                            double luma = EstimateSampledBrightness(dataPtr, (int)neededBytes);
                                            bool enoughWarmup = (validFrames >= 4 && luma >= 4.0) || validFrames >= 10;
                                            if (enoughWarmup || latestRaw == null)
                                            {
                                                if (latestRaw == null || latestRaw.Length != (int)neededBytes)
                                                {
                                                    latestRaw = new byte[(int)neededBytes];
                                                }
                                                Marshal.Copy(dataPtr, latestRaw, 0, (int)neededBytes);
                                            }
                                            if (enoughWarmup) break;
                                        }
                                    }
                                    finally { buf.Unlock(); }
                                }
                            }
                            finally { Marshal.ReleaseComObject(buf); }
                        }
                    }
                    finally { Marshal.ReleaseComObject(sample); }
                }

                if (latestRaw == null) return false;
                topDownBgra = NormalizeBgraFrameToTopDown(latestRaw, w, h, stride);
                if (topDownBgra == null) return false;
                widthOut = w;
                heightOut = h;
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (reader != null) { try { Marshal.ReleaseComObject(reader); } catch { } }
                if (rdrAttr != null) { try { Marshal.ReleaseComObject(rdrAttr); } catch { } }
            }
        }

        public static bool TryCaptureRgb32Frame(out byte[] topDownBgraOut, out int widthOut, out int heightOut)
        {
            byte[] capturedBytes = null;
            int capW = 0;
            int capH = 0;
            bool ok = false;

            System.Threading.Thread t = new System.Threading.Thread(delegate()
            {
                int coHr = -1;
                bool mfStarted = false;
                IMFAttributes enumAttr = null;
                IntPtr ppActivates = IntPtr.Zero;
                uint devCount = 0;
                try
                {
                    coHr = CoInitializeEx(IntPtr.Zero, 0);
                    if (MFStartup(MF_VERSION, 0) < 0) return;
                    mfStarted = true;

                    if (MFCreateAttributes(out enumAttr, 1) < 0 || enumAttr == null) return;
                    Guid kType = MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE;
                    Guid vVid = MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID;
                    enumAttr.SetGUID(ref kType, ref vVid);

                    if (MFEnumDeviceSources(enumAttr, out ppActivates, out devCount) < 0 || devCount == 0 || ppActivates == IntPtr.Zero)
                    {
                        return;
                    }

                    for (int i = 0; i < (int)devCount && !ok; i++)
                    {
                        IntPtr actPtr = Marshal.ReadIntPtr(ppActivates, i * IntPtr.Size);
                        if (actPtr == IntPtr.Zero) continue;

                        IMFActivate activate = null;
                        IntPtr srcPtr = IntPtr.Zero;
                        try
                        {
                            activate = (IMFActivate)Marshal.GetObjectForIUnknown(actPtr);
                            Guid iidSrc = IID_IMFMediaSource;
                            if (activate.ActivateObject(ref iidSrc, out srcPtr) >= 0 && srcPtr != IntPtr.Zero)
                            {
                                byte[] frameBytes;
                                int fw, fh;
                                if (TryReadRgb32FromSource(srcPtr, out frameBytes, out fw, out fh))
                                {
                                    capturedBytes = frameBytes;
                                    capW = fw;
                                    capH = fh;
                                    ok = true;
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            if (srcPtr != IntPtr.Zero) { try { Marshal.Release(srcPtr); } catch { } }
                            if (activate != null)
                            {
                                try { activate.ShutdownObject(); } catch { }
                                try { Marshal.ReleaseComObject(activate); } catch { }
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    if (ppActivates != IntPtr.Zero)
                    {
                        for (int i = 0; i < (int)devCount; i++)
                        {
                            IntPtr p = Marshal.ReadIntPtr(ppActivates, i * IntPtr.Size);
                            if (p != IntPtr.Zero) { try { Marshal.Release(p); } catch { } }
                        }
                        Marshal.FreeCoTaskMem(ppActivates);
                    }
                    if (enumAttr != null) { try { Marshal.ReleaseComObject(enumAttr); } catch { } }
                    if (mfStarted) { try { MFShutdown(); } catch { } }
                    if (coHr >= 0) { try { CoUninitialize(); } catch { } }
                }
            });
            t.IsBackground = true;
            t.SetApartmentState(System.Threading.ApartmentState.MTA);
            t.Start();
            t.Join(7500);

            topDownBgraOut = capturedBytes;
            widthOut = capW;
            heightOut = capH;
            return ok && capturedBytes != null && capW > 0 && capH > 0;
        }
    }
}
