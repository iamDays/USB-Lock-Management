// Interop/NativeWin32.FileSystem.cs - Reparse/Hardlink-Safe File I/O, Canonical Paths, Handle ACL Hardening & Quarantine Move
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
        private static string TryGetLongPathDynamic(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            int cap = Math.Max(1024, path.Length + 64);
            StringBuilder sb = new StringBuilder(cap);
            uint len = GetLongPathNameW(path, sb, (uint)sb.Capacity);
            if (len > 0 && len < (uint)sb.Capacity) return sb.ToString();
            if (len >= (uint)sb.Capacity && len <= 8192U)
            {
                StringBuilder sb2 = new StringBuilder((int)len + 2);
                uint len2 = GetLongPathNameW(path, sb2, (uint)sb2.Capacity);
                if (len2 > 0 && len2 < (uint)sb2.Capacity) return sb2.ToString();
            }
            return null;
        }

        // V13-H2 / V13-M1 / V14-L1: Canonicalize path via GetFullPath + dynamic GetLongPathNameW (expanding 8.3 names like PROGRA~3)
        // while NEVER stripping the trailing backslash from a drive root (e.g. keep "C:\", never produce drive-relative "C:").
        public static string NormalizeCanonicalPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return string.Empty;
            string full = Path.GetFullPath(path);
            try
            {
                string expanded = TryGetLongPathDynamic(full);
                if (!string.IsNullOrEmpty(expanded))
                {
                    full = expanded;
                }
                else
                {
                    // Target leaf may not exist yet: expand longest existing ancestor
                    string prefix = full;
                    List<string> tail = new List<string>();
                    while (!string.IsNullOrEmpty(prefix))
                    {
                        string root = Path.GetPathRoot(prefix) ?? string.Empty;
                        if (string.Equals(prefix, root, StringComparison.OrdinalIgnoreCase)) break;
                        uint attr = GetFileAttributesW(prefix);
                        if (attr != INVALID_FILE_ATTRIBUTES)
                        {
                            string expPrefix = TryGetLongPathDynamic(prefix);
                            if (!string.IsNullOrEmpty(expPrefix))
                            {
                                string rebuilt = expPrefix;
                                for (int ti = tail.Count - 1; ti >= 0; ti--) rebuilt = Path.Combine(rebuilt, tail[ti]);
                                full = rebuilt;
                                break;
                            }
                            // V20-M7: Keep walking up when TryGetLongPathDynamic fails (e.g. restricted ACL) so parent 8.3 names expand
                        }
                        string leaf = Path.GetFileName(prefix);
                        if (!string.IsNullOrEmpty(leaf)) tail.Add(leaf);
                        prefix = Path.GetDirectoryName(prefix);
                    }
                }
            }
            catch { }
            string pathRoot = Path.GetPathRoot(full) ?? string.Empty;
            if (!string.IsNullOrEmpty(pathRoot))
            {
                string trimmed = full.TrimEnd('\\');
                if (string.Equals(trimmed + "\\", pathRoot, StringComparison.OrdinalIgnoreCase))
                {
                    return pathRoot;
                }
                return trimmed;
            }
            return full.TrimEnd('\\');
        }

        // V16-H7: Identify non-name-surrogate Windows Cloud Files (OneDrive Known Folder Move) reparse tags (0x9000001A family)
        // Always rejects name-surrogate tags (bit 0x20000000: Symlink 0xA000000C, Junction/MountPoint 0xA0000003).
        internal static bool IsCloudFilesReparseTag(uint tag)
        {
            if ((tag & 0x20000000U) != 0U) return false;
            return (tag & 0xFFFF0FFFU) == 0x9000001AU;
        }

        private static bool TryGetReparseTag(string existingPath, out uint tagOut)
        {
            tagOut = 0U;
            if (string.IsNullOrWhiteSpace(existingPath)) return false;
            IntPtr hFind = IntPtr.Zero;
            try
            {
                string query = existingPath.TrimEnd('\\');
                if (query.Length <= 2 && query.EndsWith(":", StringComparison.Ordinal)) return false;
                WIN32_FIND_DATAW fd;
                hFind = FindFirstFileW(query, out fd);
                if (hFind == IntPtr.Zero || hFind == new IntPtr(-1)) return false;
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0U) return false;
                tagOut = fd.dwReserved0;
                return true;
            }
            catch { return false; }
            finally
            {
                if (hFind != IntPtr.Zero && hFind != new IntPtr(-1)) { try { FindClose(hFind); } catch { } }
            }
        }

        // V11-C1 / V13-H2 / V13-H3 / V14-L1 / V16-H7: Strict reject-all reparse validation for internal privileged directories
        public static bool IsPathOrAncestorReparsePoint(string path, string stopAtAncestor)
        {
            return IsPathOrAncestorReparsePoint(path, stopAtAncestor, false);
        }

        // When allowCloudAncestor=true (user-chosen Export/Import/Restore paths), allow OneDrive IO_REPARSE_TAG_CLOUD on ancestor dirs
        // while still rejecting ALL reparse points on the leaf file AND all symlinks/junctions/name-surrogates on any ancestor.
        public static bool IsPathOrAncestorReparsePoint(string path, string stopAtAncestor, bool allowCloudAncestor)
        {
            if (string.IsNullOrWhiteSpace(path)) return true;
            try
            {
                string cur = NormalizeCanonicalPath(path);
                if (string.IsNullOrEmpty(cur)) return true;
                string stop = string.IsNullOrWhiteSpace(stopAtAncestor)
                    ? string.Empty
                    : NormalizeCanonicalPath(stopAtAncestor);
                bool reachedEnd = false;
                for (int guard = 0; guard < 128 && !string.IsNullOrEmpty(cur); guard++)
                {
                    uint attrs = GetFileAttributesW(cur);
                    if (attrs == INVALID_FILE_ATTRIBUTES)
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND)
                        {
                            // V13-H3: Fail closed on ERROR_ACCESS_DENIED (5) or any unexpected Win32 error
                            return true;
                        }
                    }
                    else if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U)
                    {
                        if (allowCloudAncestor)
                        {
                            uint rTag;
                            // V17-M1: OneDrive KFM Files On-Demand attaches IO_REPARSE_TAG_CLOUD* to BOTH ancestor folders AND synced leaf files;
                            // IsCloudFilesReparseTag strictly rejects all name-surrogate tags (symlinks/junctions) so NTFS path redirection stays blocked.
                            if (TryGetReparseTag(cur, out rTag) && IsCloudFilesReparseTag(rTag))
                            {
                                // Benign OneDrive Cloud Files placeholder; continue walking up
                            }
                            else
                            {
                                return true;
                            }
                        }
                        else
                        {
                            return true;
                        }
                    }

                    if (!string.IsNullOrEmpty(stop) && string.Equals(cur, stop, StringComparison.OrdinalIgnoreCase))
                    {
                        reachedEnd = true;
                        break;
                    }
                    string parent = Path.GetDirectoryName(cur);
                    if (string.IsNullOrEmpty(parent))
                    {
                        reachedEnd = true;
                        break;
                    }
                    string nextCur = NormalizeCanonicalPath(parent);
                    if (string.IsNullOrEmpty(nextCur) || string.Equals(nextCur, cur, StringComparison.OrdinalIgnoreCase))
                    {
                        reachedEnd = true;
                        break;
                    }
                    cur = nextCur;
                }
                return !reachedEnd;
            }
            catch
            {
                return true;
            }
        }

        private static readonly object _processPrivLock = new object();

        // --- V18-H9 / V18-C2 / V18-C1 Native Handle-Safe File & Registry Helpers ---
        private const uint GENERIC_READ_H            = 0x80000000U;
        private const uint DELETE_ACCESS             = 0x00010000U;
        private const uint READ_CONTROL_ACCESS       = 0x00020000U;
        private const uint WRITE_DAC_ACCESS          = 0x00040000U;
        private const uint WRITE_OWNER_ACCESS        = 0x00080000U;
        private const uint FILE_WRITE_ATTRS          = 0x00000100U;
        private const uint SHARE_ALL_ACCESS          = 0x00000007U;
        private const uint SHARE_READ_DELETE         = 0x00000005U;
        private const uint OPEN_EXISTING_H           = 3U;
        private const uint FLAG_BACKUP_SEMANTICS     = 0x02000000U;
        private const uint FLAG_OPEN_REPARSE_POINT   = 0x00200000U;
        private const uint FLAG_SEQUENTIAL_SCAN      = 0x08000000U;
        private const uint FILE_ATTR_READONLY        = 0x00000001U;
        private const uint FILE_READ_ONLY_VOL        = 0x00080000U;
        private const int  SE_FILE_OBJ               = 1;
        private const uint OWNER_SEC_INFO            = 0x00000001U;
        private const uint DACL_SEC_INFO             = 0x00000004U;
        private const uint PROTECTED_DACL_SEC_INFO   = 0x80000000U;

        [StructLayout(LayoutKind.Sequential)]
        private struct HANDLE_FILE_INFO
        {
            public uint Attrs;
            public uint CtLow, CtHigh, AtLow, AtHigh, WtLow, WtHigh;
            public uint VolSerial, SizeHigh, SizeLow, Links, IdHigh, IdLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_DISP_INFO
        {
            public byte DeleteFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_BASIC_ATTR_INFO
        {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
            public uint Pad;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(IntPtr hFile, out HANDLE_FILE_INFO info);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(IntPtr hFile, StringBuilder buf, uint cch, uint flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(IntPtr hFile, int infoClass, ref FILE_DISP_INFO info, uint cb);

        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "SetFileInformationByHandle")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileBasicInfoByHandle(IntPtr hFile, int infoClass, ref FILE_BASIC_ATTR_INFO info, uint cb);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetVolumeInformationW(
            string rootPath, StringBuilder volName, uint volNameLen,
            out uint serial, out uint maxComp, out uint fsFlags,
            StringBuilder fsName, uint fsNameLen);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint SetSecurityInfo(
            IntPtr handle, int objectType, uint secInfo,
            IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSecurityDescriptorDacl(
            IntPtr pSecDesc,
            [MarshalAs(UnmanagedType.Bool)] out bool daclPresent,
            out IntPtr pDacl,
            [MarshalAs(UnmanagedType.Bool)] out bool daclDefaulted);

        private static string GetFinalPathForOpenHandle(IntPtr hObj)
        {
            StringBuilder sb = new StringBuilder(1024);
            uint n = GetFinalPathNameByHandleW(hObj, sb, (uint)sb.Capacity, 0U);
            if (n == 0U || n >= (uint)sb.Capacity) return string.Empty;
            string s = sb.ToString();
            if (s.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) s = @"\\" + s.Substring(8);
            else if (s.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase)) s = s.Substring(4);
            return s.TrimEnd('\\');
        }

        private const uint UNPROTECTED_DACL_SEC_INFO = 0x20000000U;

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool InitializeAcl(IntPtr pAcl, uint nAclLength, uint dwAclRevision);

        // V18-H9 / V19-H3: Handle-based owner + protected/inherited ACL update (zero path TOCTOU, bypasses user DENY ACEs via BACKUP_SEMANTICS)
        public static bool TryTakeOwnershipToAdmins(string path, bool isDirectory)
        {
            return TrySetHandleOwnerAndAcl(path, isDirectory, null, false);
        }

        public static bool TryApplyProtectedAdminAclByHandle(string path, bool isDirectory, bool allowUsersRead)
        {
            string sddl = isDirectory
                ? (allowUsersRead
                    ? "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
                    : "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
                : (allowUsersRead
                    ? "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
                    : "D:P(A;;FA;;;SY)(A;;FA;;;BA)");
            return TrySetHandleOwnerAndAcl(path, isDirectory, sddl, false);
        }

        public static bool TryResetChildHandleOwnerAndStripExplicitAces(string path, bool isDirectory)
        {
            return TrySetHandleOwnerAndAcl(path, isDirectory, null, true);
        }

        // V21-M4: Handle-based privileged junction/reparse removal (bypasses user DENY DELETE/WRITE_ATTRIBUTES ACEs via SeRestore+BACKUP_SEMANTICS without ever following the target!)
        public static bool TryRemoveHostileJunctionByHandle(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            lock (_processPrivLock)
            {
                IntPtr hTok = IntPtr.Zero;
                bool openedTok = false;
                IntPtr hObj = new IntPtr(-1);
                try
                {
                    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hTok) && hTok != IntPtr.Zero)
                    {
                        openedTok = true;
                        TrySetPrivilege(hTok, "SeRestorePrivilege", true);
                        TrySetPrivilege(hTok, "SeBackupPrivilege", true);
                    }
                    uint flags = FLAG_OPEN_REPARSE_POINT | FLAG_BACKUP_SEMANTICS;
                    hObj = CreateFileW(path, DELETE_ACCESS | FILE_WRITE_ATTRS | READ_CONTROL_ACCESS, SHARE_ALL_ACCESS, IntPtr.Zero, OPEN_EXISTING_H, flags, IntPtr.Zero);
                    if (hObj == IntPtr.Zero || hObj == new IntPtr(-1))
                    {
                        hObj = CreateFileW(path, DELETE_ACCESS, SHARE_ALL_ACCESS, IntPtr.Zero, OPEN_EXISTING_H, flags, IntPtr.Zero);
                    }
                    if (hObj == IntPtr.Zero || hObj == new IntPtr(-1)) return false;

                    HANDLE_FILE_INFO hfi;
                    if (!GetFileInformationByHandle(hObj, out hfi)) return false;
                    // Strictly refuse to touch non-reparse directories or normal files
                    if ((hfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0U) return false;

                    if ((hfi.Attrs & FILE_ATTR_READONLY) != 0U)
                    {
                        FILE_BASIC_ATTR_INFO fbi = new FILE_BASIC_ATTR_INFO();
                        fbi.FileAttributes = (hfi.Attrs & ~FILE_ATTR_READONLY);
                        if (fbi.FileAttributes == 0U) fbi.FileAttributes = 0x80U;
                        SetFileBasicInfoByHandle(hObj, 0, ref fbi, (uint)Marshal.SizeOf(typeof(FILE_BASIC_ATTR_INFO)));
                    }

                    FILE_DISP_INFO disp = new FILE_DISP_INFO { DeleteFile = 1 };
                    return SetFileInformationByHandle(hObj, 4, ref disp, (uint)Marshal.SizeOf(typeof(FILE_DISP_INFO)));
                }
                catch { return false; }
                finally
                {
                    if (hObj != IntPtr.Zero && hObj != new IntPtr(-1)) { try { CloseHandle(hObj); } catch { } }
                    if (openedTok && hTok != IntPtr.Zero)
                    {
                        TrySetPrivilege(hTok, "SeRestorePrivilege", false);
                        TrySetPrivilege(hTok, "SeBackupPrivilege", false);
                        try { CloseHandle(hTok); } catch { }
                    }
                }
            }
        }

        private static bool TrySetHandleOwnerAndAcl(string path, bool isDirectory, string daclSddl, bool resetToInheritedEmptyDacl)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;

            lock (_processPrivLock)
            {
                IntPtr hTok = IntPtr.Zero;
                bool openedTok = false;
                IntPtr hObj = new IntPtr(-1);
                IntPtr sdPtr = IntPtr.Zero;
                IntPtr emptyAclPtr = IntPtr.Zero;
                try
                {
                    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hTok) && hTok != IntPtr.Zero)
                    {
                        openedTok = true;
                        TrySetPrivilege(hTok, "SeTakeOwnershipPrivilege", true);
                        TrySetPrivilege(hTok, "SeRestorePrivilege", true);
                        TrySetPrivilege(hTok, "SeBackupPrivilege", true);
                    }

                    // V20-M7: Compute expectedNorm inside privilege block so 8.3 expansion sees elevated traversal
                    string expectedNorm;
                    try { expectedNorm = NormalizeCanonicalPath(path).TrimEnd('\\'); } catch { return false; }
                    if (string.IsNullOrEmpty(expectedNorm)) return false;

                    SecurityIdentifier sidAdmins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                    byte[] sidBytes = new byte[sidAdmins.BinaryLength];
                    sidAdmins.GetBinaryForm(sidBytes, 0);
                    GCHandle gcSid = GCHandle.Alloc(sidBytes, GCHandleType.Pinned);
                    try
                    {
                        bool needWriteDacl = !string.IsNullOrEmpty(daclSddl) || resetToInheritedEmptyDacl;
                        uint access = WRITE_OWNER_ACCESS | READ_CONTROL_ACCESS | (needWriteDacl ? WRITE_DAC_ACCESS : 0U);
                        // V19-H3: Always pass FLAG_BACKUP_SEMANTICS for BOTH files & dirs so SeBackup/SeRestore bypass user DENY DACLs!
                        uint flags = FLAG_OPEN_REPARSE_POINT | FLAG_BACKUP_SEMANTICS;
                        bool ownerAlreadySet = false;
                        hObj = CreateFileW(path, access, SHARE_ALL_ACCESS, IntPtr.Zero, OPEN_EXISTING_H, flags, IntPtr.Zero);
                        if (hObj == IntPtr.Zero || hObj == new IntPtr(-1))
                        {
                            int openErr = Marshal.GetLastWin32Error();
                            if (openErr != 5 || !needWriteDacl) return false;

                            // V20-M7: Handle-verified 2-step ownership-first recovery when DENY DACL blocks simultaneous WRITE_DAC before ownership changes
                            IntPtr hOwn = CreateFileW(path, WRITE_OWNER_ACCESS | READ_CONTROL_ACCESS, SHARE_ALL_ACCESS, IntPtr.Zero, OPEN_EXISTING_H, flags, IntPtr.Zero);
                            if (hOwn == IntPtr.Zero || hOwn == new IntPtr(-1))
                            {
                                hOwn = CreateFileW(path, WRITE_OWNER_ACCESS, SHARE_ALL_ACCESS, IntPtr.Zero, OPEN_EXISTING_H, flags, IntPtr.Zero);
                            }
                            if (hOwn == IntPtr.Zero || hOwn == new IntPtr(-1)) return false;
                            HANDLE_FILE_INFO ownHfi;
                            try
                            {
                                if (!GetFileInformationByHandle(hOwn, out ownHfi)) return false;
                                if ((ownHfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) return false;
                                if (((ownHfi.Attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U) != isDirectory) return false;
                                string ownFinal = GetFinalPathForOpenHandle(hOwn);
                                if (string.IsNullOrEmpty(ownFinal) || !string.Equals(ownFinal, expectedNorm, StringComparison.OrdinalIgnoreCase)) return false;
                                if (SetSecurityInfo(hOwn, SE_FILE_OBJ, OWNER_SEC_INFO, gcSid.AddrOfPinnedObject(), IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) != 0U) return false;
                            }
                            finally
                            {
                                try { CloseHandle(hOwn); } catch { }
                            }

                            ownerAlreadySet = true;
                            hObj = CreateFileW(path, READ_CONTROL_ACCESS | WRITE_DAC_ACCESS, SHARE_ALL_ACCESS, IntPtr.Zero, OPEN_EXISTING_H, flags, IntPtr.Zero);
                            if (hObj == IntPtr.Zero || hObj == new IntPtr(-1)) return false;

                            HANDLE_FILE_INFO postHfi;
                            if (!GetFileInformationByHandle(hObj, out postHfi)) return false;
                            if ((postHfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) return false;
                            if (((postHfi.Attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U) != isDirectory) return false;
                            // Verify exact same NTFS object identity (VolSerial + FileIndex) to prevent TOCTOU swap between step 1 and step 2
                            if (postHfi.VolSerial != ownHfi.VolSerial || postHfi.IdHigh != ownHfi.IdHigh || postHfi.IdLow != ownHfi.IdLow) return false;
                            string postFinal = GetFinalPathForOpenHandle(hObj);
                            if (string.IsNullOrEmpty(postFinal) || !string.Equals(postFinal, expectedNorm, StringComparison.OrdinalIgnoreCase)) return false;
                        }
                        else
                        {
                            HANDLE_FILE_INFO hfi;
                            if (!GetFileInformationByHandle(hObj, out hfi)) return false;
                            if ((hfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) return false;
                            bool actualIsDir = (hfi.Attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U;
                            if (actualIsDir != isDirectory) return false;

                            string finalNorm = GetFinalPathForOpenHandle(hObj);
                            if (string.IsNullOrEmpty(finalNorm) || !string.Equals(finalNorm, expectedNorm, StringComparison.OrdinalIgnoreCase))
                            {
                                return false;
                            }
                        }

                        IntPtr pDacl = IntPtr.Zero;
                        uint secFlags = ownerAlreadySet ? 0U : OWNER_SEC_INFO;
                        if (!string.IsNullOrEmpty(daclSddl))
                        {
                            uint sdSz;
                            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(daclSddl, SDDL_REVISION_1, out sdPtr, out sdSz) || sdPtr == IntPtr.Zero)
                            {
                                return false;
                            }
                            bool daclPres, daclDef;
                            if (!GetSecurityDescriptorDacl(sdPtr, out daclPres, out pDacl, out daclDef) || !daclPres || pDacl == IntPtr.Zero)
                            {
                                return false;
                            }
                            secFlags |= DACL_SEC_INFO | PROTECTED_DACL_SEC_INFO;
                        }
                        else if (resetToInheritedEmptyDacl)
                        {
                            emptyAclPtr = Marshal.AllocHGlobal(8);
                            if (!InitializeAcl(emptyAclPtr, 8U, 2U)) return false;
                            pDacl = emptyAclPtr;
                            secFlags |= DACL_SEC_INFO | UNPROTECTED_DACL_SEC_INFO;
                        }
                        IntPtr ownerArg = ownerAlreadySet ? IntPtr.Zero : gcSid.AddrOfPinnedObject();
                        uint rc = SetSecurityInfo(hObj, SE_FILE_OBJ, secFlags, ownerArg, IntPtr.Zero, pDacl, IntPtr.Zero);
                        return rc == 0U;
                    }
                    finally
                    {
                        gcSid.Free();
                    }
                }
                catch
                {
                    return false;
                }
                finally
                {
                    if (emptyAclPtr != IntPtr.Zero) { try { Marshal.FreeHGlobal(emptyAclPtr); } catch { } }
                    if (sdPtr != IntPtr.Zero) { try { LocalFree(sdPtr); } catch { } }
                    if (hObj != IntPtr.Zero && hObj != new IntPtr(-1)) { try { CloseHandle(hObj); } catch { } }
                    if (openedTok && hTok != IntPtr.Zero)
                    {
                        TrySetPrivilege(hTok, "SeTakeOwnershipPrivilege", false);
                        TrySetPrivilege(hTok, "SeRestorePrivilege", false);
                        TrySetPrivilege(hTok, "SeBackupPrivilege", false);
                        try { CloseHandle(hTok); } catch { }
                    }
                }
            }
        }

        // V18-C2 / V18-H11: Handle-verified quarantine move (no path TOCTOU, enforces maxBytes, detects write-protect & sharing violation)
        // V21-M8: Preserve literal Win32 paths with trailing dots or spaces (e.g. E:\evil.vbs.) via \\?\ prefix
        internal static string ToExtendedWin32PathIfTrailingDotOrSpace(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal)) return path;
            if (path.Length < 3 || path[1] != ':' || (path[2] != '\\' && path[2] != '/')) return path;
            string norm = path.Replace('/', '\\');
            string[] segs = norm.Split('\\');
            for (int i = 1; i < segs.Length; i++)
            {
                string s = segs[i];
                if (s.Length > 0 && (s[s.Length - 1] == '.' || s[s.Length - 1] == ' '))
                {
                    return @"\\?\" + norm;
                }
            }
            return path;
        }

        public static bool SafeMoveUsbFileToQuarantineNoReparse(
            string srcFullPath,
            string expectedDriveRoot,
            string destPath,
            long maxBytes,
            out long actualSizeOut,
            out bool tooLargeOut,
            out bool writeProtectedOut,
            out bool sharingViolationOut)
        {
            actualSizeOut = 0L;
            tooLargeOut = false;
            writeProtectedOut = false;
            sharingViolationOut = false;
            if (string.IsNullOrWhiteSpace(srcFullPath) || string.IsNullOrWhiteSpace(destPath)) return false;
            if (IsPathOrAncestorReparsePoint(destPath, null)) return false;

            string rootPrefix = string.Empty;
            if (!string.IsNullOrWhiteSpace(expectedDriveRoot))
            {
                rootPrefix = expectedDriveRoot.Trim();
                if (!rootPrefix.EndsWith("\\", StringComparison.Ordinal)) rootPrefix += "\\";
            }
            else
            {
                try { rootPrefix = Path.GetPathRoot(srcFullPath) ?? string.Empty; } catch { }
            }
            if (rootPrefix.Length < 3 || rootPrefix[1] != ':') return false;

            IntPtr hSrc = new IntPtr(-1);
            bool destCreated = false;
            try
            {
                // V20-M9 / V21-M8: Use SHARE_READ_DELETE AND \\?\ extended path when path has trailing dot/space (e.g. evil.vbs.) so Win32 never strips it!
                string openSrcPath = ToExtendedWin32PathIfTrailingDotOrSpace(srcFullPath);
                hSrc = CreateFileW(
                    openSrcPath,
                    GENERIC_READ_H | DELETE_ACCESS | FILE_WRITE_ATTRS,
                    SHARE_READ_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING_H,
                    FLAG_OPEN_REPARSE_POINT | FLAG_SEQUENTIAL_SCAN,
                    IntPtr.Zero);
                if (hSrc == IntPtr.Zero || hSrc == new IntPtr(-1))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 19) { writeProtectedOut = true; return false; }
                    if (err == 32 || err == 33) { sharingViolationOut = true; return false; }
                    if (err == 5)
                    {
                        uint vs, mc, fsf;
                        if (GetVolumeInformationW(rootPrefix, null, 0U, out vs, out mc, out fsf, null, 0U) && (fsf & FILE_READ_ONLY_VOL) != 0U)
                        {
                            writeProtectedOut = true;
                        }
                    }
                    return false;
                }

                HANDLE_FILE_INFO hfi;
                if (!GetFileInformationByHandle(hSrc, out hfi)) return false;
                if ((hfi.Attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0U) return false;

                long fSize = (((long)hfi.SizeHigh) << 32) | (long)hfi.SizeLow;
                actualSizeOut = fSize;
                if (maxBytes > 0L && fSize > maxBytes)
                {
                    tooLargeOut = true;
                    return false;
                }

                string finalSrc = GetFinalPathForOpenHandle(hSrc);
                if (string.IsNullOrEmpty(finalSrc) || !finalSrc.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                // Clear READONLY attribute directly on verified handle if set
                if ((hfi.Attrs & FILE_ATTR_READONLY) != 0U)
                {
                    FILE_BASIC_ATTR_INFO fbi = new FILE_BASIC_ATTR_INFO();
                    fbi.FileAttributes = (hfi.Attrs & ~FILE_ATTR_READONLY);
                    if (fbi.FileAttributes == 0U) fbi.FileAttributes = 0x80U; // FILE_ATTRIBUTE_NORMAL
                    SetFileBasicInfoByHandle(hSrc, 0, ref fbi, (uint)Marshal.SizeOf(typeof(FILE_BASIC_ATTR_INFO)));
                }

                using (SafeFileHandle sfh = new SafeFileHandle(hSrc, false))
                using (FileStream inFs = new FileStream(sfh, FileAccess.Read, 65536, false))
                using (FileStream outFs = new FileStream(destPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536))
                {
                    destCreated = true;
                    byte[] buf = new byte[65536];
                    long copied = 0L;
                    int r;
                    while ((r = inFs.Read(buf, 0, buf.Length)) > 0)
                    {
                        copied += r;
                        if (maxBytes > 0L && copied > maxBytes)
                        {
                            tooLargeOut = true;
                            return false;
                        }
                        outFs.Write(buf, 0, r);
                    }
                    outFs.Flush();
                    actualSizeOut = copied;
                }

                FILE_DISP_INFO disp = new FILE_DISP_INFO { DeleteFile = 1 };
                if (!SetFileInformationByHandle(hSrc, 4, ref disp, (uint)Marshal.SizeOf(typeof(FILE_DISP_INFO))))
                {
                    int derr = Marshal.GetLastWin32Error();
                    if (derr == 19) writeProtectedOut = true;
                    else if (derr == 32 || derr == 33) sharingViolationOut = true;
                    else if (derr == 5)
                    {
                        uint vs2, mc2, fsf2;
                        if (GetVolumeInformationW(rootPrefix, null, 0U, out vs2, out mc2, out fsf2, null, 0U) && (fsf2 & FILE_READ_ONLY_VOL) != 0U)
                            writeProtectedOut = true;
                        else
                            sharingViolationOut = true;
                    }
                    try { if (File.Exists(destPath)) File.Delete(destPath); } catch { }
                    return false;
                }

                destCreated = false; // Move succeeded cleanly
                return true;
            }
            catch (IOException)
            {
                sharingViolationOut = true;
                return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hSrc != IntPtr.Zero && hSrc != new IntPtr(-1)) { try { CloseHandle(hSrc); } catch { } }
                if (destCreated) { try { if (File.Exists(destPath)) File.Delete(destPath); } catch { } }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_ATTRIBUTE_TAG_INFO
        {
            public uint FileAttributes;
            public uint ReparseTag;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(IntPtr hFile, int fileInformationClass, out FILE_ATTRIBUTE_TAG_INFO info, uint bufferSize);

        private static bool TryGetHandleReparseTag(IntPtr hFile, out uint tagOut)
        {
            tagOut = 0U;
            if (hFile == IntPtr.Zero || hFile == new IntPtr(-1)) return false;
            FILE_ATTRIBUTE_TAG_INFO fati;
            if (!GetFileInformationByHandleEx(hFile, 9, out fati, (uint)Marshal.SizeOf(typeof(FILE_ATTRIBUTE_TAG_INFO)))) return false;
            if ((fati.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0U) return false;
            tagOut = fati.ReparseTag;
            return true;
        }

        private static bool OpenVerifiedDestinationHandleNoReparseOrHardLink(
            string destPath,
            string expDst,
            out IntPtr hDstOut,
            out bool createdNewOut,
            out string errOut)
        {
            hDstOut = new IntPtr(-1);
            createdNewOut = false;
            errOut = string.Empty;
            IntPtr hDst = CreateFileW(destPath, GENERIC_WRITE | READ_CONTROL_ACCESS | DELETE_ACCESS, 0U, IntPtr.Zero, 4U, FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (hDst == IntPtr.Zero || hDst == new IntPtr(-1))
            {
                int openErr = Marshal.GetLastWin32Error();
                // V21-H15: If destination is a regular non-hardlink ReadOnly file (Win32=5), clear FILE_ATTRIBUTE_READONLY strictly via verified open handle (zero symlink/hardlink TOCTOU!) then reopen!
                if (openErr == 5)
                {
                    IntPtr hRo = CreateFileW(destPath, 0x0080U | FILE_WRITE_ATTRS | READ_CONTROL_ACCESS, 0U, IntPtr.Zero, OPEN_EXISTING_H, FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                    if (hRo != IntPtr.Zero && hRo != new IntPtr(-1))
                    {
                        bool clearedRo = false;
                        try
                        {
                            HANDLE_FILE_INFO rfi;
                            if (GetFileInformationByHandle(hRo, out rfi) &&
                                (rfi.Attrs & FILE_ATTRIBUTE_DIRECTORY) == 0U &&
                                (rfi.Attrs & FILE_ATTR_READONLY) != 0U &&
                                rfi.Links <= 1U)
                            {
                                bool reparseOk = (rfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0U;
                                if (!reparseOk)
                                {
                                    uint rTag;
                                    reparseOk = TryGetHandleReparseTag(hRo, out rTag) && IsCloudFilesReparseTag(rTag);
                                }
                                string finRo = GetFinalPathForOpenHandle(hRo);
                                if (reparseOk && !string.IsNullOrEmpty(finRo) && string.Equals(finRo, expDst, StringComparison.OrdinalIgnoreCase))
                                {
                                    FILE_BASIC_ATTR_INFO fbi = new FILE_BASIC_ATTR_INFO();
                                    fbi.FileAttributes = (rfi.Attrs & ~FILE_ATTR_READONLY);
                                    if (fbi.FileAttributes == 0U) fbi.FileAttributes = 0x80U;
                                    clearedRo = SetFileBasicInfoByHandle(hRo, 0, ref fbi, (uint)Marshal.SizeOf(typeof(FILE_BASIC_ATTR_INFO)));
                                }
                            }
                        }
                        finally { try { CloseHandle(hRo); } catch { } }
                        if (clearedRo)
                        {
                            hDst = CreateFileW(destPath, GENERIC_WRITE | READ_CONTROL_ACCESS | DELETE_ACCESS, 0U, IntPtr.Zero, 4U, FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                            if (hDst == IntPtr.Zero || hDst == new IntPtr(-1)) openErr = Marshal.GetLastWin32Error();
                        }
                    }
                }
                if (hDst == IntPtr.Zero || hDst == new IntPtr(-1))
                {
                    errOut = "Gagal membuka lokasi tujuan (Win32=" + openErr + ").";
                    return false;
                }
            }
            bool createdNew = (Marshal.GetLastWin32Error() != 183); // ERROR_ALREADY_EXISTS = 183
            HANDLE_FILE_INFO dfi;
            if (!GetFileInformationByHandle(hDst, out dfi) || (dfi.Attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U)
            {
                errOut = "Lokasi tujuan adalah symlink/direktori.";
                hDstOut = hDst; createdNewOut = createdNew;
                return false;
            }
            if ((dfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U)
            {
                uint dTag;
                if (!TryGetHandleReparseTag(hDst, out dTag) || !IsCloudFilesReparseTag(dTag))
                {
                    errOut = "Lokasi tujuan adalah symlink/direktori.";
                    hDstOut = hDst; createdNewOut = createdNew;
                    return false;
                }
                // V20-M6 / V21-M5: Benign OneDrive Cloud Files placeholder -> reopen and verify exact NTFS (VolSerial, IdHigh, IdLow) + post-reopen FileAttributeTagInfo!
                uint origVol = dfi.VolSerial; uint origHi = dfi.IdHigh; uint origLo = dfi.IdLow;
                CloseHandle(hDst);
                hDst = new IntPtr(-1);
                hDst = CreateFileW(destPath, GENERIC_WRITE | READ_CONTROL_ACCESS | DELETE_ACCESS, 0U, IntPtr.Zero, OPEN_EXISTING_H, 0U, IntPtr.Zero);
                if (hDst == IntPtr.Zero || hDst == new IntPtr(-1))
                {
                    errOut = "Gagal membuka lokasi tujuan cloud.";
                    return false;
                }
                if (!GetFileInformationByHandle(hDst, out dfi) || (dfi.Attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U ||
                    dfi.VolSerial != origVol || dfi.IdHigh != origHi || dfi.IdLow != origLo)
                {
                    errOut = "Identitas lokasi tujuan cloud berubah saat dibuka ulang.";
                    hDstOut = hDst; createdNewOut = createdNew;
                    return false;
                }
                if ((dfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U)
                {
                    uint dTag2;
                    if (!TryGetHandleReparseTag(hDst, out dTag2) || !IsCloudFilesReparseTag(dTag2))
                    {
                        errOut = "Tag reparse lokasi tujuan berubah menjadi symlink.";
                        hDstOut = hDst; createdNewOut = createdNew;
                        return false;
                    }
                }
            }
            if (dfi.Links > 1U)
            {
                errOut = "Lokasi tujuan ditolak karena terdeteksi NTFS hard link.";
                hDstOut = hDst; createdNewOut = createdNew;
                return false;
            }
            string finDst = GetFinalPathForOpenHandle(hDst);
            if (string.IsNullOrEmpty(finDst) || !string.Equals(finDst, expDst, StringComparison.OrdinalIgnoreCase))
            {
                errOut = "Jalur tujuan dialihkan oleh junction/symlink.";
                hDstOut = hDst; createdNewOut = createdNew;
                return false;
            }
            hDstOut = hDst;
            createdNewOut = createdNew;
            return true;
        }

        // V21-H15: Handle-verified atomic byte/text writer for elevated ExportConfig / ExportLogsCsv (blocks symlink/junction TOCTOU AND NTFS hard links!)
        public static bool SafeWriteAllBytesNoReparseOrHardLink(string destPath, byte[] data, out string errOut)
        {
            errOut = string.Empty;
            if (string.IsNullOrWhiteSpace(destPath) || data == null)
            {
                errOut = "Jalur tujuan atau data kosong.";
                return false;
            }
            if (IsPathOrAncestorReparsePoint(destPath, null, true))
            {
                errOut = "Lokasi tujuan ditolak karena terdeteksi symlink/junction.";
                return false;
            }
            string expDst;
            try { expDst = NormalizeCanonicalPath(destPath).TrimEnd('\\'); }
            catch (Exception ex) { errOut = ex.Message; return false; }

            IntPtr hDst = new IntPtr(-1);
            bool createdNewDst = false;
            bool writeSucceeded = false;
            try
            {
                if (!OpenVerifiedDestinationHandleNoReparseOrHardLink(destPath, expDst, out hDst, out createdNewDst, out errOut))
                {
                    return false;
                }
                using (SafeFileHandle sfDst = new SafeFileHandle(hDst, false))
                using (FileStream outFs = new FileStream(sfDst, FileAccess.Write, 65536, false))
                {
                    outFs.SetLength(0);
                    if (data.Length > 0) outFs.Write(data, 0, data.Length);
                    outFs.Flush();
                }
                writeSucceeded = true;
                return true;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
            finally
            {
                if (hDst != IntPtr.Zero && hDst != new IntPtr(-1))
                {
                    if (!writeSucceeded && createdNewDst)
                    {
                        try
                        {
                            FILE_DISP_INFO disp = new FILE_DISP_INFO { DeleteFile = 1 };
                            SetFileInformationByHandle(hDst, 4, ref disp, (uint)Marshal.SizeOf(typeof(FILE_DISP_INFO)));
                        }
                        catch { }
                    }
                    try { CloseHandle(hDst); } catch { }
                }
            }
        }

        public static bool SafeWriteAllTextNoReparseOrHardLink(string destPath, string text, Encoding encoding, out string errOut)
        {
            Encoding enc = encoding ?? new UTF8Encoding(true);
            byte[] preamble = enc.GetPreamble();
            byte[] body = enc.GetBytes(text ?? string.Empty);
            byte[] full = new byte[preamble.Length + body.Length];
            if (preamble.Length > 0) Buffer.BlockCopy(preamble, 0, full, 0, preamble.Length);
            if (body.Length > 0) Buffer.BlockCopy(body, 0, full, preamble.Length, body.Length);
            return SafeWriteAllBytesNoReparseOrHardLink(destPath, full, out errOut);
        }

        // V19-M10 / V20-M6 / V21-M5: Handle-verified file copy for elevated UI & Quarantine Restore (blocks symlink/junction TOCTOU AND NTFS hard-link overwrites!)
        public static bool SafeCopyFileNoReparseOrHardLink(string srcPath, string destPath, out string errOut)
        {
            errOut = string.Empty;
            if (string.IsNullOrWhiteSpace(srcPath) || string.IsNullOrWhiteSpace(destPath))
            {
                errOut = "Jalur file kosong.";
                return false;
            }
            if (IsPathOrAncestorReparsePoint(srcPath, null, true) || IsPathOrAncestorReparsePoint(destPath, null, true))
            {
                errOut = "Lokasi sumber atau tujuan ditolak karena terdeteksi symlink/junction.";
                return false;
            }
            string expSrc, expDst;
            try
            {
                expSrc = NormalizeCanonicalPath(srcPath).TrimEnd('\\');
                expDst = NormalizeCanonicalPath(destPath).TrimEnd('\\');
            }
            catch (Exception ex) { errOut = ex.Message; return false; }

            IntPtr hSrc = new IntPtr(-1);
            IntPtr hDst = new IntPtr(-1);
            bool createdNewDst = false;
            bool copySucceeded = false;
            try
            {
                hSrc = CreateFileW(srcPath, GENERIC_READ_H, SHARE_READ_DELETE, IntPtr.Zero, OPEN_EXISTING_H, FLAG_OPEN_REPARSE_POINT | FLAG_SEQUENTIAL_SCAN, IntPtr.Zero);
                if (hSrc == IntPtr.Zero || hSrc == new IntPtr(-1)) { errOut = "Gagal membuka file sumber."; return false; }
                HANDLE_FILE_INFO sfi;
                if (!GetFileInformationByHandle(hSrc, out sfi) || (sfi.Attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U)
                {
                    errOut = "File sumber tidak valid atau berupa direktori.";
                    return false;
                }
                if ((sfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U)
                {
                    uint sTag;
                    if (!TryGetHandleReparseTag(hSrc, out sTag) || !IsCloudFilesReparseTag(sTag))
                    {
                        errOut = "File sumber tidak valid atau berupa symlink.";
                        return false;
                    }
                    // V20-M6 / V21-M5: Benign OneDrive Cloud Files placeholder -> reopen and verify exact NTFS object identity & tag!
                    uint sOrigVol = sfi.VolSerial; uint sOrigHi = sfi.IdHigh; uint sOrigLo = sfi.IdLow;
                    CloseHandle(hSrc);
                    hSrc = new IntPtr(-1);
                    hSrc = CreateFileW(srcPath, GENERIC_READ_H, SHARE_READ_DELETE, IntPtr.Zero, OPEN_EXISTING_H, FLAG_SEQUENTIAL_SCAN, IntPtr.Zero);
                    if (hSrc == IntPtr.Zero || hSrc == new IntPtr(-1)) { errOut = "Gagal membuka file sumber cloud."; return false; }
                    if (!GetFileInformationByHandle(hSrc, out sfi) || (sfi.Attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U ||
                        sfi.VolSerial != sOrigVol || sfi.IdHigh != sOrigHi || sfi.IdLow != sOrigLo)
                    {
                        errOut = "Identitas file sumber cloud berubah saat dibuka ulang.";
                        return false;
                    }
                    if ((sfi.Attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U)
                    {
                        uint sTag2;
                        if (!TryGetHandleReparseTag(hSrc, out sTag2) || !IsCloudFilesReparseTag(sTag2))
                        {
                            errOut = "Tag reparse file sumber berubah menjadi symlink.";
                            return false;
                        }
                    }
                }
                string finSrc = GetFinalPathForOpenHandle(hSrc);
                if (string.IsNullOrEmpty(finSrc) || !string.Equals(finSrc, expSrc, StringComparison.OrdinalIgnoreCase))
                {
                    errOut = "Jalur sumber berubah saat verifikasi handle.";
                    return false;
                }

                if (!OpenVerifiedDestinationHandleNoReparseOrHardLink(destPath, expDst, out hDst, out createdNewDst, out errOut))
                {
                    return false;
                }

                using (SafeFileHandle sfSrc = new SafeFileHandle(hSrc, false))
                using (SafeFileHandle sfDst = new SafeFileHandle(hDst, false))
                using (FileStream inFs = new FileStream(sfSrc, FileAccess.Read, 65536, false))
                using (FileStream outFs = new FileStream(sfDst, FileAccess.Write, 65536, false))
                {
                    outFs.SetLength(0);
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = inFs.Read(buf, 0, buf.Length)) > 0) outFs.Write(buf, 0, n);
                    outFs.Flush();
                }
                copySucceeded = true;
                return true;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
            finally
            {
                if (hDst != IntPtr.Zero && hDst != new IntPtr(-1))
                {
                    if (!copySucceeded && createdNewDst)
                    {
                        try
                        {
                            FILE_DISP_INFO disp = new FILE_DISP_INFO { DeleteFile = 1 };
                            SetFileInformationByHandle(hDst, 4, ref disp, (uint)Marshal.SizeOf(typeof(FILE_DISP_INFO)));
                        }
                        catch { }
                    }
                    try { CloseHandle(hDst); } catch { }
                }
                if (hSrc != IntPtr.Zero && hSrc != new IntPtr(-1)) { try { CloseHandle(hSrc); } catch { } }
            }
        }

        // --- V18-C1 / V18-H8 / V19-C1 / V19-H1 / V19-H2: Kernel-Verified Symlink-Proof Registry Helpers ---
        private const uint REG_OPT_CREATE_LINK    = 0x00000002U;
        private const uint REG_OPT_BACKUP_RESTORE = 0x00000004U;
        private const uint REG_OPT_OPEN_LINK      = 0x00000008U;
        private const uint REG_TYPE_DWORD         = 4U;
        private const uint KEY_QRY_VALUE          = 0x0001U;
        private const uint KEY_SET_VAL            = 0x0002U;
        private const uint KEY_CREATE_SUB         = 0x0004U;
        private const uint KEY_ENUM_SUB           = 0x0008U;
        private const uint KEY_DEL_ACCESS         = 0x00010000U;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyExW(IntPtr hKey, string subKey, uint ulOptions, uint samDesired, out IntPtr phkResult);

        [DllImport("advapi32.dll")]
        private static extern int RegOpenCurrentUser(uint samDesired, out IntPtr phkResult);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegSetValueExW")]
        private static extern int RegSetValueExDwordW(IntPtr hKey, string valName, int reserved, uint dwType, ref uint lpData, uint cbData);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegDeleteValueW(IntPtr hKey, string valName);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegEnumKeyExW(IntPtr hKey, uint idx, StringBuilder name, ref uint cchName, IntPtr res, IntPtr cls, IntPtr cchCls, IntPtr ft);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryInfoKeyW(IntPtr hKey, IntPtr cls, IntPtr cchCls, IntPtr res, out uint cSubKeys, IntPtr maxSub, IntPtr maxCls, out uint cValues, IntPtr maxValName, IntPtr maxVal, IntPtr sec, IntPtr ft);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryKey(IntPtr keyHandle, int keyInformationClass, IntPtr keyInformation, uint length, out uint resultLength);

        [DllImport("ntdll.dll")]
        private static extern int NtDeleteKey(IntPtr keyHandle);

        // V19-H2: Query kernel KeyFlagsInformation (class 5, offset 4 = REG_OPTION_CREATE_LINK 0x2) — immune to fake user-written SymbolicLinkValue values!
        public static bool IsRegistryKeyHandleSymlink(IntPtr hKey)
        {
            if (hKey == IntPtr.Zero) return false;
            // V21-L4: Predefined root pseudo-handles (HKCU/HKLM/HKU) are never registry symlinks (NtQueryKey class 5 returns STATUS_INVALID_HANDLE on them!)
            long hv = hKey.ToInt64();
            long hi = hv >> 32;
            uint lo = unchecked((uint)hv);
            if ((hi == -1L || hi == 0L) && lo >= 0x80000000U && lo <= 0x80000007U) return false;
            IntPtr buf = Marshal.AllocHGlobal(32);
            try
            {
                uint resLen = 0U;
                int st = NtQueryKey(hKey, 5, buf, 32U, out resLen);
                if (st != 0 || resLen < 8U) return true; // Fail-closed if kernel flags cannot be queried
                uint keyFlags = (uint)Marshal.ReadInt32(buf, 4);
                return (keyFlags & REG_OPT_CREATE_LINK) != 0U;
            }
            catch
            {
                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        internal static bool ProbeRegistryKeySymlinkForTest(bool useHklm, string subPath, out bool isSymlinkOut, out string kernelPathOut)
        {
            isSymlinkOut = false;
            kernelPathOut = string.Empty;
            IntPtr hRoot = useHklm ? new IntPtr(unchecked((int)0x80000002)) : new IntPtr(unchecked((int)0x80000001));
            IntPtr hKey = IntPtr.Zero;
            int rc = RegOpenKeyExW(hRoot, subPath ?? string.Empty, REG_OPT_OPEN_LINK, KEY_QRY_VALUE, out hKey);
            if (rc != 0 || hKey == IntPtr.Zero) return false;
            try
            {
                isSymlinkOut = IsRegistryKeyHandleSymlink(hKey);
                kernelPathOut = TryGetRegistryKeyKernelPath(hKey);
                return true;
            }
            finally { try { RegCloseKey(hKey); } catch { } }
        }

        internal static string TryGetRegistryKeyKernelPath(IntPtr hKey)
        {
            if (hKey == IntPtr.Zero) return string.Empty;
            // V20-C1: Predefined pseudo-handles (e.g. Registry.CurrentUser = 0x80000001) return STATUS_INVALID_HANDLE from ntdll!NtQueryKey!
            // Resolve HKEY_CURRENT_USER via RegOpenCurrentUser and map HKEY_LOCAL_MACHINE / HKEY_USERS directly to their kernel root paths.
            long hv = hKey.ToInt64();
            long hi = hv >> 32;
            uint lo = unchecked((uint)hv);
            if (hi == -1L || hi == 0L)
            {
                if (lo == 0x80000001U) // HKEY_CURRENT_USER
                {
                    IntPtr hReal = IntPtr.Zero;
                    if (RegOpenCurrentUser(KEY_QRY_VALUE, out hReal) == 0 && hReal != IntPtr.Zero)
                    {
                        try { return TryGetRegistryKeyKernelPath(hReal); }
                        finally { try { RegCloseKey(hReal); } catch { } }
                    }
                    return string.Empty;
                }
                if (lo == 0x80000002U) return @"\REGISTRY\MACHINE";
                if (lo == 0x80000003U) return @"\REGISTRY\USER";
            }

            uint bufSize = 2048U;
            IntPtr buf = Marshal.AllocHGlobal((int)bufSize);
            try
            {
                uint resLen = 0U;
                int st = NtQueryKey(hKey, 3, buf, bufSize, out resLen); // KeyNameInformation = 3
                // V20-H3: Retry dynamically if kernel path exceeds 2048 bytes (STATUS_BUFFER_OVERFLOW / STATUS_BUFFER_TOO_SMALL)
                if ((st == unchecked((int)0x80000005) || st == unchecked((int)0xC0000023)) && resLen > bufSize && resLen <= 65536U)
                {
                    Marshal.FreeHGlobal(buf);
                    buf = IntPtr.Zero;
                    bufSize = resLen + 16U;
                    buf = Marshal.AllocHGlobal((int)bufSize);
                    st = NtQueryKey(hKey, 3, buf, bufSize, out resLen);
                }
                if (st != 0 || resLen < 6U) return string.Empty;
                int nameBytes = Marshal.ReadInt32(buf, 0);
                if (nameBytes <= 0 || (long)nameBytes > (long)bufSize - 4L || (long)nameBytes > (long)resLen - 4L) return string.Empty;
                byte[] raw = new byte[nameBytes];
                Marshal.Copy(new IntPtr(buf.ToInt64() + 4L), raw, 0, nameBytes);
                return Encoding.Unicode.GetString(raw).TrimEnd('\0');
            }
            catch
            {
                return string.Empty;
            }
            finally
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            }
        }

        private static bool IsHandleConfinedToKernelPrefix(IntPtr hKey, string requiredRootPrefix)
        {
            if (string.IsNullOrEmpty(requiredRootPrefix)) return true;
            string kPath = TryGetRegistryKeyKernelPath(hKey);
            if (string.IsNullOrEmpty(kPath)) return false;
            return kPath.StartsWith(requiredRootPrefix + "\\", StringComparison.OrdinalIgnoreCase);
        }

        // V19-H1 / V20-H3: Require disp == REG_CREATED_NEW_KEY + kernel hive containment + NtDeleteKey cleanup + strict notFoundOut propagation
        private static bool TryOpenOrCreateSegmentNoLink(IntPtr hParent, string seg, string requiredRootPrefix, bool createMissing, uint samDesired, bool useBackupRestore, out IntPtr hOut, out bool notFoundOut)
        {
            hOut = IntPtr.Zero;
            notFoundOut = false;
            uint openOpts = REG_OPT_OPEN_LINK | (useBackupRestore ? REG_OPT_BACKUP_RESTORE : 0U);
            uint createOpts = useBackupRestore ? REG_OPT_BACKUP_RESTORE : 0U;
            uint sam = samDesired | KEY_QRY_VALUE;

            for (int attempt = 0; attempt < 3; attempt++)
            {
                IntPtr hTmp = IntPtr.Zero;
                int rc = RegOpenKeyExW(hParent, seg, openOpts, sam, out hTmp);
                if (rc == 0 && hTmp != IntPtr.Zero)
                {
                    bool isSym = IsRegistryKeyHandleSymlink(hTmp);
                    bool confined = IsHandleConfinedToKernelPrefix(hTmp, requiredRootPrefix);
                    if (isSym || !confined)
                    {
                        RegCloseKey(hTmp);
                        // V21-H4: When enforcing user-hive policy (createMissing + backup/restore), unlink hostile REG_LINK symlink node confined inside target hive via NtDeleteKey (never follows target!), then create the real key!
                        if (isSym && confined && createMissing && useBackupRestore && attempt < 2)
                        {
                            IntPtr hDelLink = IntPtr.Zero;
                            int drc = RegOpenKeyExW(hParent, seg, openOpts, KEY_DEL_ACCESS | KEY_QRY_VALUE, out hDelLink);
                            if (drc == 0 && hDelLink != IntPtr.Zero)
                            {
                                bool unlinked = false;
                                try
                                {
                                    if (IsRegistryKeyHandleSymlink(hDelLink) && IsHandleConfinedToKernelPrefix(hDelLink, requiredRootPrefix))
                                    {
                                        int ntDel = NtDeleteKey(hDelLink);
                                        unlinked = (ntDel == 0 || ntDel == unchecked((int)0xC000017C));
                                    }
                                }
                                finally { RegCloseKey(hDelLink); }
                                if (unlinked) continue;
                            }
                        }
                        return false;
                    }
                    hOut = hTmp;
                    return true;
                }
                if (!createMissing)
                {
                    if (rc == 2 || rc == 3) notFoundOut = true;
                    return false;
                }
                if (rc != 2) return false;

                uint disp = 0U;
                rc = RegCreateKeyExW(hParent, seg, 0, null, createOpts, sam | KEY_DEL_ACCESS, IntPtr.Zero, out hTmp, out disp);
                if (rc != 0 || hTmp == IntPtr.Zero) return false;
                if (disp != REG_CREATED_NEW_KEY)
                {
                    // Someone raced and created seg between RegOpenKeyExW and RegCreateKeyExW -> close & re-open with REG_OPT_OPEN_LINK!
                    RegCloseKey(hTmp);
                    continue;
                }
                if (IsRegistryKeyHandleSymlink(hTmp) || !IsHandleConfinedToKernelPrefix(hTmp, requiredRootPrefix))
                {
                    // V20-H3: Clean up any newly created key that escaped hive containment before closing handle
                    try { NtDeleteKey(hTmp); } catch { }
                    RegCloseKey(hTmp);
                    return false;
                }
                hOut = hTmp;
                return true;
            }
            return false;
        }

        private static bool WalkPathNoLink(IntPtr rootHKey, string subKeyPath, bool createMissing, uint leafSam, bool useBackupRestore, out IntPtr hLeafOut)
        {
            bool ignoredNotFound;
            return WalkPathNoLink(rootHKey, subKeyPath, createMissing, leafSam, useBackupRestore, out hLeafOut, out ignoredNotFound);
        }

        private static bool WalkPathNoLink(IntPtr rootHKey, string subKeyPath, bool createMissing, uint leafSam, bool useBackupRestore, out IntPtr hLeafOut, out bool notFoundOut)
        {
            hLeafOut = IntPtr.Zero;
            notFoundOut = false;
            if (rootHKey == IntPtr.Zero || string.IsNullOrWhiteSpace(subKeyPath)) return false;
            string[] segs = subKeyPath.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length == 0) return false;

            string rootKernelPrefix = TryGetRegistryKeyKernelPath(rootHKey);
            if (string.IsNullOrEmpty(rootKernelPrefix)) return false;

            IntPtr hCur = rootHKey;
            bool ownsCur = false;
            try
            {
                for (int i = 0; i < segs.Length; i++)
                {
                    bool isLast = (i == segs.Length - 1);
                    uint segSam = isLast ? leafSam : (KEY_QRY_VALUE | (createMissing ? KEY_CREATE_SUB : 0U));
                    IntPtr hNext;
                    bool segNotFound;
                    if (!TryOpenOrCreateSegmentNoLink(hCur, segs[i], rootKernelPrefix, createMissing, segSam, useBackupRestore, out hNext, out segNotFound))
                    {
                        notFoundOut = segNotFound;
                        return false;
                    }
                    if (ownsCur && hCur != IntPtr.Zero) RegCloseKey(hCur);
                    hCur = hNext;
                    ownsCur = true;
                }
                hLeafOut = hCur;
                ownsCur = false;
                return true;
            }
            finally
            {
                if (ownsCur && hCur != IntPtr.Zero) RegCloseKey(hCur);
            }
        }

        private static int _backupRestorePrivDepth = 0;

        private static void WithBackupRestorePrivs(bool enable, Action body)
        {
            if (!enable) { body(); return; }
            lock (_processPrivLock)
            {
                IntPtr hTok = IntPtr.Zero;
                bool toggledHere = false;
                _backupRestorePrivDepth++;
                try
                {
                    if (_backupRestorePrivDepth == 1 && OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hTok) && hTok != IntPtr.Zero)
                    {
                        toggledHere = true;
                        TrySetPrivilege(hTok, "SeRestorePrivilege", true);
                        TrySetPrivilege(hTok, "SeBackupPrivilege", true);
                    }
                    body();
                }
                finally
                {
                    _backupRestorePrivDepth--;
                    if (toggledHere && hTok != IntPtr.Zero)
                    {
                        if (_backupRestorePrivDepth == 0)
                        {
                            TrySetPrivilege(hTok, "SeRestorePrivilege", false);
                            TrySetPrivilege(hTok, "SeBackupPrivilege", false);
                        }
                        try { CloseHandle(hTok); } catch { }
                    }
                }
            }
        }

        public static bool SafeSetUserHiveDwordNoLink(RegistryKey rootHive, string subKeyPath, string valueName, uint value, bool useBackupRestore)
        {
            if (rootHive == null || string.IsNullOrWhiteSpace(subKeyPath)) return false;
            bool ok = false;
            WithBackupRestorePrivs(useBackupRestore, delegate
            {
                IntPtr hLeaf = IntPtr.Zero;
                try
                {
                    IntPtr hRoot = rootHive.Handle.DangerousGetHandle();
                    if (!WalkPathNoLink(hRoot, subKeyPath, true, KEY_SET_VAL | KEY_QRY_VALUE, useBackupRestore, out hLeaf)) return;
                    uint v = value;
                    ok = (RegSetValueExDwordW(hLeaf, valueName, 0, REG_TYPE_DWORD, ref v, 4U) == 0);
                }
                catch { ok = false; }
                finally { if (hLeaf != IntPtr.Zero) RegCloseKey(hLeaf); }
            });
            return ok;
        }

        public static bool SafeSetUserHiveStringNoLink(RegistryKey rootHive, string subKeyPath, string valueName, string value, bool useBackupRestore)
        {
            if (rootHive == null || string.IsNullOrWhiteSpace(subKeyPath)) return false;
            bool ok = false;
            WithBackupRestorePrivs(useBackupRestore, delegate
            {
                IntPtr hLeaf = IntPtr.Zero;
                try
                {
                    IntPtr hRoot = rootHive.Handle.DangerousGetHandle();
                    if (!WalkPathNoLink(hRoot, subKeyPath, true, KEY_SET_VAL | KEY_QRY_VALUE, useBackupRestore, out hLeaf)) return;
                    string s = value ?? string.Empty;
                    uint cb = (uint)((s.Length + 1) * 2);
                    ok = (RegSetValueExW(hLeaf, valueName, 0, REG_SZ, s, cb) == 0);
                }
                catch { ok = false; }
                finally { if (hLeaf != IntPtr.Zero) RegCloseKey(hLeaf); }
            });
            return ok;
        }

        public static bool SafeDeleteUserHiveValuesNoLink(RegistryKey rootHive, string subKeyPath, string[] valueNames, bool useBackupRestore, out int remainingValuesOut)
        {
            remainingValuesOut = -1;
            if (rootHive == null || string.IsNullOrWhiteSpace(subKeyPath) || valueNames == null) return false;
            int rem = -1;
            bool ok = false;
            WithBackupRestorePrivs(useBackupRestore, delegate
            {
                IntPtr hLeaf = IntPtr.Zero;
                try
                {
                    IntPtr hRoot = rootHive.Handle.DangerousGetHandle();
                    bool keyNotFound;
                    if (!WalkPathNoLink(hRoot, subKeyPath, false, KEY_SET_VAL | KEY_QRY_VALUE, useBackupRestore, out hLeaf, out keyNotFound))
                    {
                        // V20-H3: Return rem=0/ok=true ONLY when key genuinely does not exist; fail closed on symlink/ACCESS_DENIED/root error!
                        if (keyNotFound)
                        {
                            rem = 0;
                            ok = true;
                        }
                        return;
                    }
                    for (int i = 0; i < valueNames.Length; i++)
                    {
                        if (!string.IsNullOrEmpty(valueNames[i])) RegDeleteValueW(hLeaf, valueNames[i]);
                    }
                    uint cSub, cVals;
                    if (RegQueryInfoKeyW(hLeaf, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out cSub, IntPtr.Zero, IntPtr.Zero, out cVals, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) == 0)
                    {
                        rem = (int)cVals;
                    }
                    ok = true;
                }
                catch { ok = false; }
                finally { if (hLeaf != IntPtr.Zero) RegCloseKey(hLeaf); }
            });
            remainingValuesOut = rem;
            return ok;
        }

        private static bool DeleteRealSubKeyTreeRecursiveNoLink(IntPtr hParent, string keyName, string requiredRootPrefix, bool useBackupRestore, int depth)
        {
            if (depth > 8 || hParent == IntPtr.Zero || string.IsNullOrEmpty(keyName)) return false;
            IntPtr hSub = IntPtr.Zero;
            uint openOpts = REG_OPT_OPEN_LINK | (useBackupRestore ? REG_OPT_BACKUP_RESTORE : 0U);
            int rc = RegOpenKeyExW(hParent, keyName, openOpts, KEY_ENUM_SUB | KEY_QRY_VALUE | KEY_DEL_ACCESS, out hSub);
            if (rc == 2) return true; // Does not exist
            if (rc != 0 || hSub == IntPtr.Zero) return false;
            try
            {
                // V18-C1 / V19-C1: Verify kernel non-symlink + hive containment, recurse children, then delete via NtDeleteKey(hSub) directly on handle (zero TOCTOU & bypasses DENY DELETE)!
                if (IsRegistryKeyHandleSymlink(hSub) || !IsHandleConfinedToKernelPrefix(hSub, requiredRootPrefix)) return false;
                List<string> children = new List<string>();
                for (uint idx = 0; idx < 4096; idx++)
                {
                    StringBuilder nb = new StringBuilder(260);
                    uint nLen = (uint)nb.Capacity;
                    int erc = RegEnumKeyExW(hSub, idx, nb, ref nLen, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    if (erc == 259) break; // ERROR_NO_MORE_ITEMS
                    if (erc == 0 && nLen > 0) children.Add(nb.ToString());
                }
                for (int ci = 0; ci < children.Count; ci++)
                {
                    if (!DeleteRealSubKeyTreeRecursiveNoLink(hSub, children[ci], requiredRootPrefix, useBackupRestore, depth + 1)) return false;
                }
                int ntDel = NtDeleteKey(hSub);
                return ntDel == 0 || ntDel == unchecked((int)0xC000017C); // STATUS_SUCCESS or STATUS_KEY_DELETED
            }
            finally
            {
                RegCloseKey(hSub);
            }
        }

        public static bool SafeDeleteUserHiveSubKeyTreeNoLink(RegistryKey rootHive, string subKeyPath, bool useBackupRestore)
        {
            if (rootHive == null || string.IsNullOrWhiteSpace(subKeyPath)) return false;
            string[] segs = subKeyPath.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length == 0) return false;
            bool ok = false;
            WithBackupRestorePrivs(useBackupRestore, delegate
            {
                IntPtr hParent = IntPtr.Zero;
                bool ownsParent = false;
                try
                {
                    IntPtr hRoot = rootHive.Handle.DangerousGetHandle();
                    if (segs.Length == 1)
                    {
                        hParent = hRoot;
                    }
                    else
                    {
                        string parentPath = string.Join("\\", segs, 0, segs.Length - 1);
                        bool parentNotFound;
                        if (!WalkPathNoLink(hRoot, parentPath, false, KEY_ENUM_SUB | KEY_QRY_VALUE | KEY_DEL_ACCESS, useBackupRestore, out hParent, out parentNotFound))
                        {
                            // V20-H3: Only treat genuine missing parent as success; fail closed on symlink/ACCESS_DENIED
                            if (parentNotFound) ok = true;
                            return;
                        }
                        ownsParent = true;
                    }
                    string rootPrefix = TryGetRegistryKeyKernelPath(hRoot);
                    if (string.IsNullOrEmpty(rootPrefix)) return;
                    ok = DeleteRealSubKeyTreeRecursiveNoLink(hParent, segs[segs.Length - 1], rootPrefix, useBackupRestore, 0);
                }
                catch { ok = false; }
                finally { if (ownsParent && hParent != IntPtr.Zero) RegCloseKey(hParent); }
            });
            return ok;
        }

        // V19-H2: Open HKU\<SID> root directly with REG_OPT_OPEN_LINK | REG_OPT_BACKUP_RESTORE so user DENY ACE on HKCU root cannot block policy enforcement!
        public static bool SafeWithUserSidHiveNoLink(string userSid, bool useBackupRestore, Action<RegistryKey> action)
        {
            if (string.IsNullOrWhiteSpace(userSid) || action == null) return false;
            bool ok = false;
            WithBackupRestorePrivs(useBackupRestore, delegate
            {
                IntPtr hkeyUsers = new IntPtr(unchecked((int)0x80000003));
                IntPtr hSid = IntPtr.Zero;
                try
                {
                    uint openOpts = REG_OPT_OPEN_LINK | (useBackupRestore ? REG_OPT_BACKUP_RESTORE : 0U);
                    uint sam = KEY_QRY_VALUE | KEY_ENUM_SUB | KEY_CREATE_SUB | KEY_SET_VAL;
                    int rc = RegOpenKeyExW(hkeyUsers, userSid, openOpts, sam, out hSid);
                    if (rc != 0 || hSid == IntPtr.Zero) return;
                    if (IsRegistryKeyHandleSymlink(hSid))
                    {
                        RegCloseKey(hSid);
                        hSid = IntPtr.Zero;
                        return;
                    }
                    string kPath = TryGetRegistryKeyKernelPath(hSid);
                    if (string.IsNullOrEmpty(kPath) || !kPath.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
                    {
                        RegCloseKey(hSid);
                        hSid = IntPtr.Zero;
                        return;
                    }
                    using (SafeRegistryHandle srh = new SafeRegistryHandle(hSid, true))
                    {
                        hSid = IntPtr.Zero; // Ownership transferred to SafeRegistryHandle
                        using (RegistryKey rk = RegistryKey.FromHandle(srh))
                        {
                            action(rk);
                            ok = true;
                        }
                    }
                }
                catch { ok = false; }
                finally { if (hSid != IntPtr.Zero) { try { RegCloseKey(hSid); } catch { } } }
            });
            return ok;
        }

        public static bool TryCleanOfflineUserHive(string ntuserDatPath, Action<Microsoft.Win32.RegistryKey> cleaner)
        {
            if (cleaner == null || string.IsNullOrWhiteSpace(ntuserDatPath)) return false;
            try
            {
                if (!File.Exists(ntuserDatPath) || IsPathOrAncestorReparsePoint(ntuserDatPath, null)) return false;
            }
            catch { return false; }

            lock (_processPrivLock)
            {
            IntPtr hTok = IntPtr.Zero;
            bool openedTok = false;
            IntPtr hkeyUsers = new IntPtr(unchecked((int)0x80000003));
            string mountName = "USBLockClean_" + Guid.NewGuid().ToString("N").Substring(0, 12);
            int loadRc = -1;
            bool cleanedOk = false;
            bool unloadedOk = false;
            try
            {
                _backupRestorePrivDepth++;
                if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hTok) && hTok != IntPtr.Zero)
                {
                    openedTok = true;
                    TrySetPrivilege(hTok, "SeRestorePrivilege", true);
                    TrySetPrivilege(hTok, "SeBackupPrivilege", true);
                }

                // V16-M9: Retry briefly on ERROR_SHARING_VIOLATION (32) if ProfSvc is finishing logoff unload
                for (int lTry = 0; lTry < 4; lTry++)
                {
                    loadRc = RegLoadKeyW(hkeyUsers, mountName, ntuserDatPath);
                    if (loadRc == 0 || loadRc != 32) break;
                    try { Thread.Sleep(150); } catch { break; }
                }
                if (loadRc != 0) return false;

                // V19-H2: Open mounted offline hive with REG_OPT_OPEN_LINK | REG_OPT_BACKUP_RESTORE so user DENY ACE on root cannot block uninstall cleanup
                IntPtr hMount = IntPtr.Zero;
                int mRc = RegOpenKeyExW(hkeyUsers, mountName, REG_OPT_OPEN_LINK | REG_OPT_BACKUP_RESTORE, KEY_QRY_VALUE | KEY_ENUM_SUB | KEY_CREATE_SUB | KEY_SET_VAL, out hMount);
                if (mRc == 0 && hMount != IntPtr.Zero)
                {
                    using (SafeRegistryHandle srh = new SafeRegistryHandle(hMount, true))
                    using (Microsoft.Win32.RegistryKey rk = Microsoft.Win32.RegistryKey.FromHandle(srh))
                    {
                        if (rk != null)
                        {
                            cleaner(rk);
                            try { rk.Flush(); } catch { }
                            cleanedOk = true;
                        }
                    }
                }
            }
            catch
            {
                cleanedOk = false;
            }
            finally
            {
                if (loadRc == 0)
                {
                    for (int uTry = 0; uTry < 12; uTry++)
                    {
                        if (RegUnLoadKeyW(hkeyUsers, mountName) == 0)
                        {
                            unloadedOk = true;
                            break;
                        }
                        if (uTry == 0 || uTry == 3)
                        {
                            try { GC.Collect(); GC.WaitForPendingFinalizers(); } catch { }
                        }
                        try { Thread.Sleep(80 + (uTry * 40)); } catch { break; }
                    }
                }
                if (_backupRestorePrivDepth > 0) _backupRestorePrivDepth--;
                if (openedTok && hTok != IntPtr.Zero)
                {
                    if (_backupRestorePrivDepth == 0)
                    {
                        TrySetPrivilege(hTok, "SeRestorePrivilege", false);
                        TrySetPrivilege(hTok, "SeBackupPrivilege", false);
                    }
                    try { CloseHandle(hTok); } catch { }
                }
            }
            return cleanedOk && unloadedOk;
            }
        }

        private static bool IsSingleDirectoryTrustedAdminOwned(string singleDir, SecurityIdentifier sidSystem, SecurityIdentifier sidAdmins)
        {
            if (string.IsNullOrWhiteSpace(singleDir) || !Directory.Exists(singleDir)) return false;
            try
            {
                if ((File.GetAttributes(singleDir) & FileAttributes.ReparsePoint) != 0) return false;
                DirectorySecurity sec = Directory.GetAccessControl(singleDir, AccessControlSections.Owner | AccessControlSections.Access);
                // V12-C1: Reject non-canonical DACLs (which bypass RemoveAccessRuleSpecific and can hide Allow/Deny reordering)
                if (!sec.AreAccessRulesCanonical) return false;
                IdentityReference ownerRef = sec.GetOwner(typeof(SecurityIdentifier));
                SecurityIdentifier ownerSid = ownerRef as SecurityIdentifier;
                if (ownerSid == null || (!ownerSid.Equals(sidSystem) && !ownerSid.Equals(sidAdmins)))
                {
                    return false;
                }
                // V12-C1: Strict allowlist for non-SYSTEM/non-Admin Allow ACEs (only ReadAndExecute | Synchronize = 0x001200A9).
                // Rejects Write/Append/Delete/ChangePermissions/TakeOwnership as well as GENERIC_ALL (0x10000000),
                // GENERIC_WRITE (0x40000000), MAXIMUM_ALLOWED (0x02000000), ACCESS_SYSTEM_SECURITY (0x01000000),
                // and ALL InheritOnly ACEs (e.g., S-1-3-0 CREATOR OWNER or OICIIO generic write rules).
                const uint SafeReadOnlyMask = 0x001200A9U;
                AuthorizationRuleCollection rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier));
                // V14-L1: Reject NULL/empty DACLs (0 rules grants Everyone FullControl on a NULL DACL)
                if (rules == null || rules.Count == 0) return false;
                bool hasTrustedAdminOrSysAce = false;
                foreach (FileSystemAccessRule r in rules)
                {
                    if (r == null || r.AccessControlType != AccessControlType.Allow) continue;
                    SecurityIdentifier sid = r.IdentityReference as SecurityIdentifier;
                    if (sid == null) return false;
                    if (sid.Equals(sidSystem) || sid.Equals(sidAdmins))
                    {
                        hasTrustedAdminOrSysAce = true;
                        continue;
                    }
                    if ((r.PropagationFlags & PropagationFlags.InheritOnly) != 0) return false;
                    uint rawMask = unchecked((uint)(int)r.FileSystemRights);
                    if ((rawMask & ~SafeReadOnlyMask) != 0U)
                    {
                        return false;
                    }
                }
                return hasTrustedAdminOrSysAce;
            }
            catch
            {
                return false;
            }
        }

        public static bool IsDirectoryTrustedAdminOwned(string dirPath)
        {
            return IsDirectoryTrustedAdminOwned(dirPath, null);
        }

        // V13-M1 / V14-M5: Strict full-chain check up to known OS root or local volume root (rejects UNC/device paths & catches normalization errors)
        public static bool IsDirectoryTrustedAdminOwnedToVolumeRoot(string dirPath)
        {
            if (string.IsNullOrWhiteSpace(dirPath)) return false;
            try
            {
                string trimmedRaw = dirPath.Trim();
                if (trimmedRaw.StartsWith(@"\\", StringComparison.Ordinal)) return false;
                string cur = NormalizeCanonicalPath(trimmedRaw);
                if (string.IsNullOrEmpty(cur) || cur.StartsWith(@"\\", StringComparison.Ordinal)) return false;
                string[] osRoots = new string[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) ?? string.Empty,
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) ?? string.Empty,
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) ?? string.Empty,
                    Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? string.Empty
                };
                for (int i = 0; i < osRoots.Length; i++)
                {
                    if (string.IsNullOrWhiteSpace(osRoots[i])) continue;
                    string normOs = NormalizeCanonicalPath(osRoots[i]);
                    if (!string.IsNullOrEmpty(normOs) && cur.StartsWith(normOs + "\\", StringComparison.OrdinalIgnoreCase))
                    {
                        return IsDirectoryTrustedAdminOwned(cur, normOs);
                    }
                }
                string volRoot = Path.GetPathRoot(cur);
                if (string.IsNullOrEmpty(volRoot) || volRoot.StartsWith(@"\\", StringComparison.Ordinal)) return false;
                return IsDirectoryTrustedAdminOwned(cur, volRoot);
            }
            catch
            {
                return false;
            }
        }

        public static bool IsDirectoryTrustedAdminOwned(string dirPath, string stopBeforeAncestor)
        {
            if (string.IsNullOrWhiteSpace(dirPath) || !Directory.Exists(dirPath)) return false;
            if (IsPathOrAncestorReparsePoint(dirPath, null)) return false;
            try
            {
                SecurityIdentifier sidSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                SecurityIdentifier sidAdmins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                string cur = NormalizeCanonicalPath(dirPath);
                if (string.IsNullOrEmpty(cur)) return false;
                string stopRoot = string.Empty;
                if (!string.IsNullOrWhiteSpace(stopBeforeAncestor))
                {
                    stopRoot = NormalizeCanonicalPath(stopBeforeAncestor);
                }
                else
                {
                    // V12-C3 / V13-M1: For paths under ProgramData, Program Files, or Windows (expanded from 8.3 short paths),
                    // walk & verify every intermediate ancestor so a user-owned parent cannot rename-swap the subtree!
                    string[] osRoots = new string[]
                    {
                        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) ?? string.Empty,
                        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) ?? string.Empty,
                        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) ?? string.Empty,
                        Environment.GetFolderPath(Environment.SpecialFolder.Windows) ?? string.Empty
                    };
                    for (int i = 0; i < osRoots.Length; i++)
                    {
                        if (string.IsNullOrWhiteSpace(osRoots[i])) continue;
                        string normOs = NormalizeCanonicalPath(osRoots[i]);
                        if (!string.IsNullOrEmpty(normOs) && cur.StartsWith(normOs + "\\", StringComparison.OrdinalIgnoreCase))
                        {
                            stopRoot = normOs;
                            break;
                        }
                    }
                }

                if (string.IsNullOrEmpty(stopRoot))
                {
                    return IsSingleDirectoryTrustedAdminOwned(cur, sidSystem, sidAdmins);
                }

                bool checkedAny = false;
                bool reachedStopRoot = false;
                for (int guard = 0; guard < 64; guard++)
                {
                    if (string.Equals(cur, stopRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        reachedStopRoot = true;
                        break;
                    }
                    if (!IsSingleDirectoryTrustedAdminOwned(cur, sidSystem, sidAdmins)) return false;
                    checkedAny = true;
                    string parent = Path.GetDirectoryName(cur);
                    if (string.IsNullOrEmpty(parent)) break;
                    string nextCur = NormalizeCanonicalPath(parent);
                    if (string.IsNullOrEmpty(nextCur) || string.Equals(nextCur, cur, StringComparison.OrdinalIgnoreCase)) break;
                    cur = nextCur;
                }
                return checkedAny && reachedStopRoot;
            }
            catch
            {
                return false;
            }
        }

        public static bool SyncWindowsLocalWakeTask(bool enabled, string daysCsv, string timeHm, out string errorOut)
        {
            errorOut = string.Empty;
            string schtasks = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
            if (!File.Exists(schtasks))
            {
                errorOut = "schtasks.exe tidak ditemukan.";
                return false;
            }
            if (!enabled)
            {
                try { RunShutdownExe(schtasks, "/Delete /TN \"" + LocalWakeTaskName + "\" /F"); } catch { }
                return true;
            }

            EnableActivePlanWakeTimers();
            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string vendorDir = Path.Combine(progData, "Daysproject");
            string appDataRoot = Path.Combine(vendorDir, "USBLock");
            string safeTmpDir = Path.Combine(appDataRoot, "config");
            // V12-C3 / V13-H3 / V14-H7: Validate and heal ancestor-by-ancestor (ProgramData -> Daysproject -> USBLock -> config)
            // so a pre-created user-only DACL on Daysproject/USBLock cannot deadlock ACL healing via ERROR_ACCESS_DENIED.
            if (IsPathOrAncestorReparsePoint(progData, null))
            {
                errorOut = "Direktori sistem ProgramData tidak aman (terdeteksi symlink/reparse point).";
                return false;
            }
            try
            {
                // V22-M5: Invoke HardenTrustedAdminDirectoryTree unconditionally (no Directory.Exists pre-gate) so user-only DENY READ_ATTRIBUTES DACLs are healed before reparse checks!
                UsbEngine.TryRemoveHostileJunctionIfPresent(vendorDir);
                UsbEngine.HardenTrustedAdminDirectoryTree(vendorDir, false);
                if (IsPathOrAncestorReparsePoint(vendorDir, null))
                {
                    errorOut = "Direktori induk konfigurasi tidak aman (terdeteksi symlink/reparse point).";
                    return false;
                }
                if (!Directory.Exists(vendorDir)) Directory.CreateDirectory(vendorDir);
                UsbEngine.HardenTrustedAdminDirectoryTree(vendorDir, false);

                UsbEngine.TryRemoveHostileJunctionIfPresent(appDataRoot);
                UsbEngine.HardenTrustedAdminDirectoryTree(appDataRoot, false);
                if (IsPathOrAncestorReparsePoint(appDataRoot, null))
                {
                    errorOut = "Direktori aplikasi tidak aman (terdeteksi symlink/reparse point).";
                    return false;
                }
                if (!Directory.Exists(appDataRoot)) Directory.CreateDirectory(appDataRoot);
                UsbEngine.HardenTrustedAdminDirectoryTree(appDataRoot, false);

                UsbEngine.TryRemoveHostileJunctionIfPresent(safeTmpDir);
                UsbEngine.HardenTrustedAdminDirectoryTree(safeTmpDir, false);
                if (IsPathOrAncestorReparsePoint(safeTmpDir, null))
                {
                    errorOut = "Direktori konfigurasi tidak aman (terdeteksi symlink/reparse point).";
                    return false;
                }
                if (!Directory.Exists(safeTmpDir)) Directory.CreateDirectory(safeTmpDir);
                UsbEngine.HardenTrustedAdminDirectoryTree(safeTmpDir, false);
            }
            catch { }
            // V11-C1 / V12-C1 / V12-C3: Fail closed — verify ownership, canonical DACL, allowlist rights, AND ancestors!
            if (!IsDirectoryTrustedAdminOwned(safeTmpDir))
            {
                errorOut = "Direktori konfigurasi tidak memenuhi validasi kepemilikan Administrator/SYSTEM.";
                return false;
            }
            string tmpXml = Path.Combine(safeTmpDir, "usblock_wake_" + Guid.NewGuid().ToString("N") + ".xml");
            try
            {
                string xml = BuildLocalWakeTaskXml(daysCsv, timeHm);
                byte[] preamble = Encoding.Unicode.GetPreamble();
                byte[] content = Encoding.Unicode.GetBytes(xml);
                using (FileStream fs = new FileStream(tmpXml, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(preamble, 0, preamble.Length);
                    fs.Write(content, 0, content.Length);
                    fs.Flush();
                }
                int rc = RunShutdownExe(schtasks, string.Format("/Create /TN \"{0}\" /XML \"{1}\" /F", LocalWakeTaskName, tmpXml));
                if (rc == 0) return true;
                errorOut = "schtasks gagal mendaftarkan Wake Timer (exit code " + rc + ")";
                return false;
            }
            catch (Exception ex)
            {
                errorOut = ex.Message;
                return false;
            }
            finally
            {
                try { if (File.Exists(tmpXml)) File.Delete(tmpXml); } catch { }
            }
        }

        public static bool ExecuteWindowsPowerCommand(string action, int delaySeconds, string comment, out string errorOut)
        {
            errorOut = string.Empty;
            string act = (action ?? string.Empty).Trim();
            bool isCancel = string.Equals(act, "Cancel", StringComparison.OrdinalIgnoreCase);
            bool isRestart = string.Equals(act, "Restart", StringComparison.OrdinalIgnoreCase);
            bool isSleep = string.Equals(act, "Sleep", StringComparison.OrdinalIgnoreCase);
            if (isSleep)
            {
                IntPtr hTok = IntPtr.Zero;
                try
                {
                    EnableActivePlanWakeTimers();
                    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hTok) && hTok != IntPtr.Zero)
                    {
                        TryEnablePrivilege(hTok, "SeShutdownPrivilege");
                    }
                    if (SetSuspendState(false, false, false)) return true;
                    errorOut = "Windows gagal masuk mode Tidur (Sleep) (Win32=" + Marshal.GetLastWin32Error() + ").";
                    return false;
                }
                catch (Exception ex)
                {
                    errorOut = ex.Message;
                    return false;
                }
                finally
                {
                    if (hTok != IntPtr.Zero) { try { CloseHandle(hTok); } catch { } }
                }
            }
            if (!isCancel && !isRestart && !string.Equals(act, "Shutdown", StringComparison.OrdinalIgnoreCase))
            {
                errorOut = "Aksi daya tidak dikenal: " + act;
                return false;
            }
            int secs = delaySeconds < 0 ? 0 : (delaySeconds > 300 ? 300 : delaySeconds);
            string safeComment = (comment ?? string.Empty).Replace("\"", "'").Replace("\r", " ").Replace("\n", " ").Trim().TrimEnd('\\').Trim();
            if (safeComment.Length > 180) safeComment = safeComment.Substring(0, 180).TrimEnd('\\').Trim();

            string exe = Path.Combine(Environment.SystemDirectory, "shutdown.exe");
            string args;
            if (isCancel)
            {
                args = "/a";
            }
            else
            {
                string flag = isRestart ? "/r" : "/s";
                args = string.IsNullOrEmpty(safeComment)
                    ? string.Format("{0} /f /t {1} /d p:4:1", flag, secs)
                    : string.Format("{0} /f /t {1} /d p:4:1 /c \"{2}\"", flag, secs, safeComment);
            }

            try
            {
                int code = RunShutdownExe(exe, args);
                if (!isCancel && code == 1190)
                {
                    RunShutdownExe(exe, "/a");
                    code = RunShutdownExe(exe, args);
                }
                if (code == 0) return true;
                errorOut = isCancel
                    ? "Tidak ada jadwal shutdown/restart yang sedang berjalan."
                    : ("shutdown.exe gagal (exit code " + code + ")");
                return false;
            }
            catch (Exception ex)
            {
                errorOut = ex.Message;
                return false;
            }
        }

        private static int RunShutdownExe(string exe, string args)
        {
            ProcessStartInfo psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (Process p = Process.Start(psi))
            {
                if (p == null) return -1;
                if (!p.WaitForExit(5000)) return -2;
                return p.ExitCode;
            }
        }

        public static void ApplyDarkWindowFrame(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                int dark = 1;
                if (DwmSetWindowAttribute(hwnd, 20, ref dark, 4) != 0)
                {
                    DwmSetWindowAttribute(hwnd, 19, ref dark, 4);
                }
                // Windows 11 neutral graphite caption (#101216 -> 0x00161210), border (#262B33 -> 0x00332B26), text (#F4F4F5 -> 0x00F5F4F4)
                int capColor = 0x00161210;
                int bdrColor = 0x00332B26;
                int txtColor = 0x00F5F4F4;
                DwmSetWindowAttribute(hwnd, 35, ref capColor, 4);
                DwmSetWindowAttribute(hwnd, 34, ref bdrColor, 4);
                DwmSetWindowAttribute(hwnd, 36, ref txtColor, 4);
            }
            catch { }
        }
    }
}
