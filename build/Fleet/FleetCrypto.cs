// Fleet/FleetCrypto.cs - HMAC-SHA256, AES-256-CBC, Wake-on-LAN Magic Packet & Hub Firewall Worker
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace Daysproject.USBLock
{
    internal static class FleetCrypto
    {
        private const string DeviceAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

        public static string GenerateRandomDeviceId6()
        {
            byte[] buf = new byte[6];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(buf);
            }
            char[] chars = new char[6];
            for (int i = 0; i < 6; i++)
            {
                chars[i] = DeviceAlphabet[buf[i] & 31];
            }
            return new string(chars);
        }

        public static string GenerateNonce6()
        {
            byte[] buf = new byte[3];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(buf);
            }
            return BitConverter.ToString(buf).Replace("-", "");
        }

        public static string GenerateSecretKey()
        {
            byte[] buf = new byte[20];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(buf);
            }
            StringBuilder sb = new StringBuilder("HUB-", 36);
            for (int i = 0; i < buf.Length; i++)
            {
                sb.Append(DeviceAlphabet[buf[i] & 31]);
            }
            return sb.ToString();
        }

        public static bool IsValidDeviceId6(string id)
        {
            if (string.IsNullOrWhiteSpace(id)) return false;
            string up = id.Trim().ToUpperInvariant();
            if (up.Length != 6) return false;
            for (int i = 0; i < up.Length; i++)
            {
                if (DeviceAlphabet.IndexOf(up[i]) < 0) return false;
            }
            return true;
        }

        public static long NowUnix()
        {
            return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        public static string ComputeSha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(data ?? new byte[0]);
                return BitConverter.ToString(h).Replace("-", "").ToLowerInvariant();
            }
        }

        public static bool ConstantTimeEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= (a[i] ^ b[i]);
            }
            return diff == 0;
        }

        public static bool ConstantTimeEqualsBytes(byte[] a, int aOff, byte[] b, int bOff, int len)
        {
            if (a == null || b == null || len <= 0 || aOff < 0 || bOff < 0 || aOff + len > a.Length || bOff + len > b.Length) return false;
            int diff = 0;
            for (int i = 0; i < len; i++)
            {
                diff |= (a[aOff + i] ^ b[bOff + i]);
            }
            return diff == 0;
        }

        public static string GenerateNonceHex16()
        {
            byte[] buf = new byte[8];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(buf);
            }
            return BitConverter.ToString(buf).Replace("-", "").ToLowerInvariant();
        }

        public static string ComputeFleetHmac(string secretKey, string method, string path, string ts, byte[] body)
        {
            string key = (secretKey ?? string.Empty).Trim();
            string bodyHash = ComputeSha256Hex(body);
            string canonical = string.Format("{0}\n{1}\n{2}\n{3}",
                (method ?? "GET").Trim().ToUpperInvariant(),
                (path ?? "/").Trim(),
                (ts ?? "0").Trim(),
                bodyHash);
            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(key)))
            {
                byte[] sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
                return BitConverter.ToString(sig).Replace("-", "").ToLowerInvariant();
            }
        }

        public static string ComputeFleetHmacV2(string secretKey, string method, string path, string devId, string ts, string nonce, byte[] body)
        {
            string key = (secretKey ?? string.Empty).Trim();
            string bodyHash = ComputeSha256Hex(body);
            string canonical = string.Format("V2\n{0}\n{1}\n{2}\n{3}\n{4}\n{5}",
                (method ?? "GET").Trim().ToUpperInvariant(),
                (path ?? "/").Trim(),
                (devId ?? string.Empty).Trim().ToUpperInvariant(),
                (ts ?? "0").Trim(),
                (nonce ?? string.Empty).Trim().ToLowerInvariant(),
                bodyHash);
            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(key)))
            {
                byte[] sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
                return BitConverter.ToString(sig).Replace("-", "").ToLowerInvariant();
            }
        }

        public static bool VerifyFleetHmac(string secretKey, string method, string path, string ts, byte[] body, string providedSig, long nowUnix)
        {
            if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(providedSig)) return false;
            long reqTs;
            if (!long.TryParse((ts ?? string.Empty).Trim(), out reqTs)) return false;
            // V12-L4: Avoid signed 64-bit subtraction overflow (nowUnix - reqTs) in unchecked builds
            if (reqTs < (nowUnix - 300L) || reqTs > (nowUnix + 60L)) return false;

            string expected = ComputeFleetHmac(secretKey, method, path, ts, body);
            return ConstantTimeEquals(expected, providedSig.Trim().ToLowerInvariant());
        }

        public static bool VerifyFleetHmacIgnoreTime(string secretKey, string method, string path, string ts, byte[] body, string providedSig, out long reqTsOut)
        {
            reqTsOut = 0;
            if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(providedSig)) return false;
            if (!long.TryParse((ts ?? string.Empty).Trim(), out reqTsOut)) return false;
            string expected = ComputeFleetHmac(secretKey, method, path, ts, body);
            return ConstantTimeEquals(expected, providedSig.Trim().ToLowerInvariant());
        }

        public static bool VerifyFleetHmacV2(string secretKey, string method, string path, string devId, string ts, string nonce, byte[] body, string providedSig, long nowUnix)
        {
            if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(providedSig) || string.IsNullOrWhiteSpace(nonce)) return false;
            long reqTs;
            if (!long.TryParse((ts ?? string.Empty).Trim(), out reqTs)) return false;
            if (reqTs < (nowUnix - 300L) || reqTs > (nowUnix + 60L)) return false;

            string expected = ComputeFleetHmacV2(secretKey, method, path, devId, ts, nonce, body);
            return ConstantTimeEquals(expected, providedSig.Trim().ToLowerInvariant());
        }

        public static bool VerifyFleetHmacV2IgnoreTime(string secretKey, string method, string path, string devId, string ts, string nonce, byte[] body, string providedSig, out long reqTsOut)
        {
            reqTsOut = 0;
            if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(providedSig) || string.IsNullOrWhiteSpace(nonce)) return false;
            if (!long.TryParse((ts ?? string.Empty).Trim(), out reqTsOut)) return false;
            string expected = ComputeFleetHmacV2(secretKey, method, path, devId, ts, nonce, body);
            return ConstantTimeEquals(expected, providedSig.Trim().ToLowerInvariant());
        }

        public static string ComputeResponseHmac(string secretKey, string method, string path, string reqTs, string reqNonce, string respTs, int statusCode, string bodySha256Hex)
        {
            string key = (secretKey ?? string.Empty).Trim();
            string canonical = string.Format("RESP\n{0}\n{1}\n{2}\n{3}\n{4}\n{5}\n{6}",
                (method ?? "GET").Trim().ToUpperInvariant(),
                (path ?? "/").Trim(),
                (reqTs ?? string.Empty).Trim(),
                (reqNonce ?? string.Empty).Trim().ToLowerInvariant(),
                (respTs ?? "0").Trim(),
                statusCode,
                (bodySha256Hex ?? string.Empty).Trim().ToLowerInvariant());
            using (HMACSHA256 hmac = new HMACSHA256(Encoding.UTF8.GetBytes(key)))
            {
                byte[] sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
                return BitConverter.ToString(sig).Replace("-", "").ToLowerInvariant();
            }
        }

        public static bool VerifyResponseHmac(string secretKey, string method, string path, string reqTs, string reqNonce, string respTs, int statusCode, string bodySha256Hex, string providedSig, long nowUnix)
        {
            if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(providedSig) || string.IsNullOrWhiteSpace(respTs)) return false;
            long rTs;
            if (!long.TryParse(respTs.Trim(), out rTs)) return false;
            if (rTs < (nowUnix - 300L) || rTs > (nowUnix + 300L)) return false;
            string expected = ComputeResponseHmac(secretKey, method, path, reqTs, reqNonce, respTs, statusCode, bodySha256Hex);
            return ConstantTimeEquals(expected, providedSig.Trim().ToLowerInvariant());
        }

        public static bool VerifyResponseHmacIgnoreTime(string secretKey, string method, string path, string reqTs, string reqNonce, string respTs, int statusCode, string bodySha256Hex, string providedSig)
        {
            if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(providedSig) || string.IsNullOrWhiteSpace(respTs) || string.IsNullOrWhiteSpace(reqNonce)) return false;
            long rTs;
            if (!long.TryParse(respTs.Trim(), out rTs)) return false;
            string expected = ComputeResponseHmac(secretKey, method, path, reqTs, reqNonce, respTs, statusCode, bodySha256Hex);
            return ConstantTimeEquals(expected, providedSig.Trim().ToLowerInvariant());
        }

        public static void ParseSemVerTuple(string raw, out int major, out int minor, out int patch)
        {
            major = 0; minor = 0; patch = 0;
            if (string.IsNullOrEmpty(raw)) return;
            string s = raw.Trim();
            if (s.StartsWith("v", StringComparison.OrdinalIgnoreCase)) s = s.Substring(1);
            int sp = s.IndexOfAny(new char[] { ' ', '-', '+' });
            if (sp > 0) s = s.Substring(0, sp);
            string[] parts = s.Split('.');
            if (parts.Length >= 1) int.TryParse(parts[0], out major);
            if (parts.Length >= 2) int.TryParse(parts[1], out minor);
            if (parts.Length >= 3) int.TryParse(parts[2], out patch);
            if (major < 0) major = 0;
            if (minor < 0) minor = 0;
            if (patch < 0) patch = 0;
        }

        public static int CompareSemVer(string versionA, string versionB)
        {
            int majA, minA, patA, majB, minB, patB;
            ParseSemVerTuple(versionA, out majA, out minA, out patA);
            ParseSemVerTuple(versionB, out majB, out minB, out patB);
            if (majA != majB) return majA.CompareTo(majB);
            if (minA != minB) return minA.CompareTo(minB);
            return patA.CompareTo(patB);
        }

        public static bool IsNewerVersion(string candidateVersion, string currentVersion)
        {
            if (string.IsNullOrEmpty(candidateVersion)) return false;
            return CompareSemVer(candidateVersion, currentVersion) > 0;
        }

        public static string ComputeFileSha256Hex(string filePath)
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return string.Empty;
            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("X2"));
                return sb.ToString();
            }
        }

        public static string NormalizeHubUrl(string raw, int defaultPort)
        {
            string s = (raw ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(s)) return string.Empty;
            if (!s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                s = "http://" + s;
            }
            s = s.TrimEnd('/');
            try
            {
                Uri u = new Uri(s);
                bool hasExplicitPort = s.LastIndexOf(':') > s.IndexOf("://", StringComparison.Ordinal) + 2;
                if (!hasExplicitPort && u.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
                {
                    int p = (defaultPort >= 1024 && defaultPort <= 65535) ? defaultPort : 47821;
                    return string.Format("http://{0}:{1}", u.Host, p);
                }
                return string.Format("{0}://{1}{2}", u.Scheme, u.Authority, u.AbsolutePath).TrimEnd('/');
            }
            catch
            {
                return s;
            }
        }

        public static string DetectPreferredLanIp()
        {
            string fallback = string.Empty;
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface nic = nics[i];
                    if (nic == null || nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    string desc = (nic.Description ?? string.Empty) + " " + (nic.Name ?? string.Empty);
                    bool isVirtual = desc.IndexOf("VirtualBox", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("VMware", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("vEthernet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("Loopback", StringComparison.OrdinalIgnoreCase) >= 0;

                    IPInterfaceProperties props = nic.GetIPProperties();
                    if (props == null) continue;
                    foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                    {
                        if (uni == null || uni.Address == null) continue;
                        if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string ip = uni.Address.ToString();
                        if (ip.StartsWith("127.", StringComparison.Ordinal) || ip.StartsWith("169.254.", StringComparison.Ordinal)) continue;
                        if (!isVirtual && (ip.StartsWith("192.168.", StringComparison.Ordinal) || ip.StartsWith("10.", StringComparison.Ordinal) || ip.StartsWith("172.", StringComparison.Ordinal)))
                        {
                            return ip;
                        }
                        if (string.IsNullOrEmpty(fallback)) fallback = ip;
                    }
                }
            }
            catch { }
            return !string.IsNullOrEmpty(fallback) ? fallback : "127.0.0.1";
        }

        public static string NormalizeMacAddress(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            StringBuilder hex = new StringBuilder(12);
            for (int i = 0; i < raw.Length; i++)
            {
                char ch = raw[i];
                if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))
                {
                    hex.Append(char.ToUpperInvariant(ch));
                }
            }
            if (hex.Length != 12) return string.Empty;
            string s = hex.ToString();
            if (s == "000000000000" || s == "FFFFFFFFFFFF") return string.Empty;
            return string.Format("{0}:{1}:{2}:{3}:{4}:{5}",
                s.Substring(0, 2), s.Substring(2, 2), s.Substring(4, 2),
                s.Substring(6, 2), s.Substring(8, 2), s.Substring(10, 2));
        }

        public static string DetectPreferredLanMac()
        {
            string fallbackAny = string.Empty;
            string fallbackWifi = string.Empty;
            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface nic = nics[i];
                    if (nic == null || nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    string desc = (nic.Description ?? string.Empty) + " " + (nic.Name ?? string.Empty);
                    bool isVirtual = desc.IndexOf("VirtualBox", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("VMware", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("vEthernet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("Hyper-V", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("Loopback", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("WireGuard", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("ZeroTier", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("Tailscale", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("Bluetooth", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     desc.IndexOf("TAP-Windows", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (isVirtual) continue;

                    PhysicalAddress pa = nic.GetPhysicalAddress();
                    if (pa == null) continue;
                    byte[] bytes = pa.GetAddressBytes();
                    if (bytes == null || bytes.Length != 6) continue;
                    string mac = NormalizeMacAddress(BitConverter.ToString(bytes));
                    if (string.IsNullOrEmpty(mac)) continue;

                    bool hasLanIpv4 = false;
                    IPInterfaceProperties props = nic.GetIPProperties();
                    if (props != null)
                    {
                        foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                        {
                            if (uni == null || uni.Address == null || uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                            string ip = uni.Address.ToString();
                            if (!ip.StartsWith("127.", StringComparison.Ordinal) && !ip.StartsWith("169.254.", StringComparison.Ordinal))
                            {
                                hasLanIpv4 = true;
                                break;
                            }
                        }
                    }

                    bool isEthernet = nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet ||
                                      nic.NetworkInterfaceType == NetworkInterfaceType.GigabitEthernet ||
                                      nic.NetworkInterfaceType == NetworkInterfaceType.FastEthernetT ||
                                      nic.NetworkInterfaceType == NetworkInterfaceType.FastEthernetFx;
                    if (isEthernet && hasLanIpv4) return mac;
                    if (isEthernet && string.IsNullOrEmpty(fallbackAny)) fallbackAny = mac;
                    else if (hasLanIpv4 && string.IsNullOrEmpty(fallbackWifi)) fallbackWifi = mac;
                }
            }
            catch { }
            if (!string.IsNullOrEmpty(fallbackAny)) return fallbackAny;
            return fallbackWifi;
        }

        public static byte[] BuildWolMagicPacket(string macAddress)
        {
            string norm = NormalizeMacAddress(macAddress);
            if (string.IsNullOrEmpty(norm)) return null;
            string[] parts = norm.Split(':');
            if (parts.Length != 6) return null;
            byte[] macBytes = new byte[6];
            for (int i = 0; i < 6; i++)
            {
                macBytes[i] = Convert.ToByte(parts[i], 16);
            }
            byte[] pkt = new byte[102];
            for (int i = 0; i < 6; i++) pkt[i] = 0xFF;
            for (int rep = 0; rep < 16; rep++)
            {
                Buffer.BlockCopy(macBytes, 0, pkt, 6 + rep * 6, 6);
            }
            return pkt;
        }

        public static bool SendWakeOnLanPacket(string macAddress, string targetIpHint, out string errOut)
        {
            errOut = string.Empty;
            byte[] pkt = BuildWolMagicPacket(macAddress);
            if (pkt == null)
            {
                errOut = "Format MAC Address tidak valid.";
                return false;
            }

            List<IPAddress> localIps = new List<IPAddress>();
            HashSet<string> broadcastTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            broadcastTargets.Add("255.255.255.255");

            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface nic = nics[i];
                    if (nic == null || nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    IPInterfaceProperties props = nic.GetIPProperties();
                    if (props == null) continue;
                    foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                    {
                        if (uni == null || uni.Address == null || uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        byte[] ipB = uni.Address.GetAddressBytes();
                        if (ipB[0] == 127 || (ipB[0] == 169 && ipB[1] == 254)) continue;
                        localIps.Add(uni.Address);
                        if (uni.IPv4Mask != null)
                        {
                            byte[] maskB = uni.IPv4Mask.GetAddressBytes();
                            if (maskB != null && maskB.Length == 4)
                            {
                                byte[] bcastB = new byte[4];
                                for (int k = 0; k < 4; k++) bcastB[k] = (byte)(ipB[k] | (~maskB[k] & 0xFF));
                                broadcastTargets.Add(new IPAddress(bcastB).ToString());
                            }
                        }
                    }
                }
            }
            catch { }

            IPAddress hintIp;
            if (!string.IsNullOrWhiteSpace(targetIpHint) && IPAddress.TryParse(targetIpHint.Trim(), out hintIp) && hintIp.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] hb = hintIp.GetAddressBytes();
                if (hb[0] != 127)
                {
                    broadcastTargets.Add(string.Format("{0}.{1}.{2}.255", hb[0], hb[1], hb[2]));
                }
            }

            if (localIps.Count == 0) localIps.Add(IPAddress.Any);
            int[] ports = new int[] { 9, 7 };
            int sentOk = 0;
            string lastErr = string.Empty;

            for (int burst = 0; burst < 2; burst++)
            {
                for (int li = 0; li < localIps.Count; li++)
                {
                    try
                    {
                        using (UdpClient udp = new UdpClient(new IPEndPoint(localIps[li], 0)))
                        {
                            udp.EnableBroadcast = true;
                            foreach (string bcastStr in broadcastTargets)
                            {
                                IPAddress destIp;
                                if (!IPAddress.TryParse(bcastStr, out destIp)) continue;
                                for (int pi = 0; pi < ports.Length; pi++)
                                {
                                    try
                                    {
                                        udp.Send(pkt, pkt.Length, new IPEndPoint(destIp, ports[pi]));
                                        sentOk++;
                                    }
                                    catch (Exception ex) { lastErr = ex.Message; }
                                }
                            }
                        }
                    }
                    catch (Exception ex) { lastErr = ex.Message; }
                }
                if (burst == 0) { try { Thread.Sleep(40); } catch { } }
            }

            if (sentOk > 0) return true;
            errOut = string.IsNullOrEmpty(lastErr) ? "Gagal mengirim UDP Magic Packet ke LAN." : lastErr;
            return false;
        }

        private static readonly object _firewallRuleLock = new object();
        private static int _fwDesiredPort = -1; // -1 = untouched, 0 = remove, >=1024 = ensure
        private static int _fwWorkerRunning;
        internal static Action<int> FirewallApplyOverrideForTest = null;

        // V14-H1 / V15-H1 / V16-L1: Single serialized latest-intent firewall worker (fault-safe ThreadPool enqueue & deadlock-free re-entry)
        public static void SyncHubFirewallRuleAsync(int desiredPort)
        {
            int target = (desiredPort >= 1024 && desiredPort <= 65535) ? desiredPort : 0;
            Interlocked.Exchange(ref _fwDesiredPort, target);
            StartHubFirewallWorkerIfIdle();
        }

        private static void StartHubFirewallWorkerIfIdle()
        {
            if (Interlocked.CompareExchange(ref _fwWorkerRunning, 1, 0) != 0) return;
            try
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        while (true)
                        {
                            int curTarget = Interlocked.Exchange(ref _fwDesiredPort, -1);
                            if (curTarget < 0) break;
                            Action<int> testOverride = FirewallApplyOverrideForTest;
                            if (testOverride != null) testOverride(curTarget);
                            else if (curTarget > 0) EnsureHubFirewallRule(curTarget);
                            else RemoveHubFirewallRule();
                            if (Thread.VolatileRead(ref _fwDesiredPort) < 0) break;
                        }
                    }
                    catch { }
                    finally
                    {
                        Interlocked.Exchange(ref _fwWorkerRunning, 0);
                        if (Thread.VolatileRead(ref _fwDesiredPort) >= 0)
                        {
                            StartHubFirewallWorkerIfIdle();
                        }
                    }
                });
            }
            catch
            {
                Interlocked.Exchange(ref _fwWorkerRunning, 0);
            }
        }

        public static void EnsureHubFirewallRule(int port)
        {
            if (port < 1024 || port > 65535) return;
            lock (_firewallRuleLock)
            {
                try
                {
                    // V14-H1: Allow local LAN subnet across all profiles (including default Windows Public workgroup/lab profiles)
                    // instead of profile=private,domain which silently blocks LAN clients on non-domain PCs!
                    RunHiddenNetsh("advfirewall firewall delete rule name=\"USB Lock Management Hub\"");
                    RunHiddenNetsh(string.Format("advfirewall firewall add rule name=\"USB Lock Management Hub\" dir=in action=allow protocol=TCP localport={0} profile=any remoteip=localsubnet", port));
                }
                catch { }
            }
        }

        public static void RemoveHubFirewallRule()
        {
            lock (_firewallRuleLock)
            {
                try
                {
                    RunHiddenNetsh("advfirewall firewall delete rule name=\"USB Lock Management Hub\"");
                }
                catch { }
            }
        }

        private static void RunHiddenNetsh(string args)
        {
            try
            {
                string netshPath = Path.Combine(Environment.SystemDirectory, "netsh.exe");
                if (!File.Exists(netshPath)) return;
                ProcessStartInfo psi = new ProcessStartInfo(netshPath, args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using (Process p = Process.Start(psi))
                {
                    if (p != null && !p.WaitForExit(6000))
                    {
                        try { p.Kill(); } catch { }
                    }
                }
            }
            catch { }
        }

        private static byte[] DerivePolicyAesKey(string secretKey)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return sha.ComputeHash(Encoding.UTF8.GetBytes("DaysprojectUSBLockHubPolicy:" + (secretKey ?? string.Empty).Trim()));
            }
        }

        private static byte[] DerivePolicyMacKey(string secretKey)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return sha.ComputeHash(Encoding.UTF8.GetBytes("DPUL3_HUB_POLICY_MAC_KEY:" + (secretKey ?? string.Empty).Trim()));
            }
        }

        public static string EncryptHubPolicyPayload(string secretKey, string plainJson)
        {
            byte[] plain = Encoding.UTF8.GetBytes(plainJson ?? "{}");
            using (AesManaged aes = new AesManaged())
            {
                aes.KeySize = 256;
                aes.Key = DerivePolicyAesKey(secretKey);
                aes.GenerateIV();
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                byte[] ivAndCipher;
                using (MemoryStream ms = new MemoryStream())
                {
                    ms.Write(aes.IV, 0, 16);
                    using (CryptoStream cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        cs.Write(plain, 0, plain.Length);
                        cs.FlushFinalBlock();
                    }
                    ivAndCipher = ms.ToArray();
                }
                // Encrypt-then-MAC: HMAC-SHA256 over (IV || Ciphertext) verified in constant time BEFORE AES decryption
                byte[] mac;
                using (HMACSHA256 hmac = new HMACSHA256(DerivePolicyMacKey(secretKey)))
                {
                    mac = hmac.ComputeHash(ivAndCipher);
                }
                byte[] combined = new byte[ivAndCipher.Length + mac.Length];
                Buffer.BlockCopy(ivAndCipher, 0, combined, 0, ivAndCipher.Length);
                Buffer.BlockCopy(mac, 0, combined, ivAndCipher.Length, mac.Length);
                return "DPUL3P2:" + Convert.ToBase64String(combined);
            }
        }

        public static string DowngradePolicyPayloadToLegacyV1(string encoded)
        {
            if (string.IsNullOrWhiteSpace(encoded)) return string.Empty;
            string tr = encoded.Trim();
            if (!tr.StartsWith("DPUL3P2:", StringComparison.Ordinal)) return tr;
            try
            {
                byte[] combined = Convert.FromBase64String(tr.Substring(8));
                if (combined.Length <= 48) return string.Empty;
                byte[] legacy = new byte[combined.Length - 32];
                Buffer.BlockCopy(combined, 0, legacy, 0, legacy.Length);
                return "DPUL3P:" + Convert.ToBase64String(legacy);
            }
            catch { return string.Empty; }
        }

        public static bool VerifySignedPeOverlay(string exePath, string publicKeyXml, out string errOut)
        {
            errOut = string.Empty;
            if (string.IsNullOrWhiteSpace(publicKeyXml))
            {
                errOut = "Kunci publik tanda tangan pembaruan belum tertanam pada biner.";
                return false;
            }
            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            {
                errOut = "File biner pembaruan tidak ditemukan.";
                return false;
            }
            try
            {
                byte[] allBytes = File.ReadAllBytes(exePath);
                if (allBytes.Length < 1024)
                {
                    errOut = "Ukuran file biner terlalu kecil.";
                    return false;
                }
                int footerStart = allBytes.Length - 10;
                byte[] expectedMagic = Encoding.ASCII.GetBytes("DPULSIG1");
                for (int i = 0; i < 8; i++)
                {
                    if (allBytes[footerStart + 2 + i] != expectedMagic[i])
                    {
                        errOut = "Biner pembaruan tidak memiliki tanda tangan digital resmi Daysproject (ditolak demi keamanan LAN).";
                        return false;
                    }
                }
                int sigLen = (allBytes[footerStart] << 8) | allBytes[footerStart + 1];
                if (sigLen < 256 || sigLen > 512 || (footerStart - sigLen) < 65536)
                {
                    errOut = "Format tanda tangan digital biner tidak valid.";
                    return false;
                }
                int peLen = footerStart - sigLen;
                byte[] peBytes = new byte[peLen];
                byte[] sigBytes = new byte[sigLen];
                Buffer.BlockCopy(allBytes, 0, peBytes, 0, peLen);
                Buffer.BlockCopy(allBytes, peLen, sigBytes, 0, sigLen);

                using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
                {
                    rsa.PersistKeyInCsp = false;
                    rsa.FromXmlString(publicKeyXml);
                    bool ok = rsa.VerifyData(peBytes, CryptoConfig.MapNameToOID("SHA256"), sigBytes);
                    if (!ok)
                    {
                        errOut = "Verifikasi tanda tangan RSA-2048 biner pembaruan gagal (kemungkinan dimodifikasi di LAN).";
                    }
                    return ok;
                }
            }
            catch (Exception ex)
            {
                errOut = "Gagal memverifikasi tanda tangan biner: " + ex.Message;
                return false;
            }
        }

        public static string DecryptHubPolicyPayload(string secretKey, string encoded)
        {
            if (string.IsNullOrWhiteSpace(encoded)) return string.Empty;
            try
            {
                string tr = encoded.Trim();
                byte[] ivAndCipher;
                if (tr.StartsWith("DPUL3P2:", StringComparison.Ordinal))
                {
                    byte[] combined = Convert.FromBase64String(tr.Substring(8));
                    if (combined.Length < 64) return string.Empty;
                    int ctLen = combined.Length - 32;
                    if (ctLen < 32 || ((ctLen - 16) % 16) != 0) return string.Empty;
                    byte[] dataPart = new byte[ctLen];
                    Buffer.BlockCopy(combined, 0, dataPart, 0, ctLen);
                    byte[] expectedMac;
                    using (HMACSHA256 hmac = new HMACSHA256(DerivePolicyMacKey(secretKey)))
                    {
                        expectedMac = hmac.ComputeHash(dataPart);
                    }
                    if (!ConstantTimeEqualsBytes(combined, ctLen, expectedMac, 0, 32))
                    {
                        return string.Empty;
                    }
                    ivAndCipher = dataPart;
                }
                else
                {
                    // Reject legacy unauthenticated DPUL3P: payloads unconditionally (prevents MAC downgrade attack)
                    return string.Empty;
                }

                using (AesManaged aes = new AesManaged())
                {
                    aes.KeySize = 256;
                    aes.Key = DerivePolicyAesKey(secretKey);
                    byte[] iv = new byte[16];
                    Buffer.BlockCopy(ivAndCipher, 0, iv, 0, 16);
                    aes.IV = iv;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    using (MemoryStream ms = new MemoryStream(ivAndCipher, 16, ivAndCipher.Length - 16))
                    using (CryptoStream cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read))
                    using (StreamReader sr = new StreamReader(cs, Encoding.UTF8))
                    {
                        return sr.ReadToEnd();
                    }
                }
            }
            catch
            {
                return string.Empty;
            }
        }
    }
}
