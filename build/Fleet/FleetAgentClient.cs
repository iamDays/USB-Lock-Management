// Fleet/FleetAgentClient.cs - Signed LAN/Tunnel Agent HTTP Client (Heartbeat, Policy Sync, Events & Self-Update)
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
    internal static class FleetAgentClient
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 12 * 1024 * 1024 };
        private static long _serverClockOffsetSec;

        // V14-L7: Disable Expect: 100-continue globally so every POST avoids a 350ms stall against minimal HTTP/1.1 Hub socket
        static FleetAgentClient()
        {
            try { ServicePointManager.Expect100Continue = false; } catch { }
        }

        public static long ServerClockOffsetSeconds
        {
            get { return Interlocked.Read(ref _serverClockOffsetSec); }
        }

        public static void SetClockOffsetForTest(long offsetSec)
        {
            Interlocked.Exchange(ref _serverClockOffsetSec, offsetSec);
        }

        public static volatile string LocalHardwareHash = string.Empty;

        private static long GetAdjustedNowUnix()
        {
            return FleetCrypto.NowUnix() + Interlocked.Read(ref _serverClockOffsetSec);
        }

        public static bool SendSignedRequest(
            string hubUrl,
            string secretKey,
            string devId,
            string method,
            string path,
            string jsonBody,
            int timeoutMs,
            out int statusCode,
            out string respBody,
            out string errOut)
        {
            return SendSignedRequestCore(hubUrl, secretKey, devId, method, path, jsonBody, timeoutMs, true, out statusCode, out respBody, out errOut);
        }

        private static bool SendSignedRequestCore(
            string hubUrl,
            string secretKey,
            string devId,
            string method,
            string path,
            string jsonBody,
            int timeoutMs,
            bool allowClockSkewRetry,
            out int statusCode,
            out string respBody,
            out string errOut)
        {
            statusCode = 0;
            respBody = string.Empty;
            errOut = string.Empty;

            string baseUrl = FleetCrypto.NormalizeHubUrl(hubUrl, 47821);
            if (string.IsNullOrEmpty(baseUrl) || string.IsNullOrEmpty(secretKey))
            {
                errOut = "Alamat Server atau Kunci Koneksi belum diisi.";
                return false;
            }

            string ts = GetAdjustedNowUnix().ToString();
            string nonce = FleetCrypto.GenerateNonceHex16();
            try
            {
                UsbEngine.ConfigureModernTlsProtocol();
                bool encOutgoing = (method == "POST" && !string.IsNullOrEmpty(jsonBody));
                string wireBodyStr = encOutgoing ? FleetCrypto.EncryptHubPolicyPayload(secretKey, jsonBody) : (jsonBody ?? string.Empty);
                byte[] bodyBytes = string.IsNullOrEmpty(wireBodyStr) ? new byte[0] : Encoding.UTF8.GetBytes(wireBodyStr);
                string sig = FleetCrypto.ComputeFleetHmacV2(secretKey, method, path, devId, ts, nonce, bodyBytes);

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(baseUrl + path);
                req.Method = method;
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.KeepAlive = false;
                try { req.ServicePoint.Expect100Continue = false; } catch { }
                // V12-M9: Disable HTTP auto-redirect so unauthenticated LAN MITM cannot trigger blind SSRF from SYSTEM Service
                req.AllowAutoRedirect = false;
                req.Headers["X-USBLock-DevId"] = devId ?? string.Empty;
                if (!string.IsNullOrEmpty(LocalHardwareHash))
                {
                    req.Headers["X-USBLock-HwHash"] = LocalHardwareHash;
                }
                req.Headers["X-USBLock-Ts"] = ts;
                req.Headers["X-USBLock-Nonce"] = nonce;
                req.Headers["X-USBLock-SigVer"] = "2";
                req.Headers["X-USBLock-Sig"] = sig;
                if (encOutgoing)
                {
                    req.Headers["X-USBLock-BodyEnc"] = "1";
                }

                if (method == "POST")
                {
                    req.ContentType = "application/json; charset=utf-8";
                    req.ContentLength = bodyBytes.Length;
                    using (Stream s = req.GetRequestStream())
                    {
                        s.Write(bodyBytes, 0, bodyBytes.Length);
                    }
                }

                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    statusCode = (int)resp.StatusCode;
                    string respTs = (resp.Headers["X-USBLock-Resp-Ts"] ?? string.Empty).Trim();
                    string respSig = (resp.Headers["X-USBLock-Resp-Sig"] ?? string.Empty).Trim();
                    bool respBodyEnc = string.Equals((resp.Headers["X-USBLock-BodyEnc"] ?? string.Empty).Trim(), "1", StringComparison.Ordinal);
                    byte[] respRawBytes = new byte[0];
                    using (Stream rs = resp.GetResponseStream())
                    {
                        if (rs != null)
                        {
                            using (MemoryStream rms = new MemoryStream())
                            {
                                byte[] rbuf = new byte[8192];
                                int rn;
                                while ((rn = rs.Read(rbuf, 0, rbuf.Length)) > 0)
                                {
                                    if (rms.Length + rn > 10 * 1024 * 1024) break;
                                    rms.Write(rbuf, 0, rn);
                                }
                                respRawBytes = rms.ToArray();
                            }
                            respBody = Encoding.UTF8.GetString(respRawBytes);
                        }
                    }
                    if (statusCode >= 200 && statusCode < 300)
                    {
                        string respBodySha = FleetCrypto.ComputeSha256Hex(respRawBytes);
                        if (!FleetCrypto.VerifyResponseHmac(secretKey, method, path, ts, nonce, respTs, statusCode, respBodySha, respSig, GetAdjustedNowUnix()))
                        {
                            errOut = "Tanda tangan HMAC respons Server tidak valid (kemungkinan manipulasi jaringan LAN).";
                            respBody = string.Empty;
                            return false;
                        }
                        if (respBodyEnc || (!string.IsNullOrEmpty(respBody) && respBody.StartsWith("DPUL3P2:", StringComparison.Ordinal)))
                        {
                            string decResp = FleetCrypto.DecryptHubPolicyPayload(secretKey, respBody.Trim());
                            if (string.IsNullOrEmpty(decResp))
                            {
                                errOut = "Gagal mendekripsi respons terenkripsi dari Server LAN.";
                                respBody = string.Empty;
                                return false;
                            }
                            respBody = decResp;
                        }
                        return true;
                    }
                    return false;
                }
            }
            catch (WebException wex)
            {
                HttpWebResponse er = wex.Response as HttpWebResponse;
                byte[] errRawBytes = new byte[0];
                string erRespTs = string.Empty;
                string erRespSig = string.Empty;
                if (er != null)
                {
                    statusCode = (int)er.StatusCode;
                    try
                    {
                        erRespTs = (er.Headers["X-USBLock-Resp-Ts"] ?? string.Empty).Trim();
                        erRespSig = (er.Headers["X-USBLock-Resp-Sig"] ?? string.Empty).Trim();
                        using (Stream rs = er.GetResponseStream())
                        {
                            if (rs != null)
                            {
                                using (MemoryStream rms = new MemoryStream())
                                {
                                    byte[] rbuf = new byte[4096];
                                    int rn;
                                    while ((rn = rs.Read(rbuf, 0, rbuf.Length)) > 0)
                                    {
                                        if (rms.Length + rn > 65536) break;
                                        rms.Write(rbuf, 0, rn);
                                    }
                                    errRawBytes = rms.ToArray();
                                }
                                respBody = Encoding.UTF8.GetString(errRawBytes);
                            }
                        }
                    }
                    catch { }
                    try { er.Close(); } catch { }
                }

                // Authenticated automatic clock-skew self-healing:
                // Only accepts serverUnix when Server proves knowledge of secretKey by signing client's fresh reqNonce.
                if (allowClockSkewRetry && statusCode == 401 && errRawBytes.Length > 0 &&
                    !string.IsNullOrEmpty(erRespSig) && !string.IsNullOrEmpty(erRespTs))
                {
                    try
                    {
                        string errBodySha = FleetCrypto.ComputeSha256Hex(errRawBytes);
                        if (FleetCrypto.VerifyResponseHmacIgnoreTime(secretKey, method, path, ts, nonce, erRespTs, 401, errBodySha, erRespSig))
                        {
                            Dictionary<string, object> ed = Json.Deserialize<Dictionary<string, object>>(respBody);
                            if (ed != null &&
                                ed.ContainsKey("error") && string.Equals((ed["error"] ?? "").ToString(), "clock_skew", StringComparison.OrdinalIgnoreCase) &&
                                ed.ContainsKey("serverUnix") && ed["serverUnix"] != null)
                            {
                                long srvUnix;
                                if (long.TryParse(ed["serverUnix"].ToString(), out srvUnix) && srvUnix > 1600000000L)
                                {
                                    Interlocked.Exchange(ref _serverClockOffsetSec, srvUnix - FleetCrypto.NowUnix());
                                    return SendSignedRequestCore(hubUrl, secretKey, devId, method, path, jsonBody, timeoutMs, false, out statusCode, out respBody, out errOut);
                                }
                            }
                        }
                    }
                    catch { }
                }

                errOut = statusCode == 401 ? "Kunci Koneksi tidak cocok atau jam PC terlalu jauh berbeda." : wex.Message;
                return false;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
        }

        public static bool PingHub(string hubUrl, string secretKey, string devId, out string infoOut, out string errOut)
        {
            infoOut = string.Empty;
            int code;
            string body;
            if (!SendSignedRequest(hubUrl, secretKey, devId, "GET", "/api/fleet/ping", null, 4500, out code, out body, out errOut))
            {
                return false;
            }
            try
            {
                Dictionary<string, object> d = Json.Deserialize<Dictionary<string, object>>(body);
                if (d != null && d.ContainsKey("hubName"))
                {
                    infoOut = string.Format("Terhubung ke Server {0} ({1} Online / {2} Total PC)",
                        d["hubName"],
                        d.ContainsKey("onlineCount") ? d["onlineCount"] : 0,
                        d.ContainsKey("totalCount") ? d["totalCount"] : 0);
                    return true;
                }
            }
            catch { }
            infoOut = "Terhubung ke Server LAN.";
            return true;
        }

        public static bool PingHubVersion(string hubUrl, string secretKey, string devId, out string serverVersionOut, out string errOut)
        {
            serverVersionOut = string.Empty;
            int code;
            string body;
            if (!SendSignedRequest(hubUrl, secretKey, devId, "GET", "/api/fleet/ping", null, 3500, out code, out body, out errOut))
            {
                return false;
            }
            try
            {
                Dictionary<string, object> d = Json.Deserialize<Dictionary<string, object>>(body);
                if (d != null && d.ContainsKey("version") && d["version"] != null)
                {
                    serverVersionOut = d["version"].ToString().Trim();
                    return !string.IsNullOrEmpty(serverVersionOut);
                }
            }
            catch { }
            return false;
        }

        public static bool SendHeartbeat(
            string hubUrl,
            string secretKey,
            Dictionary<string, object> payload,
            out string statusOut,
            out string syncedGroupOut,
            out string syncedAliasOut,
            out List<FleetCommandItem> commandsOut,
            out string errOut)
        {
            string dummyHash;
            return SendHeartbeat(hubUrl, secretKey, payload, out statusOut, out syncedGroupOut, out syncedAliasOut, out dummyHash, out commandsOut, out errOut);
        }

        public static bool SendHeartbeat(
            string hubUrl,
            string secretKey,
            Dictionary<string, object> payload,
            out string statusOut,
            out string syncedGroupOut,
            out string syncedAliasOut,
            out string hubPolicyHashOut,
            out List<FleetCommandItem> commandsOut,
            out string errOut)
        {
            string dummyVer, dummySha;
            return SendHeartbeat(hubUrl, secretKey, payload, out statusOut, out syncedGroupOut, out syncedAliasOut, out hubPolicyHashOut, out dummyVer, out dummySha, out commandsOut, out errOut);
        }

        public static bool SendHeartbeat(
            string hubUrl,
            string secretKey,
            Dictionary<string, object> payload,
            out string statusOut,
            out string syncedGroupOut,
            out string syncedAliasOut,
            out string hubPolicyHashOut,
            out string serverVersionOut,
            out string serverSha256Out,
            out List<FleetCommandItem> commandsOut,
            out string errOut)
        {
            statusOut = string.Empty;
            syncedGroupOut = string.Empty;
            syncedAliasOut = string.Empty;
            hubPolicyHashOut = string.Empty;
            serverVersionOut = string.Empty;
            serverSha256Out = string.Empty;
            commandsOut = new List<FleetCommandItem>();

            string devId = payload.ContainsKey("deviceId") ? (payload["deviceId"] ?? "").ToString() : "";
            int code;
            string body;
            if (!SendSignedRequest(hubUrl, secretKey, devId, "POST", "/api/fleet/heartbeat", Json.Serialize(payload), 4500, out code, out body, out errOut))
            {
                return false;
            }

            try
            {
                Dictionary<string, object> d = Json.Deserialize<Dictionary<string, object>>(body);
                if (d == null) return false;
                if (d.ContainsKey("ok") && d["ok"] is bool && !(bool)d["ok"])
                {
                    errOut = d.ContainsKey("error") && d["error"] != null ? d["error"].ToString() : "heartbeat_rejected";
                    // v3.9.9 Hub marks hw_mismatch that was actually staged for Admin review (older Hubs omit the field)
                    if (d.ContainsKey("hwStaged") && d["hwStaged"] is bool && (bool)d["hwStaged"]) errOut = errOut + ":staged";
                    return false;
                }
                statusOut = d.ContainsKey("status") && d["status"] != null ? d["status"].ToString() : "Pending";
                syncedGroupOut = d.ContainsKey("group") && d["group"] != null ? d["group"].ToString() : string.Empty;
                syncedAliasOut = d.ContainsKey("alias") && d["alias"] != null ? d["alias"].ToString() : string.Empty;
                hubPolicyHashOut = d.ContainsKey("policyHash") && d["policyHash"] != null ? d["policyHash"].ToString().Trim().ToUpperInvariant() : string.Empty;
                serverVersionOut = d.ContainsKey("serverVersion") && d["serverVersion"] != null ? d["serverVersion"].ToString().Trim() : string.Empty;
                serverSha256Out = d.ContainsKey("serverSha256") && d["serverSha256"] != null ? d["serverSha256"].ToString().Trim().ToUpperInvariant() : string.Empty;

                if (d.ContainsKey("commands") && d["commands"] is IEnumerable)
                {
                    foreach (object item in (IEnumerable)d["commands"])
                    {
                        Dictionary<string, object> cd = item as Dictionary<string, object>;
                        if (cd == null) continue;
                        commandsOut.Add(new FleetCommandItem
                        {
                            CmdId = cd.ContainsKey("cmdId") && cd["cmdId"] != null ? cd["cmdId"].ToString() : "",
                            Cmd = cd.ContainsKey("cmd") && cd["cmd"] != null ? cd["cmd"].ToString() : "",
                            Arg1 = cd.ContainsKey("arg1") && cd["arg1"] != null ? cd["arg1"].ToString() : "",
                            Arg2 = cd.ContainsKey("arg2") && cd["arg2"] != null ? cd["arg2"].ToString() : "",
                            ReplyChatId = cd.ContainsKey("replyChatId") && cd["replyChatId"] != null ? cd["replyChatId"].ToString() : ""
                        });
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
        }

        public static bool SendGoingOffline(
            string hubUrl,
            string secretKey,
            string devId,
            string hwHash,
            string reason)
        {
            if (string.IsNullOrWhiteSpace(hubUrl) || string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(devId))
            {
                return false;
            }
            Dictionary<string, object> p = new Dictionary<string, object>();
            p["deviceId"] = devId.Trim().ToUpperInvariant();
            p["hwHash"] = (hwHash ?? string.Empty).Trim().ToUpperInvariant();
            p["reason"] = string.IsNullOrEmpty(reason) ? "shutdown" : reason.Trim().ToLowerInvariant();
            int code;
            string body, err;
            if (!SendSignedRequest(hubUrl, secretKey, devId, "POST", "/api/fleet/offline", Json.Serialize(p), 1200, out code, out body, out err))
            {
                return false;
            }
            if (string.IsNullOrEmpty(body)) return false;
            return body.IndexOf("\"ok\":true", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   body.IndexOf("\"ok\": true", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static bool DownloadServerUpdateBinary(
            string hubUrl,
            string secretKey,
            string devId,
            string destFilePath,
            string expectedSha256,
            out string serverVersionOut,
            out string actualSha256Out,
            out string errOut)
        {
            serverVersionOut = string.Empty;
            actualSha256Out = string.Empty;
            errOut = string.Empty;
            try
            {
                string baseUrl = FleetCrypto.NormalizeHubUrl(hubUrl, 47821);
                if (string.IsNullOrEmpty(baseUrl))
                {
                    errOut = "Alamat Server LAN belum diisi.";
                    return false;
                }
                string path = "/api/fleet/update";
                string ts = GetAdjustedNowUnix().ToString();
                string nonce = FleetCrypto.GenerateNonceHex16();
                string sig = FleetCrypto.ComputeFleetHmacV2(secretKey, "GET", path, devId, ts, nonce, new byte[0]);

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(baseUrl + path);
                req.Method = "GET";
                req.Timeout = 25000;
                req.ReadWriteTimeout = 25000;
                req.KeepAlive = false;
                // V12-M9: Disable HTTP auto-redirect on binary OTA download
                req.AllowAutoRedirect = false;
                req.Headers["X-USBLock-DevId"] = devId ?? string.Empty;
                if (!string.IsNullOrEmpty(LocalHardwareHash))
                {
                    req.Headers["X-USBLock-HwHash"] = LocalHardwareHash;
                }
                req.Headers["X-USBLock-Ts"] = ts;
                req.Headers["X-USBLock-Nonce"] = nonce;
                req.Headers["X-USBLock-SigVer"] = "2";
                req.Headers["X-USBLock-Sig"] = sig;

                string hdrSha = string.Empty;
                string respTs = string.Empty;
                string respSig = string.Empty;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    if ((int)resp.StatusCode != 200)
                    {
                        errOut = "Server mengembalikan HTTP " + (int)resp.StatusCode;
                        return false;
                    }
                    serverVersionOut = (resp.Headers["X-USBLock-Version"] ?? string.Empty).Trim();
                    hdrSha = (resp.Headers["X-USBLock-Sha256"] ?? string.Empty).Trim().ToUpperInvariant();
                    respTs = (resp.Headers["X-USBLock-Resp-Ts"] ?? string.Empty).Trim();
                    respSig = (resp.Headers["X-USBLock-Resp-Sig"] ?? string.Empty).Trim();

                    string parentDir = Path.GetDirectoryName(destFilePath);
                    if (!string.IsNullOrEmpty(parentDir) && !Directory.Exists(parentDir)) Directory.CreateDirectory(parentDir);

                    long total = 0;
                    const long maxBytes = 25L * 1024L * 1024L;
                    bool exceededMax = false;
                    byte[] buf = new byte[32768];
                    bool emptyResp = false;
                    using (Stream rs = resp.GetResponseStream())
                    using (FileStream fs = new FileStream(destFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        if (rs == null)
                        {
                            emptyResp = true;
                        }
                        else
                        {
                            int n;
                            while ((n = rs.Read(buf, 0, buf.Length)) > 0)
                            {
                                total += n;
                                if (total > maxBytes)
                                {
                                    exceededMax = true;
                                    break;
                                }
                                fs.Write(buf, 0, n);
                            }
                        }
                    }
                    if (emptyResp)
                    {
                        try { if (File.Exists(destFilePath)) File.Delete(destFilePath); } catch { }
                        errOut = "Respon biner pembaruan kosong.";
                        return false;
                    }

                    if (exceededMax)
                    {
                        try { File.Delete(destFilePath); } catch { }
                        errOut = "Ukuran file pembaruan melebihi batas aman (25 MB).";
                        return false;
                    }

                    if (total < 65536L)
                    {
                        try { File.Delete(destFilePath); } catch { }
                        errOut = "Ukuran file pembaruan tidak valid.";
                        return false;
                    }
                }

                // Verify PE header ("MZ") and SHA-256 integrity
                byte[] magic = new byte[2];
                using (FileStream fsCheck = new FileStream(destFilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (fsCheck.Read(magic, 0, 2) != 2 || magic[0] != 0x4D || magic[1] != 0x5A)
                    {
                        try { File.Delete(destFilePath); } catch { }
                        errOut = "Format file pembaruan bukan aplikasi Windows yang sah.";
                        return false;
                    }
                }

                actualSha256Out = FleetCrypto.ComputeFileSha256Hex(destFilePath);
                if (!FleetCrypto.VerifyResponseHmac(secretKey, "GET", path, ts, nonce, respTs, 200, actualSha256Out.ToLowerInvariant(), respSig, GetAdjustedNowUnix()))
                {
                    try { File.Delete(destFilePath); } catch { }
                    errOut = "Tanda tangan HMAC biner pembaruan dari Server tidak valid (ditolak demi keamanan LAN).";
                    return false;
                }
                if (string.IsNullOrEmpty(hdrSha) || !FleetCrypto.ConstantTimeEquals(actualSha256Out.ToUpperInvariant(), hdrSha.ToUpperInvariant()))
                {
                    try { File.Delete(destFilePath); } catch { }
                    errOut = "Verifikasi integritas SHA-256 dari Server gagal.";
                    return false;
                }
                if (!string.IsNullOrEmpty(expectedSha256) &&
                    !FleetCrypto.ConstantTimeEquals(actualSha256Out.ToUpperInvariant(), expectedSha256.Trim().ToUpperInvariant()))
                {
                    try { File.Delete(destFilePath); } catch { }
                    errOut = "Hash SHA-256 file tidak cocok dengan pengumuman versi Server.";
                    return false;
                }
                return true;
            }
            catch (WebException wex)
            {
                try { if (!string.IsNullOrEmpty(destFilePath) && File.Exists(destFilePath)) File.Delete(destFilePath); } catch { }
                HttpWebResponse er = wex.Response as HttpWebResponse;
                try
                {
                    int code = er != null ? (int)er.StatusCode : 0;
                    if (code == 403) errOut = "PC Klien ini belum disetujui di Server LAN.";
                    else if (code == 401) errOut = "Kunci Koneksi tidak cocok atau jam PC berbeda jauh.";
                    else if (code == 404) errOut = "Server LAN belum mendukung fitur pembaruan otomatis (perbarui PC Server dahulu).";
                    else errOut = wex.Message;
                }
                finally
                {
                    if (er != null) { try { er.Close(); } catch { } }
                }
                return false;
            }
            catch (Exception ex)
            {
                try { if (!string.IsNullOrEmpty(destFilePath) && File.Exists(destFilePath)) File.Delete(destFilePath); } catch { }
                errOut = ex.Message;
                return false;
            }
        }

        public static bool FetchSharedPolicy(
            string hubUrl,
            string secretKey,
            string devId,
            out string policyHashOut,
            out string encryptedPayloadOut,
            out string errOut)
        {
            policyHashOut = string.Empty;
            encryptedPayloadOut = string.Empty;
            int code;
            string body;
            if (!SendSignedRequest(hubUrl, secretKey, devId, "GET", "/api/fleet/policy", null, 7000, out code, out body, out errOut))
            {
                return false;
            }
            try
            {
                Dictionary<string, object> d = Json.Deserialize<Dictionary<string, object>>(body);
                if (d == null) return false;
                policyHashOut = d.ContainsKey("policyHash") && d["policyHash"] != null ? d["policyHash"].ToString().Trim().ToUpperInvariant() : string.Empty;
                encryptedPayloadOut = d.ContainsKey("payload") && d["payload"] != null ? d["payload"].ToString() : string.Empty;
                return !string.IsNullOrEmpty(policyHashOut) && !string.IsNullOrEmpty(encryptedPayloadOut);
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                return false;
            }
        }

        public static bool SendCommandResult(
            string hubUrl,
            string secretKey,
            string devId,
            string cmdId,
            string cmdName,
            string replyChatId,
            bool ok,
            string summaryHtml,
            string photoPath,
            bool isWebcam)
        {
            return SendCommandResult(hubUrl, secretKey, devId, cmdId, cmdName, replyChatId, ok, summaryHtml, photoPath, isWebcam, null);
        }

        public static bool SendCommandResult(
            string hubUrl,
            string secretKey,
            string devId,
            string cmdId,
            string cmdName,
            string replyChatId,
            bool ok,
            string summaryHtml,
            string photoPath,
            bool isWebcam,
            string syncEntryJson)
        {
            bool dummyRejected;
            return SendCommandResult(hubUrl, secretKey, devId, cmdId, cmdName, replyChatId, ok, summaryHtml, photoPath, isWebcam, syncEntryJson, out dummyRejected);
        }

        public static bool SendCommandResult(
            string hubUrl,
            string secretKey,
            string devId,
            string cmdId,
            string cmdName,
            string replyChatId,
            bool ok,
            string summaryHtml,
            string photoPath,
            bool isWebcam,
            string syncEntryJson,
            out bool policyRejectedOut)
        {
            policyRejectedOut = false;
            Dictionary<string, object> p = new Dictionary<string, object>();
            p["deviceId"] = devId;
            p["cmdId"] = cmdId ?? "";
            p["cmd"] = cmdName ?? "";
            p["replyChatId"] = replyChatId ?? "";
            p["ok"] = ok;
            p["summaryHtml"] = summaryHtml ?? "";
            p["isWebcam"] = isWebcam;
            if (!string.IsNullOrEmpty(syncEntryJson))
            {
                p["syncEntryJson"] = syncEntryJson;
            }
            if (!string.IsNullOrEmpty(photoPath) && File.Exists(photoPath))
            {
                // V15-M11: Bound encoded image size <= 3.6 MB raw (~4.8 MB Base64 < 6 MB Hub MaxBodyBytes) with automatic JPEG fallback for 4K/multi-monitor PNGs
                try
                {
                    byte[] imgBytes = IntrusionCaptureHelper.ReadBoundedImageBytesForFleet(photoPath, 3600000);
                    if (imgBytes != null && imgBytes.Length > 0) p["photoBase64"] = Convert.ToBase64String(imgBytes);
                }
                catch { }
            }
            int code;
            string body, err;
            string payloadJson = Json.Serialize(p);
            // V21-L1: Photo uploads use 15000ms timeout (> Hub 12000ms totalDeadlineMs) so slow LAN clients never prematurely time out and duplicate via text-only fallback
            int reqTimeoutMs = p.ContainsKey("photoBase64") ? 15000 : 9000;
            bool sentOk = SendSignedRequest(hubUrl, secretKey, devId, "POST", "/api/fleet/result", payloadJson, reqTimeoutMs, out code, out body, out err);
            // V14-H2: Bounded single retry on transient HTTP 503 busy (e.g. concurrent multi-PC /screen burst)
            if (!sentOk && code == 503)
            {
                try { Thread.Sleep(350); } catch { }
                sentOk = SendSignedRequest(hubUrl, secretKey, devId, "POST", "/api/fleet/result", payloadJson, reqTimeoutMs, out code, out body, out err);
            }
            // V15-M11 / V18-M3 / V20-M3: If photo payload times out (0/408) or rejected with 400/413/503, fall back to text-only result so Admin gets immediate feedback
            if (!sentOk && (code == 0 || code == 400 || code == 408 || code == 413 || code == 503) && p.ContainsKey("photoBase64"))
            {
                p.Remove("photoBase64");
                string origSum = Convert.ToString(p["summaryHtml"]) ?? string.Empty;
                string skipNote = (code == 503 || code == 408 || code == 0)
                    ? "Foto dilewati karena koneksi LAN sibuk atau timeout."
                    : "Foto dilewati karena ukuran melebihi batas 6 MB.";
                p["summaryHtml"] = string.IsNullOrEmpty(origSum)
                    ? skipNote
                    : (origSum + "\n<i>(" + skipNote + ")</i>");
                payloadJson = Json.Serialize(p);
                sentOk = SendSignedRequest(hubUrl, secretKey, devId, "POST", "/api/fleet/result", payloadJson, 9000, out code, out body, out err);
            }
            if (!sentOk)
            {
                return false;
            }
            if (string.IsNullOrEmpty(body)) return false;
            if (body.IndexOf("\"policyAccepted\":false", StringComparison.OrdinalIgnoreCase) >= 0 ||
                body.IndexOf("\"policyAccepted\": false", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                policyRejectedOut = true;
            }
            return body.IndexOf("\"ok\":true", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   body.IndexOf("\"ok\": true", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static bool SendEvent(
            string hubUrl,
            string secretKey,
            string devId,
            string eventType,
            string title,
            string msgBody,
            string reqId,
            string screenshotPath,
            string webcamPath)
        {
            string dummyErr;
            return SendEventDetailed(hubUrl, secretKey, devId, eventType, title, msgBody, reqId, screenshotPath, webcamPath, out dummyErr);
        }

        public static bool SendEventDetailed(
            string hubUrl,
            string secretKey,
            string devId,
            string eventType,
            string title,
            string msgBody,
            string reqId,
            string screenshotPath,
            string webcamPath,
            out string errOut)
        {
            errOut = string.Empty;
            Dictionary<string, object> p = new Dictionary<string, object>();
            p["deviceId"] = devId;
            p["eventType"] = eventType ?? "ALERT";
            p["title"] = title ?? "";
            p["body"] = msgBody ?? "";
            p["reqId"] = reqId ?? "";
            bool hasBothPhotos = !string.IsNullOrEmpty(screenshotPath) && File.Exists(screenshotPath) &&
                                 !string.IsNullOrEmpty(webcamPath) && File.Exists(webcamPath);
            int perPhotoBudget = hasBothPhotos ? 1900000 : 3500000;
            if (!string.IsNullOrEmpty(screenshotPath) && File.Exists(screenshotPath))
            {
                try
                {
                    byte[] shotBytes = IntrusionCaptureHelper.ReadBoundedImageBytesForFleet(screenshotPath, perPhotoBudget);
                    if (shotBytes != null && shotBytes.Length > 0) p["screenshotBase64"] = Convert.ToBase64String(shotBytes);
                }
                catch { }
            }
            if (!string.IsNullOrEmpty(webcamPath) && File.Exists(webcamPath))
            {
                try
                {
                    byte[] camBytes = IntrusionCaptureHelper.ReadBoundedImageBytesForFleet(webcamPath, perPhotoBudget);
                    if (camBytes != null && camBytes.Length > 0) p["webcamBase64"] = Convert.ToBase64String(camBytes);
                }
                catch { }
            }
            int code;
            string body;
            string payloadJson = Json.Serialize(p);
            int evTimeoutMs = (p.ContainsKey("screenshotBase64") || p.ContainsKey("webcamBase64")) ? 15000 : 9000;
            bool sentOk = SendSignedRequest(hubUrl, secretKey, devId, "POST", "/api/fleet/event", payloadJson, evTimeoutMs, out code, out body, out errOut);
            if (!sentOk && code == 503)
            {
                try { Thread.Sleep(350); } catch { }
                sentOk = SendSignedRequest(hubUrl, secretKey, devId, "POST", "/api/fleet/event", payloadJson, evTimeoutMs, out code, out body, out errOut);
            }
            // V15-M11 / V18-M3 / V20-M3: Never drop a USB violation alert or Telegram HAU approval card if photo attachment times out (0/408), overflows Hub limit, or large-body slots are saturated (503) — retry text-only!
            if (!sentOk && (code == 0 || code == 400 || code == 408 || code == 413 || code == 503) && (p.ContainsKey("screenshotBase64") || p.ContainsKey("webcamBase64")))
            {
                p.Remove("screenshotBase64");
                p.Remove("webcamBase64");
                payloadJson = Json.Serialize(p);
                sentOk = SendSignedRequest(hubUrl, secretKey, devId, "POST", "/api/fleet/event", payloadJson, 9000, out code, out body, out errOut);
            }
            if (!sentOk)
            {
                return false;
            }
            if (!string.IsNullOrEmpty(body) && body.IndexOf("\"ok\":false", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                if (body.IndexOf("not_approved", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    errOut = "PC Klien ini belum disetujui Admin. Setujui lewat Daftar Klien di PC Server atau Telegram.";
                }
                else if (body.IndexOf("event_busy", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    errOut = "Server masih memproses laporan sebelumnya. Coba lagi beberapa detik.";
                }
                else
                {
                    errOut = "Server menolak permintaan dari PC ini.";
                }
                return false;
            }
            return true;
        }
    }
}
