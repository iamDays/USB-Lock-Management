// Fleet/FleetHubServer.Core.cs - FleetHubServer Core State, Listener, HTTP Router & Signed API Handlers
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
    internal sealed partial class FleetHubServer : IDisposable
    {
        private const int MaxBodyBytes = 8 * 1024 * 1024;
        private const int MaxSmallBodyBytes = 256 * 1024;
        private const int MaxConcurrentConnections = 64;
        private const int MaxConnectionsPerIp = 8;
        private const int MaxPendingNodes = 200;
        private const int MaxReplayEntries = 32768;

        private sealed class IssuedApprovalCmd
        {
            public string DeviceId;
            public string CmdName;
            public string Arg1;
            public string ReplyChatId;
            public long CreatedUnix;
        }

        private sealed class IssuedCmdMeta
        {
            public string DeviceId;
            public string CmdName;
            public string ReplyChatId;
            public long CreatedUnix;
        }

        private sealed class AcceptedClientCtx
        {
            public TcpClient Client;
            public string RemoteIp;
        }

        private readonly string _registryFile;
        private readonly bool _loopbackOnly;
        public volatile bool AllowLegacyV1;
        public volatile bool EnforceHardwareHashForModernClients;
        private readonly object _regLock = new object();
        private readonly object _stopLock = new object();
        private readonly object _replayLock = new object();
        private readonly object _ipConnLock = new object();
        private readonly Dictionary<string, int> _activeIpConns = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> _activeIpLargeReads = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private const int MaxLargeReadsPerIp = 2;
        private readonly Dictionary<string, long> _seenRequestSigs = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, IssuedApprovalCmd> _issuedApprovalCmds = new Dictionary<string, IssuedApprovalCmd>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, IssuedCmdMeta> _issuedCmds = new Dictionary<string, IssuedCmdMeta>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, long> _lastApprovalNotifyUnix = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly object _eventRateLock = new object();
        private readonly Dictionary<string, Queue<long>> _nodeEventWindow = new Dictionary<string, Queue<long>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Queue<long>> _tightNodeEventWindow = new Dictionary<string, Queue<long>>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _inFlightEventNodes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _eventDispatchSlots = new SemaphoreSlim(4, 4);
        private readonly SemaphoreSlim _largeBodyReadSlots = new SemaphoreSlim(6, 6);
        private int _activeEventWorkers;
        private int _disposedSemaphores;
        private int _activeConnCount;
        private readonly object _diskLock = new object();
        private readonly Dictionary<string, FleetNodeRecord> _nodes = new Dictionary<string, FleetNodeRecord>(StringComparer.OrdinalIgnoreCase);
        private readonly List<FleetNodeRecord> _recoveredNodes = new List<FleetNodeRecord>();
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 12 * 1024 * 1024 };

        private readonly Action<FleetNodeRecord, bool> _onApprovalNeeded;
        private readonly Action<FleetNodeRecord, string, string, string, string, byte[], byte[]> _onAgentEvent;
        private readonly Action<FleetNodeRecord, string, string, string, bool, string, byte[], bool> _onCommandResult;

        private TcpListener _listener;
        private Thread _acceptThread;
        private volatile bool _running;
        private volatile string _secretKey;
        private readonly object _policyLock = new object();
        private volatile string _sharedPolicyHash = string.Empty;
        private volatile string _sharedPolicyPayload = string.Empty;
        private Dictionary<string, string> _groupPolicyHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private Dictionary<string, string> _groupPolicyPayloads = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private int _configuredPort;
        private int _boundPort;
        private DateTime _lastDiskFlushUtc = DateTime.MinValue;
        private long _regSnapshotGen;
        private long _regWrittenGen;
        private int _everStarted;
        private volatile bool _stopping;
        private volatile bool _savesDisabled;
        private volatile bool _registryLoadBlocked;
        private const int RegLoadOk = 0;
        private const int RegLoadCorrupt = 1;
        private const int RegLoadIoError = 2;
        private readonly object _updateLock = new object();
        private readonly object _clockSkewLogLock = new object();
        private readonly Dictionary<string, long> _lastClockSkewLogUnix = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private string _updateExePathOverride = string.Empty;
        private string _updateVersionOverride = string.Empty;
        private string _cachedUpdateSha256 = string.Empty;
        private DateTime _cachedUpdateMtimeUtc = DateTime.MinValue;
        private long _cachedUpdateSize;
        private long _startedUnix;
        private long _graceUntilUnix;

        public bool IsRunning { get { return _running; } }
        public int BoundPort { get { return _boundPort; } }
        public string SharedPolicyHash { get { return _sharedPolicyHash; } }
        public static void RemoveHubFirewallRule() { FleetCrypto.RemoveHubFirewallRule(); }
        internal bool IsRegistryLoadBlockedForTest { get { return _registryLoadBlocked; } }
        public event Action<FleetNodeRecord, string, string, string> PolicySyncEntryReceived;
        public Func<FleetNodeRecord, string, string, string, bool> PolicySyncEntryValidator;
        // V20-M4: Invoked when an issued APPROVE_WL_REQ / APPROVE_BL_REQ returns ok=false or fails validation so Hub immediately retires the pending approval slot
        public Action<FleetNodeRecord, string, string, string, bool> ApprovalResultFailedCleanup;
        public event Action<string, string, long> ClockSkewDetected;

        public void ExtendStartupGrace(int seconds)
        {
            if (seconds < 5) seconds = 5;
            long target = FleetCrypto.NowUnix() + seconds;
            lock (_regLock)
            {
                if (target > _graceUntilUnix) _graceUntilUnix = target;
            }
        }

        public void SetUpdateBinaryForTest(string exePath, string versionOverride)
        {
            lock (_updateLock)
            {
                _updateExePathOverride = exePath ?? string.Empty;
                _updateVersionOverride = versionOverride ?? string.Empty;
                _cachedUpdateSha256 = string.Empty;
                _cachedUpdateMtimeUtc = DateTime.MinValue;
                _cachedUpdateSize = 0;
            }
        }

        private bool GetServerUpdateInfo(out string exePath, out string verOut, out string sha256Out, out long sizeOut)
        {
            exePath = string.Empty;
            verOut = BuildVersion.Short;
            sha256Out = string.Empty;
            sizeOut = 0;
            lock (_updateLock)
            {
                verOut = !string.IsNullOrEmpty(_updateVersionOverride) ? _updateVersionOverride : BuildVersion.Short;
                string cand = !string.IsNullOrEmpty(_updateExePathOverride)
                    ? _updateExePathOverride
                    : (Assembly.GetExecutingAssembly().Location ?? string.Empty);
                if (string.IsNullOrEmpty(cand) || !File.Exists(cand)) return false;
                try
                {
                    FileInfo fi = new FileInfo(cand);
                    if (fi.Length < 65536L || fi.Length > 25L * 1024L * 1024L) return false;
                    if (string.IsNullOrEmpty(_cachedUpdateSha256) ||
                        fi.LastWriteTimeUtc != _cachedUpdateMtimeUtc ||
                        fi.Length != _cachedUpdateSize)
                    {
                        _cachedUpdateSha256 = FleetCrypto.ComputeFileSha256Hex(cand);
                        _cachedUpdateMtimeUtc = fi.LastWriteTimeUtc;
                        _cachedUpdateSize = fi.Length;
                    }
                    exePath = cand;
                    sha256Out = _cachedUpdateSha256;
                    sizeOut = _cachedUpdateSize;
                    return !string.IsNullOrEmpty(sha256Out);
                }
                catch
                {
                    return false;
                }
            }
        }

        public FleetHubServer(
            string registryFile,
            int port,
            string secretKey,
            bool loopbackOnly,
            Action<FleetNodeRecord, bool> onApprovalNeeded,
            Action<FleetNodeRecord, string, string, string, string, byte[], byte[]> onAgentEvent,
            Action<FleetNodeRecord, string, string, string, bool, string, byte[], bool> onCommandResult)
        {
            _registryFile = registryFile;
            _configuredPort = port;
            _secretKey = secretKey ?? string.Empty;
            _loopbackOnly = loopbackOnly;
            AllowLegacyV1 = false;
            EnforceHardwareHashForModernClients = !loopbackOnly;
            _onApprovalNeeded = onApprovalNeeded;
            _onAgentEvent = onAgentEvent;
            _onCommandResult = onCommandResult;
            // V9-H12: Constructor is strictly read-only — never quarantine or write .bak before Start() exclusively binds the port!
            LoadRegistryFromDisk(false);
        }

        public void UpdateSecretKey(string secretKey)
        {
            _secretKey = secretKey ?? string.Empty;
        }

        public void SetPolicySnapshot(string policyHash, string encryptedPayload)
        {
            SetPolicySnapshots(policyHash, encryptedPayload, null, null);
        }

        public void SetPolicySnapshots(
            string defaultHash,
            string defaultPayload,
            Dictionary<string, string> groupHashes,
            Dictionary<string, string> groupPayloads)
        {
            Dictionary<string, string> gh = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> gp = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (groupHashes != null && groupPayloads != null)
            {
                foreach (KeyValuePair<string, string> kv in groupHashes)
                {
                    string g = (kv.Key ?? string.Empty).Trim();
                    string h = (kv.Value ?? string.Empty).Trim().ToUpperInvariant();
                    string p;
                    if (!string.IsNullOrEmpty(g) && !string.IsNullOrEmpty(h) && groupPayloads.TryGetValue(kv.Key, out p) && !string.IsNullOrEmpty(p))
                    {
                        gh[g] = h;
                        gp[g] = p;
                    }
                }
            }
            lock (_policyLock)
            {
                _sharedPolicyHash = (defaultHash ?? string.Empty).Trim().ToUpperInvariant();
                _sharedPolicyPayload = defaultPayload ?? string.Empty;
                _groupPolicyHashes = gh;
                _groupPolicyPayloads = gp;
            }
        }

        public void ResolvePolicyForGroup(string groupName, out string hashOut, out string payloadOut)
        {
            string g = (groupName ?? string.Empty).Trim();
            lock (_policyLock)
            {
                string gh, gp;
                if (!string.IsNullOrEmpty(g) && _groupPolicyHashes.TryGetValue(g, out gh) && _groupPolicyPayloads.TryGetValue(g, out gp))
                {
                    hashOut = gh;
                    payloadOut = gp;
                    return;
                }
                hashOut = _sharedPolicyHash;
                payloadOut = _sharedPolicyPayload;
            }
        }

        public string ResolvePolicyHashForGroup(string groupName)
        {
            string h, p;
            ResolvePolicyForGroup(groupName, out h, out p);
            return h;
        }

        public bool Start(out string errOut)
        {
            errOut = string.Empty;
            if (_running) return true;
            try
            {
                IPAddress bindAddr = _loopbackOnly ? IPAddress.Loopback : IPAddress.Any;
                _listener = new TcpListener(bindAddr, _configuredPort);
                _listener.Start(128);
                _boundPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
                lock (_regLock) { _stopping = false; }
                _savesDisabled = false;
                // We now exclusively own the hub port: re-read the registry so any final save by the previous owner
                // (e.g. Service hub handing over to the GUI) is never overwritten by our construction-time snapshot.
                ReloadRegistryAfterBind();
                Interlocked.Exchange(ref _everStarted, 1);
                long startNow = FleetCrypto.NowUnix();
                lock (_regLock)
                {
                    _startedUnix = startNow;
                    _graceUntilUnix = startNow + 45L;
                }
                _running = true;
                _acceptThread = new Thread(AcceptLoop)
                {
                    IsBackground = true,
                    Name = "USBLockFleetHubAccept"
                };
                _acceptThread.Start();
                return true;
            }
            catch (Exception ex)
            {
                errOut = ex.Message;
                Stop();
                return false;
            }
        }

        public void Stop()
        {
            // V11-H7: Serialize concurrent Stop()/Dispose() so a second caller never sets _savesDisabled=true or stops _listener
            // while the first caller is completing the single atomic final save!
            lock (_stopLock)
            {
                _running = false;
                // V10-H6: Keep _listener bound until AcceptLoop stops, in-flight HTTP workers drain,
                // and ONE atomic final save completes with _savesDisabled=true — ONLY THEN release the TCP port.
                Thread acceptRef = _acceptThread;
                if (acceptRef != null && acceptRef != Thread.CurrentThread && acceptRef.IsAlive)
                {
                    try { acceptRef.Join(400); } catch { }
                }
                for (int w = 0; w < 50 && Thread.VolatileRead(ref _activeConnCount) > 0; w++)
                {
                    try { Thread.Sleep(20); } catch { break; }
                }
                // Freeze all registry mutators under _regLock BEFORE taking the final snapshot so no Approve/Queue returns true without saving
                lock (_regLock) { _stopping = true; }
                if (Interlocked.Exchange(ref _everStarted, 0) == 1)
                {
                    SaveRegistryToDisk(true, true);
                }
                else
                {
                    lock (_diskLock) { _savesDisabled = true; }
                }
                try { if (_listener != null) _listener.Stop(); } catch { }
                _listener = null;
            }
        }

        private void ReloadRegistryAfterBind()
        {
            // V9-H12: Now that this instance exclusively owns the Hub port, perform full load + corrupt quarantine + .bak recovery
            LoadRegistryFromDisk(true);
        }

        public void Dispose()
        {
            Stop();
            // V14-L7: Dispose SemaphoreSlim instances once active HTTP & event workers have drained
            if (Thread.VolatileRead(ref _activeConnCount) == 0 &&
                Thread.VolatileRead(ref _activeEventWorkers) == 0 &&
                Interlocked.CompareExchange(ref _disposedSemaphores, 1, 0) == 0)
            {
                try { _eventDispatchSlots.Dispose(); } catch { }
                try { _largeBodyReadSlots.Dispose(); } catch { }
            }
        }

        private bool TryConsumeRequestReplayToken(string sigKey, long reqTs, long nowUnix)
        {
            if (string.IsNullOrEmpty(sigKey)) return false;
            long expireAt = Math.Max(nowUnix + 310L, reqTs + 310L);
            lock (_replayLock)
            {
                long prevExpireAt;
                if (_seenRequestSigs.TryGetValue(sigKey, out prevExpireAt) && nowUnix <= prevExpireAt)
                {
                    return false;
                }
                if (_seenRequestSigs.Count >= MaxReplayEntries)
                {
                    List<string> expired = new List<string>();
                    foreach (KeyValuePair<string, long> kv in _seenRequestSigs)
                    {
                        if (kv.Value < nowUnix) expired.Add(kv.Key);
                    }
                    for (int i = 0; i < expired.Count; i++) _seenRequestSigs.Remove(expired[i]);
                    if (_seenRequestSigs.Count >= MaxReplayEntries)
                    {
                        // Evict only oldest 25% of entries instead of wiping the entire replay cache
                        List<KeyValuePair<string, long>> ordered = new List<KeyValuePair<string, long>>(_seenRequestSigs);
                        ordered.Sort(delegate(KeyValuePair<string, long> a, KeyValuePair<string, long> b)
                        {
                            return a.Value.CompareTo(b.Value);
                        });
                        int evictCount = Math.Max(1, ordered.Count / 4);
                        for (int i = 0; i < evictCount; i++) _seenRequestSigs.Remove(ordered[i].Key);
                    }
                }
                _seenRequestSigs[sigKey] = expireAt;
                return true;
            }
        }

        private bool TryAcquireIpConnSlot(string remoteIp)
        {
            if (string.IsNullOrEmpty(remoteIp)) return true;
            lock (_ipConnLock)
            {
                int cur;
                _activeIpConns.TryGetValue(remoteIp, out cur);
                if (cur >= MaxConnectionsPerIp) return false;
                _activeIpConns[remoteIp] = cur + 1;
                return true;
            }
        }

        private void ReleaseIpConnSlot(string remoteIp)
        {
            if (string.IsNullOrEmpty(remoteIp)) return;
            lock (_ipConnLock)
            {
                int cur;
                if (_activeIpConns.TryGetValue(remoteIp, out cur))
                {
                    if (cur <= 1) _activeIpConns.Remove(remoteIp);
                    else _activeIpConns[remoteIp] = cur - 1;
                }
            }
        }

        private bool TryAcquireIpLargeReadSlot(string remoteIp)
        {
            if (string.IsNullOrEmpty(remoteIp)) return true;
            lock (_ipConnLock)
            {
                int cur;
                _activeIpLargeReads.TryGetValue(remoteIp, out cur);
                if (cur >= MaxLargeReadsPerIp) return false;
                _activeIpLargeReads[remoteIp] = cur + 1;
                return true;
            }
        }

        private void ReleaseIpLargeReadSlot(string remoteIp)
        {
            if (string.IsNullOrEmpty(remoteIp)) return;
            lock (_ipConnLock)
            {
                int cur;
                if (_activeIpLargeReads.TryGetValue(remoteIp, out cur))
                {
                    if (cur <= 1) _activeIpLargeReads.Remove(remoteIp);
                    else _activeIpLargeReads[remoteIp] = cur - 1;
                }
            }
        }

        private bool IsHardwareHashRejectedLocked(FleetNodeRecord rn, string reqHwHash, bool isV2, string remoteIp)
        {
            if (rn == null) return false;
            if (string.IsNullOrEmpty(rn.HardwareHash))
            {
                // V18-H1 / V19-H8: Unpinned modern nodes MUST backfill via IP+hostname-verified heartbeat first (reject BOTH empty & arbitrary non-empty reqHwHash!)
                if (EnforceHardwareHashForModernClients && !IsLegacyPre391VersionString(rn.Version))
                {
                    return true;
                }
                // Legacy pre-v3.9.1 node with empty HardwareHash: require matching recorded IP & reject unexpected non-empty reqHwHash until heartbeat backfill
                if (IsLegacyPre391VersionString(rn.Version))
                {
                    if (!string.IsNullOrEmpty(reqHwHash)) return true;
                    if (!string.IsNullOrEmpty(rn.IpAddress) && !string.IsNullOrEmpty(remoteIp) &&
                        !string.Equals(rn.IpAddress, remoteIp, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    if (EnforceHardwareHashForModernClients && (string.IsNullOrEmpty(rn.IpAddress) || string.IsNullOrEmpty(remoteIp))) return true;
                }
                return false;
            }
            if (!string.IsNullOrEmpty(reqHwHash))
            {
                return !string.Equals(rn.HardwareHash, reqHwHash, StringComparison.OrdinalIgnoreCase);
            }
            if (EnforceHardwareHashForModernClients)
            {
                // V14-M10 / V20-H4: Reject missing HwHash on modern nodes AND require exact pinned IP match even for legacy pre-v3.9.1 nodes that already have a pinned HardwareHash!
                if (!IsLegacyPre391VersionString(rn.Version))
                {
                    return true;
                }
                if (string.IsNullOrEmpty(rn.IpAddress) || string.IsNullOrEmpty(remoteIp) ||
                    !string.Equals(rn.IpAddress, remoteIp, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private void AcceptLoop()
        {
            while (_running)
            {
                try
                {
                    TcpListener l = _listener;
                    if (l == null) break;
                    // V10-H6: Poll with short timeout so Stop() exits AcceptLoop cleanly while keeping the port bound until final save finishes
                    if (!l.Server.Poll(50000, SelectMode.SelectRead))
                    {
                        continue;
                    }
                    if (!_running) break;
                    TcpClient client = l.AcceptTcpClient();
                    string remoteIp = string.Empty;
                    try
                    {
                        IPEndPoint ep = client.Client.RemoteEndPoint as IPEndPoint;
                        if (ep != null) remoteIp = ep.Address.ToString();
                    }
                    catch { }

                    // Enforce per-IP cap BEFORE consuming _activeConnCount or queueing onto ThreadPool
                    if (!TryAcquireIpConnSlot(remoteIp))
                    {
                        try { client.Close(); } catch { }
                        continue;
                    }
                    if (Interlocked.Increment(ref _activeConnCount) > MaxConcurrentConnections)
                    {
                        Interlocked.Decrement(ref _activeConnCount);
                        ReleaseIpConnSlot(remoteIp);
                        try { client.Close(); } catch { }
                        continue;
                    }
                    try
                    {
                        ThreadPool.QueueUserWorkItem(HandleClientWorker, new AcceptedClientCtx { Client = client, RemoteIp = remoteIp });
                    }
                    catch
                    {
                        Interlocked.Decrement(ref _activeConnCount);
                        ReleaseIpConnSlot(remoteIp);
                        try { client.Close(); } catch { }
                    }
                }
                catch
                {
                    if (!_running) break;
                    try { Thread.Sleep(50); } catch { }
                }
            }
        }

        private void HandleClientWorker(object state)
        {
            AcceptedClientCtx ctx = state as AcceptedClientCtx;
            if (ctx == null || ctx.Client == null)
            {
                Interlocked.Decrement(ref _activeConnCount);
                return;
            }
            TcpClient client = ctx.Client;
            string remoteIp = ctx.RemoteIp ?? string.Empty;
            try
            {
                using (client)
                {
                    client.ReceiveTimeout = 3000;
                    client.SendTimeout = 6000;

                    using (NetworkStream ns = client.GetStream())
                    {
                        string method, path;
                        Dictionary<string, string> headers;
                        byte[] body;
                        int rejectCode;
                        string rejectErr;
                        if (!ReadHttpRequest(client, ns, remoteIp, out method, out path, out headers, out body, out rejectCode, out rejectErr))
                        {
                            string rReason = rejectCode == 404 ? "Not Found"
                                : (rejectCode == 401 ? "Unauthorized"
                                    : (rejectCode == 403 ? "Forbidden"
                                        : (rejectCode == 408 ? "Request Timeout"
                                            : (rejectCode == 413 ? "Payload Too Large"
                                                : (rejectCode == 503 ? "Service Unavailable" : "Bad Request")))));
                            WriteHttpJson(ns, rejectCode, rReason, "{\"ok\":false,\"error\":\"" + (rejectErr ?? "bad_request") + "\"}", null, null, null, null, null);
                            return;
                        }

                        if (!_running)
                        {
                            WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", null, null, null, null, null);
                            return;
                        }

                        if (!path.StartsWith("/api/fleet/", StringComparison.OrdinalIgnoreCase))
                        {
                            WriteHttpJson(ns, 404, "Not Found", "{\"ok\":false,\"error\":\"not_found\"}", null, null, null, null, null);
                            return;
                        }

                        string reqDevId = GetHeader(headers, "x-usblock-devid").Trim().ToUpperInvariant();
                        string reqHwHash = GetHeader(headers, "x-usblock-hwhash").Trim().ToUpperInvariant();
                        string reqTs = GetHeader(headers, "x-usblock-ts");
                        string reqNonce = GetHeader(headers, "x-usblock-nonce").Trim().ToLowerInvariant();
                        string reqSigVer = GetHeader(headers, "x-usblock-sigver").Trim();
                        string reqSig = GetHeader(headers, "x-usblock-sig");
                        long nowUnix = FleetCrypto.NowUnix();
                        bool isV2 = string.Equals(reqSigVer, "2", StringComparison.Ordinal);
                        if (!isV2 && !AllowLegacyV1)
                        {
                            WriteHttpJson(ns, 401, "Unauthorized", "{\"ok\":false,\"error\":\"upgrade_required\"}", null, null, null, null, null);
                            return;
                        }
                        // V12-L6: Require non-empty X-USBLock-DevId on V2 POST endpoints so device identity is always bound in V2 HMAC
                        if (isV2 && method == "POST" && string.IsNullOrEmpty(reqDevId))
                        {
                            WriteHttpJson(ns, 400, "Bad Request", "{\"ok\":false,\"error\":\"missing_device_id\"}", null, null, null, null, null);
                            return;
                        }

                        bool sigOk = isV2
                            ? FleetCrypto.VerifyFleetHmacV2(_secretKey, method, path, reqDevId, reqTs, reqNonce, body, reqSig, nowUnix)
                            : FleetCrypto.VerifyFleetHmac(_secretKey, method, path, reqTs, body, reqSig, nowUnix);
                        if (!sigOk)
                        {
                            long claimedTs = 0;
                            bool onlyClockSkew = isV2
                                ? FleetCrypto.VerifyFleetHmacV2IgnoreTime(_secretKey, method, path, reqDevId, reqTs, reqNonce, body, reqSig, out claimedTs)
                                : FleetCrypto.VerifyFleetHmacIgnoreTime(_secretKey, method, path, reqTs, body, reqSig, out claimedTs);
                            if (onlyClockSkew)
                            {
                                // V13-L3: Clamp timestamp delta safely to avoid signed 64-bit wrap on long.MinValue
                                long skewDelta = (claimedTs < 0L && nowUnix > 0L && claimedTs < long.MinValue + nowUnix)
                                    ? long.MinValue
                                    : (claimedTs > 0L && nowUnix < 0L && claimedTs > long.MaxValue + nowUnix ? long.MaxValue : (claimedTs - nowUnix));
                                NotifyClockSkewThrottled(remoteIp, reqDevId, skewDelta, nowUnix);
                                string skewResp = string.Format("{{\"ok\":false,\"error\":\"clock_skew\",\"serverUnix\":{0}}}", nowUnix);
                                WriteHttpJson(ns, 401, "Unauthorized", skewResp, _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            WriteHttpJson(ns, 401, "Unauthorized", "{\"ok\":false,\"error\":\"invalid_signature\"}", null, null, null, null, null);
                            return;
                        }

                        long parsedReqTs = nowUnix;
                        long.TryParse((reqTs ?? string.Empty).Trim(), out parsedReqTs);
                        bool enforceReplay = isV2 ||
                            !path.Equals("/api/fleet/ping", StringComparison.OrdinalIgnoreCase);
                        // For V1 opt-in, NEVER append unauthenticated reqDevId to replayKey (prevents unlimited V1 replay & cache flood)
                        string replayKey = isV2
                            ? ("v2:" + reqSig.Trim().ToLowerInvariant() + ":" + reqDevId)
                            : ("v1:" + reqSig.Trim().ToLowerInvariant());
                        if (enforceReplay && !TryConsumeRequestReplayToken(replayKey, parsedReqTs, nowUnix))
                        {
                            WriteHttpJson(ns, 401, "Unauthorized", "{\"ok\":false,\"error\":\"replay_detected\"}", _secretKey, method, path, reqTs, reqNonce);
                            return;
                        }

                        bool reqBodyEnc = string.Equals(GetHeader(headers, "x-usblock-bodyenc").Trim(), "1", StringComparison.Ordinal);
                        if (method == "POST" && body != null && body.Length > 8)
                        {
                            // Transparently decrypt DPUL3P2: encrypted LAN payloads while keeping legacy plaintext JSON accepted during rolling OTA upgrades
                            if (body[0] == (byte)'D' && body[1] == (byte)'P' && body[2] == (byte)'U' && body[3] == (byte)'L' &&
                                body[4] == (byte)'3' && body[5] == (byte)'P' && body[6] == (byte)'2' && body[7] == (byte)':')
                            {
                                string wireEnc = Encoding.UTF8.GetString(body).Trim();
                                string decJson = FleetCrypto.DecryptHubPolicyPayload(_secretKey, wireEnc);
                                if (string.IsNullOrEmpty(decJson))
                                {
                                    WriteHttpJson(ns, 400, "Bad Request", "{\"ok\":false,\"error\":\"bad_encrypted_body\"}", _secretKey, method, path, reqTs, reqNonce);
                                    return;
                                }
                                body = Encoding.UTF8.GetBytes(decJson);
                                reqBodyEnc = true;
                            }
                        }

                        if (path.Equals("/api/fleet/ping", StringComparison.OrdinalIgnoreCase))
                        {
                            int onCnt, totCnt, pendCnt;
                            GetFleetSummary(out onCnt, out totCnt, out pendCnt);
                            string uPath, uVer, uSha; long uSz;
                            GetServerUpdateInfo(out uPath, out uVer, out uSha, out uSz);
                            string resp = string.Format(
                                "{{\"ok\":true,\"hubName\":\"{0}\",\"version\":\"{1}\",\"serverUnix\":{2},\"onlineCount\":{3},\"totalCount\":{4},\"pendingCount\":{5}}}",
                                EscapeJson(Environment.MachineName),
                                EscapeJson(uVer),
                                nowUnix,
                                onCnt, totCnt, pendCnt);
                            WriteHttpJson(ns, 200, "OK", resp, _secretKey, method, path, reqTs, reqNonce);
                            return;
                        }

                        if (path.Equals("/api/fleet/heartbeat", StringComparison.OrdinalIgnoreCase) && method == "POST")
                        {
                            if (!_running)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            bool hubStopping;
                            string resp = HandleHeartbeatRequest(body, isV2 ? reqDevId : string.Empty, isV2, remoteIp, nowUnix, out hubStopping);
                            if (hubStopping)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            WriteHttpJson(ns, 200, "OK", resp, _secretKey, method, path, reqTs, reqNonce, reqBodyEnc);
                            return;
                        }

                        if (path.Equals("/api/fleet/offline", StringComparison.OrdinalIgnoreCase) && method == "POST")
                        {
                            if (!_running)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            bool hubStopping;
                            string resp = HandleOfflineRequest(body, isV2 ? reqDevId : string.Empty, reqHwHash, isV2, remoteIp, nowUnix, out hubStopping);
                            if (hubStopping)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            WriteHttpJson(ns, 200, "OK", resp, _secretKey, method, path, reqTs, reqNonce, reqBodyEnc);
                            return;
                        }

                        if (path.Equals("/api/fleet/policy", StringComparison.OrdinalIgnoreCase) && method == "GET")
                        {
                            if (!_running)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            string devId = reqDevId;
                            bool allowed = false;
                            bool hwMismatch = false;
                            bool hubStopping = false;
                            string nodeGroup = string.Empty;
                            lock (_regLock)
                            {
                                if (_stopping)
                                {
                                    hubStopping = true;
                                }
                                else
                                {
                                    FleetNodeRecord rn;
                                    if (_nodes.TryGetValue(devId, out rn) && rn.Status == "Approved" && !rn.IsCoordinatorSelf)
                                    {
                                        if (IsHardwareHashRejectedLocked(rn, reqHwHash, isV2, remoteIp))
                                        {
                                            hwMismatch = true;
                                        }
                                        else
                                        {
                                            allowed = true;
                                            nodeGroup = rn.GroupName ?? string.Empty;
                                            TouchApprovedNodeActivityLocked(rn, nowUnix);
                                        }
                                    }
                                }
                            }
                            if (hubStopping)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            if (hwMismatch)
                            {
                                WriteHttpJson(ns, 403, "Forbidden", "{\"ok\":false,\"error\":\"hw_mismatch\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            if (!allowed)
                            {
                                WriteHttpJson(ns, 403, "Forbidden", "{\"ok\":false,\"error\":\"not_approved\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            string pHash, rawPayload;
                            ResolvePolicyForGroup(nodeGroup, out pHash, out rawPayload);
                            string pPayload = isV2 ? rawPayload : FleetCrypto.DowngradePolicyPayloadToLegacyV1(rawPayload);
                            string resp = string.Format("{{\"ok\":true,\"policyHash\":\"{0}\",\"payload\":\"{1}\"}}",
                                EscapeJson(pHash), EscapeJson(pPayload));
                            WriteHttpJson(ns, 200, "OK", resp, _secretKey, method, path, reqTs, reqNonce);
                            return;
                        }

                        if (path.Equals("/api/fleet/update", StringComparison.OrdinalIgnoreCase) && method == "GET")
                        {
                            if (!_running)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            string devId = reqDevId;
                            bool allowed = false;
                            bool hwMismatch = false;
                            bool hubStopping = false;
                            lock (_regLock)
                            {
                                if (_stopping)
                                {
                                    hubStopping = true;
                                }
                                else
                                {
                                    FleetNodeRecord rn;
                                    if (_nodes.TryGetValue(devId, out rn) && rn.Status == "Approved" && !rn.IsCoordinatorSelf)
                                    {
                                        if (IsHardwareHashRejectedLocked(rn, reqHwHash, isV2, remoteIp))
                                        {
                                            hwMismatch = true;
                                        }
                                        else
                                        {
                                            allowed = true;
                                            TouchApprovedNodeActivityLocked(rn, nowUnix);
                                        }
                                    }
                                }
                            }
                            if (hubStopping)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            if (hwMismatch)
                            {
                                WriteHttpJson(ns, 403, "Forbidden", "{\"ok\":false,\"error\":\"hw_mismatch\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            if (!allowed)
                            {
                                WriteHttpJson(ns, 403, "Forbidden", "{\"ok\":false,\"error\":\"not_approved\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            string exePath, srvVer, srvSha; long sz;
                            if (!GetServerUpdateInfo(out exePath, out srvVer, out srvSha, out sz))
                            {
                                WriteHttpJson(ns, 404, "Not Found", "{\"ok\":false,\"error\":\"update_unavailable\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            bool headersSent = false;
                            try
                            {
                                using (FileStream fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                                {
                                    if (fs.Length != sz)
                                    {
                                        WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"update_busy\"}", _secretKey, method, path, reqTs, reqNonce);
                                        return;
                                    }
                                    client.SendTimeout = 20000;
                                    WriteHttpBinaryStream(client, ns, fs, sz, srvVer, srvSha, _secretKey, method, path, reqTs, reqNonce, out headersSent);
                                }
                            }
                            catch
                            {
                                if (!headersSent)
                                {
                                    try { WriteHttpJson(ns, 500, "Internal Server Error", "{\"ok\":false,\"error\":\"read_failed\"}", _secretKey, method, path, reqTs, reqNonce); } catch { }
                                }
                            }
                            return;
                        }

                        if (path.Equals("/api/fleet/result", StringComparison.OrdinalIgnoreCase) && method == "POST")
                        {
                            if (!_running)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            bool hubStopping;
                            string resp = HandleResultRequest(body, isV2 ? reqDevId : string.Empty, reqHwHash, isV2, remoteIp, nowUnix, out hubStopping);
                            if (hubStopping)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            WriteHttpJson(ns, 200, "OK", resp, _secretKey, method, path, reqTs, reqNonce, reqBodyEnc);
                            return;
                        }

                        if (path.Equals("/api/fleet/event", StringComparison.OrdinalIgnoreCase) && method == "POST")
                        {
                            if (!_running)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            bool hubStopping;
                            string resp = HandleEventRequest(body, isV2 ? reqDevId : string.Empty, reqHwHash, isV2, remoteIp, nowUnix, out hubStopping);
                            if (hubStopping)
                            {
                                WriteHttpJson(ns, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"hub_stopping\"}", _secretKey, method, path, reqTs, reqNonce);
                                return;
                            }
                            WriteHttpJson(ns, 200, "OK", resp, _secretKey, method, path, reqTs, reqNonce, reqBodyEnc);
                            return;
                        }

                        WriteHttpJson(ns, 404, "Not Found", "{\"ok\":false,\"error\":\"unknown_endpoint\"}", _secretKey, method, path, reqTs, reqNonce);
                    }
                }
            }
            catch { }
            finally
            {
                ReleaseIpConnSlot(remoteIp);
                Interlocked.Decrement(ref _activeConnCount);
            }
        }

        // V10-M8: Strip control chars and bound heartbeat telemetry fields before persisting/rendering
        private static string CleanBoundedHeartbeatField(string raw, int maxLen)
        {
            if (string.IsNullOrEmpty(raw)) return string.Empty;
            StringBuilder sb = new StringBuilder(Math.Min(raw.Length, maxLen));
            for (int i = 0; i < raw.Length && sb.Length < maxLen; i++)
            {
                char c = raw[i];
                if (c < ' ' || c == '\x7f') continue;
                sb.Append(c);
            }
            return sb.ToString().Trim();
        }

        private static string SanitizeEventReqId(string raw)
        {
            string s = (raw ?? string.Empty).Trim();
            if (s.Length == 0 || s.Length > 24) return string.Empty;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
                if (!ok) return string.Empty;
            }
            return s;
        }

        private static bool IsLegacyPre391VersionString(string ver)
        {
            if (string.IsNullOrWhiteSpace(ver)) return false;
            string s = ver.Trim().TrimStart('v', 'V');
            int sp = s.IndexOfAny(new char[] { ' ', '-', '+' });
            if (sp > 0) s = s.Substring(0, sp);
            string[] parts = s.Split('.');
            // V13-L3 / V14-M10: Strictly require 3 unsigned decimal segments (rejects "v3.9", "v3.9.bad", "v+3.+8.0")
            if (parts.Length != 3) return false;
            int maj, min, pat;
            if (!int.TryParse(parts[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out maj) ||
                !int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out min) ||
                !int.TryParse(parts[2], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out pat))
            {
                return false;
            }
            return maj == 3 && ((min >= 7 && min < 9) || (min == 9 && pat == 0));
        }

        private string HandleHeartbeatRequest(byte[] body, string headerDevId, bool isV2, string remoteIp, long nowUnix, out bool hubStoppingOut)
        {
            hubStoppingOut = false;
            Dictionary<string, object> req = ParseJsonDict(body);
            if (req == null) return "{\"ok\":false,\"error\":\"invalid_json\"}";

            string devId = GetStr(req, "deviceId", "").Trim().ToUpperInvariant();
            if (!string.IsNullOrEmpty(headerDevId) && !string.Equals(headerDevId, devId, StringComparison.OrdinalIgnoreCase))
            {
                return "{\"ok\":false,\"error\":\"device_mismatch\"}";
            }
            string hwHash = CleanBoundedHeartbeatField(GetStr(req, "hwHash", ""), 64).ToUpperInvariant();
            string mach = CleanBoundedHeartbeatField(GetStr(req, "machineName", ""), 64);
            string reqAlias = UsbEngine.NormalizePcAlias(GetStr(req, "alias", ""));
            string reqGroup = UsbEngine.NormalizePcGroupName(GetStr(req, "group", ""));
            string winUser = CleanBoundedHeartbeatField(GetStr(req, "winUser", ""), 64);
            string reqMac = FleetCrypto.NormalizeMacAddress(GetStr(req, "mac", ""));
            string liveMode = CleanBoundedHeartbeatField(GetStr(req, "liveMode", "Open"), 32);
            if (string.IsNullOrEmpty(liveMode)) liveMode = "Open";
            string liveLbl = CleanBoundedHeartbeatField(GetStr(req, "liveModeLabel", "TERBUKA"), 64);
            if (string.IsNullOrEmpty(liveLbl)) liveLbl = "TERBUKA";
            string bootLbl = CleanBoundedHeartbeatField(GetStr(req, "bootMode", "Normal"), 48);
            if (string.IsNullOrEmpty(bootLbl)) bootLbl = "Normal";
            string ver = CleanBoundedHeartbeatField(GetStr(req, "version", ""), 24);
            string reqPolicyHash = CleanBoundedHeartbeatField(GetStr(req, "policyHash", ""), 64).ToUpperInvariant();
            int wlCnt = GetInt(req, "wlCount", 0);
            int blCnt = GetInt(req, "blCount", 0);
            if (wlCnt < 0) wlCnt = 0;
            if (blCnt < 0) blCnt = 0;
            bool forceReRequest = GetBool(req, "requestApproval", false);
            bool pushIdent = GetBool(req, "pushIdent", false);

            if (!FleetCrypto.IsValidDeviceId6(devId))
            {
                return "{\"ok\":false,\"error\":\"invalid_device_id\"}";
            }

            FleetNodeRecord notifyRec = null;
            bool hwMismatchFlag = false;
            bool rejectHwMismatch = false;
            string statusOut = "Pending";
            string groupOut = string.Empty;
            string aliasOut = string.Empty;
            List<FleetCommandItem> dueCommands = new List<FleetCommandItem>();
            bool urgentFlush = false;
            List<KeyValuePair<FleetNodeRecord, FleetCommandItem>> expiredApprovals = null;

            lock (_regLock)
            {
                if (_stopping)
                {
                    hubStoppingOut = true;
                    return "{\"ok\":false,\"error\":\"hub_stopping\"}";
                }
                bool emitPendingNotifyAfterUpdate = false;
                FleetNodeRecord rec;
                bool isNew = !_nodes.TryGetValue(devId, out rec);
                if (isNew)
                {
                    // V12-M13: Reject empty hwHash on new V2 enrollment when hardware pinning is enforced (preserve legacy pre-v3.9.1)
                    if (isV2 && EnforceHardwareHashForModernClients && string.IsNullOrEmpty(hwHash) && !IsLegacyPre391VersionString(ver))
                    {
                        return "{\"ok\":false,\"error\":\"hw_hash_required\"}";
                    }
                    int pendCount = 0;
                    foreach (FleetNodeRecord existing in _nodes.Values)
                    {
                        if (existing != null && existing.Status == "Pending") pendCount++;
                    }
                    if (pendCount >= MaxPendingNodes)
                    {
                        return "{\"ok\":false,\"error\":\"pending_limit_reached\"}";
                    }
                    rec = new FleetNodeRecord
                    {
                        DeviceId = devId,
                        HardwareHash = hwHash,
                        MachineName = mach,
                        Alias = reqAlias,
                        GroupName = reqGroup,
                        Status = "Pending",
                        ApprovalNonce = FleetCrypto.GenerateNonce6(),
                        FirstSeenUnix = nowUnix
                    };
                    _nodes[devId] = rec;
                    if (ShouldEmitApprovalNotifyLocked(devId, nowUnix)) emitPendingNotifyAfterUpdate = true;
                    urgentFlush = true;
                }
                else
                {
                    // Revoked nodes must NEVER mutate registry metadata or trigger urgent disk flushes
                    if (rec.Status == "Revoked")
                    {
                        statusOut = "Revoked";
                        groupOut = rec.GroupName;
                        aliasOut = rec.Alias;
                        return string.Format("{{\"ok\":true,\"status\":\"Revoked\",\"group\":\"{0}\",\"alias\":\"{1}\",\"policyHash\":\"\",\"serverVersion\":\"\",\"serverSha256\":\"\",\"commands\":[]}}",
                            EscapeJson(groupOut), EscapeJson(aliasOut));
                    }
                    // V10-H8: Never allow remote HTTP Agents to impersonate, mutate, or stage PendingHardwareHash on the Coordinator's own self-record
                    if (rec.IsCoordinatorSelf)
                    {
                        return "{\"ok\":false,\"error\":\"reserved_coordinator_id\"}";
                    }

                    // V13-M15 / V14-L7 / V18-H1: Pin Pending node HardwareHash; only backfill empty Pending hash when IP/hostname match (or unset)
                    if (rec.Status == "Pending")
                    {
                        if (!string.IsNullOrEmpty(rec.HardwareHash) &&
                            !string.Equals(rec.HardwareHash, hwHash, StringComparison.OrdinalIgnoreCase))
                        {
                            return "{\"ok\":false,\"error\":\"hw_mismatch\"}";
                        }
                        if (string.IsNullOrEmpty(rec.HardwareHash))
                        {
                            if (string.IsNullOrEmpty(hwHash) && EnforceHardwareHashForModernClients && !IsLegacyPre391VersionString(ver))
                            {
                                return "{\"ok\":false,\"error\":\"hw_hash_required\"}";
                            }
                            bool pIpOk = (!string.IsNullOrEmpty(rec.IpAddress) && !string.IsNullOrEmpty(remoteIp) && string.Equals(rec.IpAddress, remoteIp, StringComparison.OrdinalIgnoreCase)) ||
                                         (!EnforceHardwareHashForModernClients && string.IsNullOrEmpty(rec.IpAddress));
                            bool pMachOk = string.IsNullOrEmpty(rec.MachineName) || (!string.IsNullOrEmpty(mach) && string.Equals(rec.MachineName, mach, StringComparison.OrdinalIgnoreCase));
                            if (!pIpOk || !pMachOk) return "{\"ok\":false,\"error\":\"hw_mismatch\"}";
                            if (!string.IsNullOrEmpty(hwHash)) rec.HardwareHash = hwHash;
                        }
                    }

                    bool activeOtherIp = rec.IsOnline(nowUnix) &&
                        (nowUnix - rec.LastSeenUnix) <= 20L &&
                        !string.IsNullOrEmpty(rec.IpAddress) &&
                        !string.IsNullOrEmpty(remoteIp) &&
                        !string.Equals(rec.IpAddress, remoteIp, StringComparison.OrdinalIgnoreCase);

                    // V16-M3 / V17-H3 / V17-M2 / V18-H1: Guard legacy pre-v3.9.1 Approved nodes with empty HardwareHash against BOTH direct AND 2-step empty-hwHash takeover
                    bool legacyHwMismatch = false;
                    if (rec.Status == "Approved" && string.IsNullOrEmpty(rec.HardwareHash))
                    {
                        bool machKnown = !string.IsNullOrEmpty(rec.MachineName);
                        bool ipKnown = !string.IsNullOrEmpty(rec.IpAddress);
                        bool machMatch = machKnown && !string.IsNullOrEmpty(mach) && string.Equals(rec.MachineName, mach, StringComparison.OrdinalIgnoreCase);
                        bool ipMatch = ipKnown && !string.IsNullOrEmpty(remoteIp) && string.Equals(rec.IpAddress, remoteIp, StringComparison.OrdinalIgnoreCase);
                        bool inLegacyCooldown = rec.DismissedHwAtUnix > 0L && nowUnix >= rec.DismissedHwAtUnix && (nowUnix - rec.DismissedHwAtUnix) < 900L;
                        bool isLegacyDismissed = !string.IsNullOrEmpty(hwHash) && !string.IsNullOrEmpty(rec.DismissedHardwareHash) &&
                            string.Equals(rec.DismissedHardwareHash, hwHash, StringComparison.OrdinalIgnoreCase);

                        if (!string.IsNullOrEmpty(hwHash))
                        {
                            if (!activeOtherIp && !inLegacyCooldown && !isLegacyDismissed && ipMatch && (!machKnown || machMatch))
                            {
                                rec.HardwareHash = hwHash;
                                urgentFlush = true;
                            }
                            else
                            {
                                legacyHwMismatch = true;
                            }
                        }
                        else
                        {
                            // Empty hwHash on legacy Approved node: ONLY allow genuine pre-v3.9.1 client from matching IP + hostname (blocks 2-step Ip/MachineName overwrite!)
                            bool bothLegacyVer = IsLegacyPre391VersionString(ver) && IsLegacyPre391VersionString(rec.Version);
                            if (!bothLegacyVer || activeOtherIp || !ipMatch || (machKnown && !machMatch))
                            {
                                legacyHwMismatch = true;
                            }
                        }
                    }

                    if (legacyHwMismatch ||
                        (rec.Status == "Approved" && !string.IsNullOrEmpty(rec.HardwareHash) &&
                         !string.Equals(rec.HardwareHash, hwHash, StringComparison.OrdinalIgnoreCase)))
                    {
                        // Never overwrite rec.HardwareHash or demote an Approved node (prevents offline/online anti-clone DoS).
                        // Unified staging path (V17-M2): enforces activeOtherIp, 15-min dismiss cooldown, isDismissedHash, forceReRequest & conflict rejection.
                        if (!activeOtherIp && !string.IsNullOrEmpty(hwHash))
                        {
                            // Never overwrite an already-staged PendingHardwareHash with a conflicting 2nd machine's hash,
                            // and only emit approval notification on first staging or explicit forceReRequest (prevents 60s Telegram/log flood)
                            bool shouldNotifyHw = false;
                            bool isDismissedHash = !string.IsNullOrEmpty(rec.DismissedHardwareHash) &&
                                string.Equals(rec.DismissedHardwareHash, hwHash, StringComparison.OrdinalIgnoreCase);
                            // V12-M13 / V13-M11: Enforce persisted 15-min server cooldown after DismissPendingHardwareChange across restarts & GUI/Service handover
                            bool inDismissCooldown = rec.DismissedHwAtUnix > 0L && nowUnix >= rec.DismissedHwAtUnix &&
                                (nowUnix - rec.DismissedHwAtUnix) < 900L;
                            if (inDismissCooldown)
                            {
                                rejectHwMismatch = true;
                            }
                            else if (isDismissedHash && !forceReRequest)
                            {
                                // Admin already dismissed this exact hardware: reject silently (no re-staging, no notify loop)
                                rejectHwMismatch = true;
                            }
                            else if (string.IsNullOrEmpty(rec.PendingHardwareHash))
                            {
                                if (isDismissedHash) rec.DismissedHardwareHash = string.Empty;
                                rec.PendingHardwareHash = hwHash;
                                rec.ApprovalNonce = FleetCrypto.GenerateNonce6();
                                StagePendingIdentityLocked(rec, remoteIp, mach, winUser);
                                urgentFlush = true;
                                shouldNotifyHw = true;
                            }
                            else if (string.Equals(rec.PendingHardwareHash, hwHash, StringComparison.OrdinalIgnoreCase))
                            {
                                StagePendingIdentityLocked(rec, remoteIp, mach, winUser);
                                if (string.IsNullOrEmpty(rec.ApprovalNonce))
                                {
                                    rec.ApprovalNonce = FleetCrypto.GenerateNonce6();
                                    urgentFlush = true;
                                    shouldNotifyHw = true;
                                }
                                else if (forceReRequest)
                                {
                                    shouldNotifyHw = true;
                                }
                            }
                            else
                            {
                                // Conflicting 2nd mismatch while 1st PendingHardwareHash awaits Admin review -> reject without rotating nonce
                                rejectHwMismatch = true;
                            }
                            if (!rejectHwMismatch)
                            {
                                if (shouldNotifyHw && ShouldEmitApprovalNotifyLocked(devId, nowUnix)) notifyRec = CloneNode(rec);
                                hwMismatchFlag = true;
                            }
                        }
                        rejectHwMismatch = true;
                    }
                    else if (!rejectHwMismatch && rec.Status == "Approved" && !string.IsNullOrEmpty(rec.PendingHardwareHash))
                    {
                        // Genuine original hardware reconnected -> clear any stale pending hardware change
                        rec.PendingHardwareHash = string.Empty;
                        rec.ApprovalNonce = string.Empty;
                        ClearPendingIdentityLocked(rec);
                        urgentFlush = true;
                    }
                    else if (forceReRequest && rec.Status == "Pending")
                    {
                        // Preserve active ApprovalNonce so an earlier Telegram card is never invalidated during 60s throttle
                        if (string.IsNullOrEmpty(rec.ApprovalNonce))
                        {
                            rec.ApprovalNonce = FleetCrypto.GenerateNonce6();
                            urgentFlush = true;
                        }
                        if (ShouldEmitApprovalNotifyLocked(devId, nowUnix)) emitPendingNotifyAfterUpdate = true;
                    }
                }

                if (!rejectHwMismatch)
                {
                rec.MachineName = !string.IsNullOrEmpty(mach) ? mach : rec.MachineName;
                if (rec.Status != "Approved")
                {
                    if (isNew || pushIdent)
                    {
                        if (!string.IsNullOrEmpty(reqAlias)) rec.Alias = reqAlias;
                        if (!string.IsNullOrEmpty(reqGroup)) rec.GroupName = reqGroup;
                    }
                }
                else if (pushIdent)
                {
                    // V9-M15: An Approved Agent must NEVER self-reassign its own GroupName to escape strict group policies;
                    // Group membership of Approved PCs is strictly Server-controlled (Desktop Daftar Klien or Telegram /grup).
                    if (!string.Equals(rec.Alias, reqAlias, StringComparison.Ordinal))
                    {
                        rec.Alias = reqAlias;
                        urgentFlush = true;
                    }
                }
                rec.IpAddress = !string.IsNullOrEmpty(remoteIp) ? remoteIp : rec.IpAddress;
                if (!string.IsNullOrEmpty(reqMac) && !string.Equals(rec.MacAddress, reqMac, StringComparison.OrdinalIgnoreCase))
                {
                    rec.MacAddress = reqMac;
                    urgentFlush = true;
                }
                rec.WindowsUser = winUser;
                rec.LiveMode = liveMode;
                rec.LiveModeLabel = liveLbl;
                rec.BootModeLabel = bootLbl;
                rec.Version = ver;
                rec.PolicyHash = reqPolicyHash;
                rec.WhitelistCount = wlCnt;
                rec.BlacklistCount = blCnt;
                rec.LastSeenUnix = nowUnix;
                // V9-M10: Snapshot notifyRec AFTER IpAddress & WindowsUser are populated so new-PC push cards never show "-"
                if (emitPendingNotifyAfterUpdate && notifyRec == null)
                {
                    notifyRec = CloneNode(rec);
                }
                if (rec.ExplicitlyOffline)
                {
                    rec.ExplicitlyOffline = false;
                    rec.OfflineReason = string.Empty;
                    rec.OfflineSinceUnix = 0;
                    urgentFlush = true;
                }
                if (rec.Status == "Approved" && !rec.IsCoordinatorSelf)
                {
                    if (rec.OfflineAlertSent)
                    {
                        rec.OfflineAlertSent = false;
                        _recoveredNodes.Add(CloneNode(rec));
                        urgentFlush = true;
                    }
                    rec.WasOnlineBefore = true;
                }

                statusOut = rec.Status;
                groupOut = rec.GroupName;
                aliasOut = rec.Alias;

                if (rec.Status == "Approved" && rec.CommandQueue.Count > 0)
                {
                    for (int i = 0; i < rec.CommandQueue.Count; i++)
                    {
                        FleetCommandItem c = rec.CommandQueue[i];
                        if (c == null) continue;
                        // Drop stale queued interactive captures/locks (> 3 min), updates (> 24 h), or old broadcasts (> 15 min)
                        long age = nowUnix - c.CreatedUnix;
                        bool isPower = c.Cmd == "SHUTDOWN_PC" || c.Cmd == "RESTART_PC" || c.Cmd == "CANCEL_POWER";
                        bool isCapture = c.Cmd == "SCREENSHOT" || c.Cmd == "WEBCAM" || c.Cmd == "GET_INFO" || c.Cmd == "GET_OTP" || c.Cmd == "LOCK_WS";
                        bool isApproval = c.Cmd == "APPROVE_WL_REQ" || c.Cmd == "APPROVE_BL_REQ";
                        bool isUpdate = c.Cmd == "UPDATE_CLIENT";
                        if ((isPower && age > 90L) || ((isCapture || isApproval) && age > 180L) || (!isUpdate && age > 900L) || (isUpdate && age > 86400L))
                        {
                            if (isApproval)
                            {
                                if (!string.IsNullOrEmpty(c.CmdId))
                                {
                                    _issuedApprovalCmds.Remove(c.CmdId);
                                    _issuedCmds.Remove(c.CmdId);
                                }
                                if (expiredApprovals == null) expiredApprovals = new List<KeyValuePair<FleetNodeRecord, FleetCommandItem>>();
                                expiredApprovals.Add(new KeyValuePair<FleetNodeRecord, FleetCommandItem>(CloneNode(rec), c));
                            }
                            continue;
                        }
                        dueCommands.Add(c);
                    }
                    rec.CommandQueue.Clear();
                    urgentFlush = true;
                }
                }
            }

            if (rejectHwMismatch)
            {
                if (urgentFlush) SaveRegistryToDisk(true);
                if (notifyRec != null && _onApprovalNeeded != null)
                {
                    FleetNodeRecord copy = notifyRec;
                    ThreadPool.QueueUserWorkItem(delegate { try { _onApprovalNeeded(copy, true); } catch { } });
                }
                return hwMismatchFlag
                    ? "{\"ok\":false,\"error\":\"hw_mismatch\",\"hwStaged\":true}"
                    : "{\"ok\":false,\"error\":\"hw_mismatch\"}";
            }

            SaveRegistryToDisk(urgentFlush);

            if (expiredApprovals != null && expiredApprovals.Count > 0)
            {
                Action<FleetNodeRecord, string, string, string, bool> failCbExp = ApprovalResultFailedCleanup;
                if (failCbExp != null)
                {
                    for (int ei = 0; ei < expiredApprovals.Count; ei++)
                    {
                        FleetNodeRecord eNode = expiredApprovals[ei].Key;
                        FleetCommandItem eCmd = expiredApprovals[ei].Value;
                        if (eNode != null && eCmd != null && !string.IsNullOrEmpty(eCmd.Arg1))
                        {
                            try { failCbExp(eNode, eCmd.Cmd, eCmd.Arg1, eCmd.ReplyChatId ?? string.Empty, false); } catch { }
                        }
                    }
                }
            }

            if (notifyRec != null && _onApprovalNeeded != null)
            {
                FleetNodeRecord copy = notifyRec;
                bool hwFlag = hwMismatchFlag;
                ThreadPool.QueueUserWorkItem(delegate { try { _onApprovalNeeded(copy, hwFlag); } catch { } });
            }

            List<Dictionary<string, object>> cmdList = new List<Dictionary<string, object>>();
            for (int i = 0; i < dueCommands.Count; i++)
            {
                FleetCommandItem c = dueCommands[i];
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["cmdId"] = c.CmdId;
                d["cmd"] = c.Cmd;
                d["arg1"] = c.Arg1;
                d["arg2"] = c.Arg2;
                d["replyChatId"] = c.ReplyChatId;
                cmdList.Add(d);
            }

            string updExe, updVer, updSha; long updSz;
            bool hasUpd = GetServerUpdateInfo(out updExe, out updVer, out updSha, out updSz);

            Dictionary<string, object> respObj = new Dictionary<string, object>();
            respObj["ok"] = true;
            respObj["status"] = statusOut;
            respObj["group"] = groupOut;
            respObj["alias"] = aliasOut;
            respObj["policyHash"] = (statusOut == "Approved") ? ResolvePolicyHashForGroup(groupOut) : string.Empty;
            respObj["serverVersion"] = updVer;
            respObj["serverSha256"] = (statusOut == "Approved" && hasUpd) ? updSha : string.Empty;
            respObj["commands"] = cmdList;
            return _json.Serialize(respObj);
        }

        private void NotifyClockSkewThrottled(string remoteIp, string reqDevId, long skewSec, long nowUnix)
        {
            Action<string, string, long> cb = ClockSkewDetected;
            if (cb == null) return;
            string key = !string.IsNullOrEmpty(reqDevId) ? reqDevId : (remoteIp ?? "LAN");
            bool shouldFire = false;
            lock (_clockSkewLogLock)
            {
                long prev;
                if (!_lastClockSkewLogUnix.TryGetValue(key, out prev) || (nowUnix - prev) >= 300L)
                {
                    if (_lastClockSkewLogUnix.Count > 256) _lastClockSkewLogUnix.Clear();
                    _lastClockSkewLogUnix[key] = nowUnix;
                    shouldFire = true;
                }
            }
            if (shouldFire)
            {
                string ipCopy = remoteIp ?? string.Empty;
                string devCopy = reqDevId ?? string.Empty;
                ThreadPool.QueueUserWorkItem(delegate { try { cb(ipCopy, devCopy, skewSec); } catch { } });
            }
        }

        private void TouchApprovedNodeActivityLocked(FleetNodeRecord rec, long nowUnix)
        {
            if (rec == null || rec.IsCoordinatorSelf || rec.Status != "Approved") return;
            rec.LastSeenUnix = nowUnix;
            rec.ExplicitlyOffline = false;
            rec.OfflineReason = string.Empty;
            rec.OfflineSinceUnix = 0;
            if (rec.OfflineAlertSent)
            {
                rec.OfflineAlertSent = false;
                _recoveredNodes.Add(CloneNode(rec));
            }
            rec.WasOnlineBefore = true;
        }

        private string HandleOfflineRequest(byte[] body, string headerDevId, string headerHwHash, bool isV2, string remoteIp, long nowUnix, out bool hubStoppingOut)
        {
            hubStoppingOut = false;
            Dictionary<string, object> req = ParseJsonDict(body);
            if (req == null) return "{\"ok\":false,\"error\":\"invalid_json\"}";

            string devId = GetStr(req, "deviceId", "").Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(devId)) devId = (headerDevId ?? string.Empty).Trim().ToUpperInvariant();
            if (!FleetCrypto.IsValidDeviceId6(devId)) return "{\"ok\":false,\"error\":\"invalid_device_id\"}";
            if (!string.IsNullOrEmpty(headerDevId) && !string.Equals(headerDevId, devId, StringComparison.OrdinalIgnoreCase))
            {
                return "{\"ok\":false,\"error\":\"device_mismatch\"}";
            }

            string hwHash = GetStr(req, "hwHash", "").Trim().ToUpperInvariant();
            string effHwHash = !string.IsNullOrEmpty(hwHash) ? hwHash : (headerHwHash ?? string.Empty).Trim().ToUpperInvariant();
            string rawReason = GetStr(req, "reason", "shutdown").Trim().ToLowerInvariant();
            string cleanReason = (rawReason == "shutdown" || rawReason == "sleep" || rawReason == "stop") ? rawReason : "stop";

            bool updated = false;
            lock (_regLock)
            {
                if (_stopping)
                {
                    hubStoppingOut = true;
                    return "{\"ok\":false,\"error\":\"hub_stopping\"}";
                }
                FleetNodeRecord rec;
                if (_nodes.TryGetValue(devId, out rec) && rec != null && !rec.IsCoordinatorSelf && rec.Status != "Revoked")
                {
                    if (IsHardwareHashRejectedLocked(rec, effHwHash, isV2, remoteIp))
                    {
                        return "{\"ok\":false,\"error\":\"hw_mismatch\"}";
                    }
                    rec.ExplicitlyOffline = true;
                    rec.OfflineReason = cleanReason;
                    rec.OfflineSinceUnix = nowUnix;
                    updated = true;
                }
            }
            if (!updated) return "{\"ok\":false,\"error\":\"not_found\"}";
            SaveRegistryToDisk(true);
            return "{\"ok\":true}";
        }

        private bool ShouldEmitApprovalNotifyLocked(string devId, long nowUnix)
        {
            if (string.IsNullOrEmpty(devId)) return false;
            long prev;
            if (_lastApprovalNotifyUnix.TryGetValue(devId, out prev) && (nowUnix - prev) < 60L)
            {
                return false;
            }
            if (_lastApprovalNotifyUnix.Count > 512) _lastApprovalNotifyUnix.Clear();
            _lastApprovalNotifyUnix[devId] = nowUnix;
            return true;
        }

        private string HandleResultRequest(byte[] body, string headerDevId, string headerHwHash, bool isV2, string remoteIp, long nowUnix, out bool hubStoppingOut)
        {
            hubStoppingOut = false;
            Dictionary<string, object> req = ParseJsonDict(body);
            if (req == null) return "{\"ok\":false,\"error\":\"invalid_json\"}";

            string devId = GetStr(req, "deviceId", "").Trim().ToUpperInvariant();
            if (!string.IsNullOrEmpty(headerDevId) && !string.Equals(headerDevId, devId, StringComparison.OrdinalIgnoreCase))
            {
                return "{\"ok\":false,\"error\":\"device_mismatch\"}";
            }
            string cmdId = GetStr(req, "cmdId", "").Trim();
            string cmdName = GetStr(req, "cmd", "").Trim().ToUpperInvariant();
            bool cmdOk = GetBool(req, "ok", true);
            string summaryHtml = GetStr(req, "summaryHtml", "");
            if (summaryHtml.Length > 8192) summaryHtml = summaryHtml.Substring(0, 8192);
            bool isWebcam = GetBool(req, "isWebcam", false);
            string photoB64 = GetStr(req, "photoBase64", "");
            string syncEntryJson = GetStr(req, "syncEntryJson", "");
            if (syncEntryJson.Length > 16384) syncEntryJson = string.Empty;

            FleetNodeRecord snap = null;
            bool authorizedPolicySync = false;
            bool matchedIssuedCmd = false;
            bool hwMismatch = false;
            string trustedReplyChat = string.Empty;
            string issuedReqId = string.Empty;
            lock (_regLock)
            {
                if (_stopping)
                {
                    hubStoppingOut = true;
                    return "{\"ok\":false,\"error\":\"hub_stopping\"}";
                }
                FleetNodeRecord rec;
                if (_nodes.TryGetValue(devId, out rec) && rec.Status == "Approved" && !rec.IsCoordinatorSelf)
                {
                    if (IsHardwareHashRejectedLocked(rec, headerHwHash, isV2, remoteIp))
                    {
                        hwMismatch = true;
                    }
                    else
                    {
                        TouchApprovedNodeActivityLocked(rec, nowUnix);
                        snap = CloneNode(rec);
                        long nowU = FleetCrypto.NowUnix();
                        // Never trust client-supplied replyChatId or accept unsolicited /result payloads: require matching server-issued cmdId
                        IssuedCmdMeta issuedMeta;
                        if (!string.IsNullOrEmpty(cmdId) &&
                            _issuedCmds.TryGetValue(cmdId, out issuedMeta) &&
                            issuedMeta != null &&
                            string.Equals(issuedMeta.DeviceId, devId, StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(issuedMeta.CmdName, cmdName, StringComparison.OrdinalIgnoreCase) &&
                            (nowU - issuedMeta.CreatedUnix) <= 1800L)
                        {
                            trustedReplyChat = issuedMeta.ReplyChatId ?? string.Empty;
                            _issuedCmds.Remove(cmdId);
                            matchedIssuedCmd = true;
                            // V19-H9: Consume _issuedApprovalCmds ONLY inside matchedIssuedCmd after DeviceId+CmdName match (prevents cross-node sabotage!)
                            bool isApprovalCmd = string.Equals(cmdName, "APPROVE_WL_REQ", StringComparison.OrdinalIgnoreCase) ||
                                                 string.Equals(cmdName, "APPROVE_BL_REQ", StringComparison.OrdinalIgnoreCase);
                            if (isApprovalCmd)
                            {
                                IssuedApprovalCmd issued = null;
                                bool hasIssued = _issuedApprovalCmds.TryGetValue(cmdId, out issued) &&
                                    issued != null &&
                                    string.Equals(issued.DeviceId, devId, StringComparison.OrdinalIgnoreCase) &&
                                    string.Equals(issued.CmdName, cmdName, StringComparison.OrdinalIgnoreCase) &&
                                    (nowU - issued.CreatedUnix) <= 1800L;
                                if (hasIssued)
                                {
                                    _issuedApprovalCmds.Remove(cmdId);
                                    issuedReqId = issued.Arg1 ?? string.Empty;
                                }
                                if (cmdOk && hasIssued && !string.IsNullOrEmpty(syncEntryJson))
                                {
                                    authorizedPolicySync = true;
                                }
                            }
                        }
                    }
                }
            }
            if (hwMismatch) return "{\"ok\":false,\"error\":\"hw_mismatch\"}";
            if (snap == null) return "{\"ok\":false,\"error\":\"not_approved\"}";
            if (!matchedIssuedCmd) return "{\"ok\":false,\"error\":\"unknown_cmd\"}";

            bool isApprovalCmdPost = string.Equals(cmdName, "APPROVE_WL_REQ", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(cmdName, "APPROVE_BL_REQ", StringComparison.OrdinalIgnoreCase);
            bool approvalPolicyRejected = false;
            if (isApprovalCmdPost)
            {
                // V19-H9: Approval replies NEVER carry photos, and MUST NEVER forward Agent summaryHtml when !cmdOk or !policySyncAccepted!
                photoB64 = string.Empty;
                bool policySyncAccepted = false;
                if (cmdOk && authorizedPolicySync)
                {
                    policySyncAccepted = true;
                    Func<FleetNodeRecord, string, string, string, bool> syncVal = PolicySyncEntryValidator;
                    if (syncVal != null)
                    {
                        try { policySyncAccepted = syncVal(snap, cmdName, syncEntryJson, issuedReqId); }
                        catch { policySyncAccepted = false; }
                    }
                    else
                    {
                        Action<FleetNodeRecord, string, string, string> syncCb = PolicySyncEntryReceived;
                        if (syncCb != null)
                        {
                            try { syncCb(snap, cmdName, syncEntryJson, issuedReqId); } catch { }
                        }
                    }
                }
                // V15-L6 / V18-M5 / V19-H9 / V20-M4: Always replace untrusted Agent HTML with Server-authored rejection/failure banner AND immediately retire pending Hub approval slot
                if (!cmdOk || !policySyncAccepted)
                {
                    cmdOk = false;
                    approvalPolicyRejected = true;
                    if (!string.IsNullOrEmpty(issuedReqId))
                    {
                        Action<FleetNodeRecord, string, string, string, bool> failCb = ApprovalResultFailedCleanup;
                        if (failCb != null)
                        {
                            try { failCb(snap, cmdName, issuedReqId, trustedReplyChat, true); } catch { }
                        }
                    }
                    string safeDisp = (snap.DisplayLabel ?? snap.DeviceId ?? "Klien")
                        .Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
                    summaryHtml = string.Format(
                        "<b>Persetujuan USB Ditolak Server</b> · <code>{0}</code>\nPermintaan gagal atau sudah kedaluwarsa di PC Klien.",
                        safeDisp);
                }
            }

            byte[] photoBytes = null;
            if (!string.IsNullOrEmpty(photoB64))
            {
                try { photoBytes = Convert.FromBase64String(photoB64); } catch { photoBytes = null; }
            }

            if (_onCommandResult != null)
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try { _onCommandResult(snap, cmdId, cmdName, trustedReplyChat, cmdOk, summaryHtml, photoBytes, isWebcam); } catch { }
                });
            }
            return approvalPolicyRejected ? "{\"ok\":true,\"policyAccepted\":false}" : "{\"ok\":true}";
        }

        private static string CleanBoundedMultilineField(string raw, int maxLen)
        {
            if (string.IsNullOrEmpty(raw)) return string.Empty;
            StringBuilder sb = new StringBuilder(Math.Min(raw.Length, maxLen));
            for (int i = 0; i < raw.Length && sb.Length < maxLen; i++)
            {
                char c = raw[i];
                if (c == '\r') continue;
                if (c == '\n' || c == '\t' || (c >= ' ' && c != '\x7f')) sb.Append(c);
            }
            return sb.ToString().Trim();
        }

        private bool TryConsumeNodeEventQuota(string devId, long nowUnix)
        {
            if (string.IsNullOrEmpty(devId)) return false;
            lock (_eventRateLock)
            {
                if (_nodeEventWindow.Count > 512)
                {
                    List<string> stale = new List<string>();
                    foreach (KeyValuePair<string, Queue<long>> kv in _nodeEventWindow)
                    {
                        while (kv.Value.Count > 0 && ((nowUnix - kv.Value.Peek()) > 30L || kv.Value.Peek() > nowUnix + 5L)) kv.Value.Dequeue();
                        if (kv.Value.Count == 0) stale.Add(kv.Key);
                    }
                    for (int i = 0; i < stale.Count; i++) _nodeEventWindow.Remove(stale[i]);
                }
                Queue<long> q;
                if (!_nodeEventWindow.TryGetValue(devId, out q))
                {
                    q = new Queue<long>();
                    _nodeEventWindow[devId] = q;
                }
                // V13-M9: Also evict timestamps from future if Server NTP clock stepped backward
                while (q.Count > 0 && ((nowUnix - q.Peek()) > 30L || q.Peek() > nowUnix + 5L)) q.Dequeue();
                if (q.Count >= 6) return false;
                q.Enqueue(nowUnix);
                return true;
            }
        }

        private bool TryConsumeTightNodeEventQuota(string bucketKey, long nowUnix, long windowSec, int maxEvents)
        {
            if (string.IsNullOrEmpty(bucketKey)) return false;
            lock (_eventRateLock)
            {
                if (_tightNodeEventWindow.Count > 512)
                {
                    List<string> stale = new List<string>();
                    foreach (KeyValuePair<string, Queue<long>> kv in _tightNodeEventWindow)
                    {
                        while (kv.Value.Count > 0 && ((nowUnix - kv.Value.Peek()) > windowSec || kv.Value.Peek() > nowUnix + 5L)) kv.Value.Dequeue();
                        if (kv.Value.Count == 0) stale.Add(kv.Key);
                    }
                    for (int i = 0; i < stale.Count; i++) _tightNodeEventWindow.Remove(stale[i]);
                }
                Queue<long> q;
                if (!_tightNodeEventWindow.TryGetValue(bucketKey, out q))
                {
                    q = new Queue<long>();
                    _tightNodeEventWindow[bucketKey] = q;
                }
                while (q.Count > 0 && ((nowUnix - q.Peek()) > windowSec || q.Peek() > nowUnix + 5L)) q.Dequeue();
                if (q.Count >= maxEvents) return false;
                q.Enqueue(nowUnix);
                return true;
            }
        }

        private bool TryAcquirePerNodeEventSlot(string devId)
        {
            if (string.IsNullOrEmpty(devId)) return false;
            lock (_eventRateLock)
            {
                return _inFlightEventNodes.Add(devId);
            }
        }

        private void ReleasePerNodeEventSlot(string devId)
        {
            if (string.IsNullOrEmpty(devId)) return;
            lock (_eventRateLock)
            {
                _inFlightEventNodes.Remove(devId);
            }
        }

        private string HandleEventRequest(byte[] body, string headerDevId, string headerHwHash, bool isV2, string remoteIp, long nowUnix, out bool hubStoppingOut)
        {
            hubStoppingOut = false;
            Dictionary<string, object> req = ParseJsonDict(body);
            if (req == null) return "{\"ok\":false,\"error\":\"invalid_json\"}";

            string devId = GetStr(req, "deviceId", "").Trim().ToUpperInvariant();
            if (!string.IsNullOrEmpty(headerDevId) && !string.Equals(headerDevId, devId, StringComparison.OrdinalIgnoreCase))
            {
                return "{\"ok\":false,\"error\":\"device_mismatch\"}";
            }
            // V11-M7: Bound & strip event fields at HTTP ingestion so a rogue Agent cannot forge 200 log lines or break Telegram alerts
            string evType = CleanBoundedHeartbeatField(GetStr(req, "eventType", "ALERT"), 32);
            if (string.IsNullOrEmpty(evType)) evType = "ALERT";
            string title = CleanBoundedHeartbeatField(GetStr(req, "title", ""), 120);
            string msgBody = CleanBoundedMultilineField(GetStr(req, "body", ""), 2000);
            string reqId = SanitizeEventReqId(GetStr(req, "reqId", ""));
            string shotB64 = GetStr(req, "screenshotBase64", "");
            string camB64 = GetStr(req, "webcamBase64", "");

            FleetNodeRecord snap = null;
            bool hwMismatch = false;
            lock (_regLock)
            {
                if (_stopping)
                {
                    hubStoppingOut = true;
                    return "{\"ok\":false,\"error\":\"hub_stopping\"}";
                }
                FleetNodeRecord rec;
                if (_nodes.TryGetValue(devId, out rec) && rec.Status == "Approved" && !rec.IsCoordinatorSelf)
                {
                    if (IsHardwareHashRejectedLocked(rec, headerHwHash, isV2, remoteIp))
                    {
                        hwMismatch = true;
                    }
                    else
                    {
                        TouchApprovedNodeActivityLocked(rec, nowUnix);
                        snap = CloneNode(rec);
                    }
                }
            }
            if (hwMismatch) return "{\"ok\":false,\"error\":\"hw_mismatch\"}";
            if (snap == null) return "{\"ok\":false,\"error\":\"not_approved\"}";

            // V12-M12 / V13-M9 / V14-M11: Per-node in-flight cap (max 1 concurrent heavy event per PC; lightweight OTP_REQUEST uses a dedicated key
            // so a user clicking "Minta Izin 15 Menit" is never dropped while a Telegram photo upload is in flight!)
            if (_onAgentEvent != null)
            {
                bool isLightOtpReq = string.Equals(evType, "OTP_REQUEST", StringComparison.OrdinalIgnoreCase) &&
                                     string.IsNullOrEmpty(shotB64) && string.IsNullOrEmpty(camB64);
                bool isLightUserReply = string.Equals(evType, "USER_REPLY", StringComparison.OrdinalIgnoreCase) &&
                                        string.IsNullOrEmpty(shotB64) && string.IsNullOrEmpty(camB64);
                bool isLightPowerCancel = string.Equals(evType, "POWER_CANCEL", StringComparison.OrdinalIgnoreCase) &&
                                          string.IsNullOrEmpty(shotB64) && string.IsNullOrEmpty(camB64);
                bool isLightEv = isLightOtpReq || isLightUserReply || isLightPowerCancel;
                // Collapse all lightweight events to a single :LIGHT slot per node so 1 compromised Agent holds at most 2 of 4 global slots
                string slotKey = isLightEv ? (devId + ":LIGHT") : devId;
                if (!TryAcquirePerNodeEventSlot(slotKey))
                {
                    return "{\"ok\":false,\"error\":\"event_busy\"}";
                }
                bool acquiredGlobal = false;
                try
                {
                    bool gotGlobal = false;
                    try { gotGlobal = _eventDispatchSlots.Wait(isLightEv ? 400 : 0); } catch { gotGlobal = false; }
                    if (!gotGlobal)
                    {
                        return "{\"ok\":false,\"error\":\"event_busy\"}";
                    }
                    acquiredGlobal = true;
                    if (!TryConsumeNodeEventQuota(devId, nowUnix))
                    {
                        return "{\"ok\":false,\"error\":\"rate_limited\"}";
                    }
                    if ((isLightUserReply || isLightPowerCancel) && !TryConsumeTightNodeEventQuota(devId + ":" + evType.ToUpperInvariant(), nowUnix, 60L, 3))
                    {
                        return "{\"ok\":false,\"error\":\"rate_limited\"}";
                    }

                    byte[] shotBytes = null;
                    byte[] camBytes = null;
                    if (!string.IsNullOrEmpty(shotB64)) { try { shotBytes = Convert.FromBase64String(shotB64); } catch { } }
                    if (!string.IsNullOrEmpty(camB64)) { try { camBytes = Convert.FromBase64String(camB64); } catch { } }

                    string releaseSlot = slotKey;
                    Interlocked.Increment(ref _activeEventWorkers);
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try { _onAgentEvent(snap, evType, title, msgBody, reqId, shotBytes, camBytes); }
                        catch { }
                        finally
                        {
                            try { _eventDispatchSlots.Release(); } catch { }
                            ReleasePerNodeEventSlot(releaseSlot);
                            Interlocked.Decrement(ref _activeEventWorkers);
                        }
                    });
                    acquiredGlobal = false;
                    slotKey = null; // Ownership transferred to worker thread finally block
                }
                finally
                {
                    if (acquiredGlobal) { try { _eventDispatchSlots.Release(); } catch { } }
                    if (slotKey != null) ReleasePerNodeEventSlot(slotKey);
                }
            }
            else
            {
                if (!TryConsumeNodeEventQuota(devId, nowUnix))
                {
                    return "{\"ok\":false,\"error\":\"rate_limited\"}";
                }
            }
            return "{\"ok\":true}";
        }

    }
}
