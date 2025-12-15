using System.Collections.Concurrent;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WsServer;

class Program
{
    private static async Task Main(string[] args)
    {
        var server = new WsServer(IPAddress.Any, 5000);
        await server.StartAsync();
    }
    
    class WsServer
    {
        private readonly HttpListener _http;
        private readonly ConcurrentDictionary<Guid, ClientSession> _clients = new();
        private readonly IPAddress _addr;
        private readonly int _port;

        public WsServer(IPAddress addr, int port)
        {
            _addr = addr; _port = port;
            _http = new HttpListener();
            _http.Prefixes.Add($"http://localhost:{_port}/ws/");
        }

        public async Task StartAsync()
        {
            _http.Start();
            Console.WriteLine($"WebSocket server listening on ws://localhost:{_port}/ws/");
            while (true)
            {
                var ctx = await _http.GetContextAsync();
                if (!ctx.Request.IsWebSocketRequest)
                {
                    ctx.Response.StatusCode = 400;
                    ctx.Response.Close();
                    continue;
                }
                var wsCtx = await ctx.AcceptWebSocketAsync(null);
                var id = Guid.NewGuid();
                var session = new ClientSession { Id = id, Socket = wsCtx.WebSocket, Name = $"user-{id}" };
                _clients[id] = session;
                Console.WriteLine($"Client connected: {id}");
                _ = Task.Run(() => HandleSessionAsync(session));
            }
        }

        private async Task HandleSessionAsync(ClientSession session)
        {
            var socket = session.Socket;
            try
            {
                while (socket.State == WebSocketState.Open)
                {
                    var msg = await ReceiveJsonAsync(socket);
                    if (msg == null) break;
                    var type = msg.RootElement.GetProperty("type").GetString();
                    if (type == "dh-init")
                    {
                        var name = msg.RootElement.GetProperty("name").GetString() ?? session.Name;
                        var clientPubB64 = msg.RootElement.GetProperty("pubKey").GetString() ?? "";
                        session.Name = name;
                        
                        session.Ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                        var serverPub = session.Ecdh.PublicKey.ExportSubjectPublicKeyInfo();
                        byte[] clientPub = Convert.FromBase64String(clientPubB64);

                        var clientPubKey = ImportEcdhPublicKey(clientPub);
                        var shared = session.Ecdh.DeriveKeyFromHash(clientPubKey, HashAlgorithmName.SHA256);
                        session.AesKey = shared;
                        
                        var reply = new { type = "dh-accept", pubKey = Convert.ToBase64String(serverPub) };
                        await SendJsonAsync(socket, reply);
                        Console.WriteLine($"DH complete with {session.Name}, session key ready.");
                    }
                    else if (type == "msg")
                    {
                        var ivB64 = msg.RootElement.GetProperty("iv").GetString();
                        var cipherB64 = msg.RootElement.GetProperty("cipher").GetString();
                        if (ivB64 == null || cipherB64 == null) continue;

                        var iv = Convert.FromBase64String(ivB64);
                        var ivSpan = new ReadOnlySpan<byte>(iv);

                        var cipherWithTag = Convert.FromBase64String(cipherB64);

                        string plaintextJson = DecryptAesGcm(session.AesKey, ivSpan, cipherWithTag);

                        var doc = JsonDocument.Parse(plaintextJson);
                        string from = doc.RootElement.GetProperty("from").GetString() ?? session.Name;
                        string text = doc.RootElement.GetProperty("text").GetString() ?? "";

                        Console.WriteLine($"RECV from {from}: {text}");
                        
                        foreach (var kv in _clients)
                        {
                            var other = kv.Value;
                            if (other.Id == session.Id) continue;
                            if (other.AesKey == null) continue;
                            var forwardObj = new { type = "msg", from = from };
                            var payloadJson = JsonSerializer.Serialize(new { from = from, text = text });
                            var (oiv, ocipher) = EncryptAesGcm(other.AesKey, Encoding.UTF8.GetBytes(payloadJson));
                            var sendObj = new
                            {
                                type = "msg", 
                                iv = Convert.ToBase64String(oiv), 
                                cipher = Convert.ToBase64String(ocipher),
                                from
                            };
                            await SafeSendJsonAsync(other.Socket, sendObj);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Session {session.Id} error: {ex.Message}");
            }
            finally
            {
                Console.WriteLine($"Client disconnected: {session.Id}");
                _clients.TryRemove(session.Id, out _);
                try { await session.Socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "bye", CancellationToken.None); } catch { }
            }
        }

        private static async Task<JsonDocument?> ReceiveJsonAsync(WebSocket socket)
        {
            var ms = new MemoryStream();
            var buffer = new byte[4096];
            while (true)
            {
                var res = await socket.ReceiveAsync(buffer, CancellationToken.None);
                if (res.MessageType == WebSocketMessageType.Close) return null;
                ms.Write(buffer, 0, res.Count);
                if (res.EndOfMessage) break;
            }
            ms.Seek(0, SeekOrigin.Begin);
            return JsonDocument.Parse(ms);
        }

        private static async Task SendJsonAsync(WebSocket socket, object o)
        {
            var s = JsonSerializer.Serialize(o);
            var bytes = Encoding.UTF8.GetBytes(s);
            await socket.SendAsync(bytes, WebSocketMessageType.Text, true, CancellationToken.None);
        }
        private static async Task SafeSendJsonAsync(WebSocket socket, object o)
        {
            try { await SendJsonAsync(socket, o); } catch { }
        }

        // AES-GCM helpers
        private static (byte[] iv, byte[] cipherWithTag) EncryptAesGcm(byte[] key, byte[] plain)
        {
            byte[] iv = RandomNumberGenerator.GetBytes(12);
            byte[] cipher = new byte[plain.Length];
            byte[] tag = new byte[16];
            using (var aes = new AesGcm(key))
            {
                aes.Encrypt(iv, plain, cipher, tag, null);
            }
            // concatenate cipher + tag
            var outb = new byte[cipher.Length + tag.Length];
            Buffer.BlockCopy(cipher, 0, outb, 0, cipher.Length);
            Buffer.BlockCopy(tag, 0, outb, cipher.Length, tag.Length);
            return (iv, outb);
        }

        private static string DecryptAesGcm(byte[] key, ReadOnlySpan<byte> iv, byte[] cipherWithTag)
        {
            int tagLength = 16; // AES-GCM tag 128-bit
            int cipherLength = cipherWithTag.Length - tagLength;

            var cipher = cipherWithTag.AsSpan(0, cipherLength);
            var tag = cipherWithTag.AsSpan(cipherLength, tagLength);

            byte[] plain = new byte[cipherLength];

            using var aes = new AesGcm(key);
            aes.Decrypt(iv, cipher, tag, plain);

            return Encoding.UTF8.GetString(plain);
        }
    }

    class ClientSession
    {
        public Guid Id { get; set; }
        public WebSocket Socket { get; set; } = null!;
        public string Name { get; set; } = "";
        public ECDiffieHellman? Ecdh { get; set; }
        public byte[]? AesKey { get; set; }
    }
    
    public static ECDiffieHellmanPublicKey ImportEcdhPublicKey(byte[] spkiBytes)
    {
        using var ecdh = ECDiffieHellman.Create();
        ecdh.ImportSubjectPublicKeyInfo(spkiBytes, out _);
        return ecdh.PublicKey;
    }
}