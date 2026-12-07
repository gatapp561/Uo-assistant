// UOAssistShim: the smallest possible ClassicUO plugin.
// It forwards a copy of every packet to the Python engine on 127.0.0.1 and
// injects packets the engine asks for. It never blocks, edits or drops the
// client's own packets: every hook returns true with the data untouched.
// If the engine is not running, the shim does nothing.
//
// Frame format (both directions): kind u8 | length u32 big-endian | payload.
// See src/uoassist/adapters/ipc.py for the kinds.
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace Assistant
{
    [StructLayout(LayoutKind.Sequential)]
    public struct PluginHeader
    {
        public int ClientVersion;
        public IntPtr HWND, OnRecv, OnSend, OnHotkeyPressed, OnMouse, OnPlayerPositionChanged,
            OnClientClosing, OnInitialize, OnConnected, OnDisconnected, OnFocusGained, OnFocusLost,
            GetUOFilePath, Recv, Send, GetPacketLength, GetPlayerPosition, CastSpell, GetStaticImage,
            Tick, RequestMove, SetTitle, OnRecv_new, OnSend_new, Recv_new, Send_new, OnDrawCmdList,
            SDL_Window, OnWndProc, GetStaticData, GetTileData, GetCliloc;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate bool PacketHook(byte[] data, ref int length);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate bool PacketSender(IntPtr data, ref int length);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate void VoidHook();

    public static class Engine
    {
        const byte S2C = 0x01, C2S = 0x02, HELLO = 0x10, CONNECTED = 0x11, DISCONNECTED = 0x12;
        const byte TO_CLIENT = 0x81, TO_SERVER = 0x82;
        const int Port = 47593;

        // Delegates are kept in static fields so the GC never collects them.
        static PacketHook _onRecv, _onSend;
        static VoidHook _tick, _onConnected, _onDisconnected, _onClosing;
        static PacketSender _toClient, _toServer;
        static int _clientVersion;

        static readonly BlockingCollection<byte[]> Outbox = new BlockingCollection<byte[]>(10000);
        static readonly ConcurrentQueue<Tuple<byte, byte[]>> Inbox = new ConcurrentQueue<Tuple<byte, byte[]>>();
        static volatile bool _running = true;

        public static unsafe void Install(IntPtr headerPtr)
        {
            var h = (PluginHeader*)headerPtr;
            _clientVersion = h->ClientVersion;
            _toClient = Marshal.GetDelegateForFunctionPointer<PacketSender>(h->Recv_new);
            _toServer = Marshal.GetDelegateForFunctionPointer<PacketSender>(h->Send_new);

            _onRecv = (byte[] data, ref int length) => { Forward(S2C, data, length); return true; };
            _onSend = (byte[] data, ref int length) => { Forward(C2S, data, length); return true; };
            _tick = DrainInbox;
            _onConnected = () => Enqueue(CONNECTED, new byte[0]);
            _onDisconnected = () => Enqueue(DISCONNECTED, new byte[0]);
            _onClosing = () => { _running = false; Outbox.CompleteAdding(); };

            h->OnRecv_new = Marshal.GetFunctionPointerForDelegate(_onRecv);
            h->OnSend_new = Marshal.GetFunctionPointerForDelegate(_onSend);
            h->Tick = Marshal.GetFunctionPointerForDelegate(_tick);
            h->OnConnected = Marshal.GetFunctionPointerForDelegate(_onConnected);
            h->OnDisconnected = Marshal.GetFunctionPointerForDelegate(_onDisconnected);
            h->OnClientClosing = Marshal.GetFunctionPointerForDelegate(_onClosing);

            new Thread(NetLoop) { IsBackground = true, Name = "UOAssistShim" }.Start();
        }

        static void Forward(byte kind, byte[] data, int length)
        {
            if (length <= 0 || data == null) return;
            var copy = new byte[length];
            Buffer.BlockCopy(data, 0, copy, 0, length);
            Enqueue(kind, copy);
        }

        static void Enqueue(byte kind, byte[] payload)
        {
            var frame = new byte[5 + payload.Length];
            frame[0] = kind;
            frame[1] = (byte)(payload.Length >> 24); frame[2] = (byte)(payload.Length >> 16);
            frame[3] = (byte)(payload.Length >> 8); frame[4] = (byte)payload.Length;
            Buffer.BlockCopy(payload, 0, frame, 5, payload.Length);
            Outbox.TryAdd(frame); // drop rather than stall the game if the engine is slow
        }

        // Runs on the game thread via Tick: the only place packets are injected.
        static unsafe void DrainInbox()
        {
            while (Inbox.TryDequeue(out var item))
            {
                var data = item.Item2;
                int len = data.Length;
                fixed (byte* p = data)
                {
                    if (item.Item1 == TO_CLIENT) _toClient((IntPtr)p, ref len);
                    else if (item.Item1 == TO_SERVER) _toServer((IntPtr)p, ref len);
                }
            }
        }

        static void NetLoop()
        {
            while (_running)
            {
                try
                {
                    using (var tcp = new TcpClient("127.0.0.1", Port))
                    using (var stream = tcp.GetStream())
                    {
                        tcp.NoDelay = true;
                        var ver = $"{(_clientVersion >> 24) & 0xFF}.{(_clientVersion >> 16) & 0xFF}." +
                                  $"{(_clientVersion >> 8) & 0xFF}.{_clientVersion & 0xFF}";
                        var hello = Encoding.UTF8.GetBytes(
                            "{\"client_version\":\"" + ver + "\",\"shim\":\"UOAssistShim 0.1\"}");
                        Enqueue(HELLO, hello);
                        var reader = new Thread(() => ReadLoop(stream)) { IsBackground = true };
                        reader.Start();
                        foreach (var frame in Outbox.GetConsumingEnumerable())
                            stream.Write(frame, 0, frame.Length);
                    }
                }
                catch (Exception)
                {
                    // Engine not running or connection lost: discard queued packets, retry later.
                    while (Outbox.TryTake(out _)) { }
                    Thread.Sleep(3000);
                }
            }
        }

        static void ReadLoop(Stream s)
        {
            var head = new byte[5];
            try
            {
                while (_running)
                {
                    ReadExactly(s, head, 5);
                    int n = (head[1] << 24) | (head[2] << 16) | (head[3] << 8) | head[4];
                    if (n < 0 || n > (1 << 20)) return;
                    var body = new byte[n];
                    ReadExactly(s, body, n);
                    Inbox.Enqueue(Tuple.Create(head[0], body));
                }
            }
            catch (Exception) { }
        }

        static void ReadExactly(Stream s, byte[] buf, int n)
        {
            int off = 0;
            while (off < n)
            {
                int r = s.Read(buf, off, n - off);
                if (r <= 0) throw new EndOfStreamException();
                off += r;
            }
        }
    }
}
